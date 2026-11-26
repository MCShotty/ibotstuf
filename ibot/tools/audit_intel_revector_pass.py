"""Replay Intel's original re-vectorization pass from serial scheduling through its summary."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore_loop import RANGES as POINTER_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_prefetch import DATA as SCHEDULER_DATA, RANGES as SCHEDULER_RANGES
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_revector_block import model_block, model_strides
from .audit_intel_revector_lanes import model_lanes
from .audit_intel_revector_mask_pairs import MaskPairProbe
from .audit_intel_split_scheduler import BATCHES, NO_THREADS
from .audit_intel_vector_pairs import OPTIONS, REVECTOR, REGISTER_INFO
from .audit_intel_x86_shortening import BUILDER, map_ranges


PASS, VISIT_CHILD, VISIT_FUNCTION, GET_LOOPS = 0x395400, 0x3972B0, 0x397470, 0x299AE0
PASS_TABLE, CALLABLE, SUMMARY = 0x1EC82F8, 0x1B6EE20, 0x1753D98
SUMMARY_PREFIX = b"IBOT-INFO: AngelFireReVectorizer"
FORMATS = {0x1FAB0B0: b" modified %zu loops.\n", 0x1FAB0C8: b" modified %zu functions.\n"}
RANGES = {
    "run_revectorization": (PASS, 0x39563A),
    "copy_function_callback": (0x397450, 0x397466),
    "visit_function_roots": (VISIT_FUNCTION, 0x3975A8),
    "visit_loop_tree": (VISIT_CHILD, 0x397367),
    "find_completed_loop": POINTER_RANGES["find_pointer"],
    "append_pass_summary": SCHEDULER_RANGES["append_prefetch_summary"],
    **{name: SCHEDULER_RANGES[name] for name in (
        "calculate_and_dispatch_function_batches", "run_function_range", "release_event_name", "destroy_scheduler_callable",
    )},
}
DATA = (*SCHEDULER_DATA, (0x1B6EE50, 0x1B6EE60), (0x1F0EE08, 0x1F0EE45), (0x1FAB0B0, 0x1FAB0E1))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, PASS_TABLE) == ".?AVAngelFireReVectorizer@bolt@llvm@@"
    for table, slot, method in ((PASS_TABLE, 0x20, PASS), (CALLABLE, 8, 0x397450), (CALLABLE, 0x10, VISIT_FUNCTION),
                                (SUMMARY, 8, 0x28FE70)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    assert rip_target(instructions[0x395426], 1) == BATCHES
    assert rip_target(instructions[0x320915], 0) == NO_THREADS
    assert image.get_string_at_rva(0x1F0EE08) == SUMMARY_PREFIX
    for rva, expected in FORMATS.items():
        assert image.get_string_at_rva(rva) == expected
    for site, mnemonic, operands in (
        (0x395513, "call", "0x3208d0"), (0x320CD3, "call", "0x320f50"),
        (0x397491, "call", "0x299ae0"), (0x3974A0, "mov", "qword ptr [r14 + 0x20], rax"),
        (0x3974F1, "call", "0x3b8340"), (0x397509, "call", "0x394b20"),
        (0x39755D, "call", "0x3972b0"), (0x39759D, "inc", "dword ptr [r14 + 0x14]"),
        (0x3972F9, "call", "0x394b20"), (0x397349, "call", "0x3972b0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, pass_table=PASS_TABLE, callback_table=CALLABLE,
                fixtures=["decoded functions and discovered loop trees", "dominator and liveness analysis inputs",
                          "runtime allocation and diagnostic formatting"])


class RevectorPassProbe(MaskPairProbe):
    heap_size = 0x20000
    max_allocation_size = 0x6000

    def __init__(self, image):
        super().__init__(image)
        callbacks = ((GET_LOOPS, self.provide_loops), (0x57D9E0, self.open_event), (0x57D9A0, self.close_event),
                     (0x28FE70, self.format_summary))
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site, _ in callbacks)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for table, slots in ((CALLABLE, 6), (SUMMARY, 2)):
            map_ranges(self.machine, image, ((table, table + 8 * slots),), UC_PROT_READ, reuse_pages=True)
            addresses = struct.unpack(f"<{slots}Q", read_rva(image, table, 8 * slots))
            self.put(table, f"{slots}Q", *(address - image.OPTIONAL_HEADER.ImageBase for address in addresses))
        self.machine.mem_map(NO_THREADS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(NO_THREADS, "B", 1)
        self.put(BATCHES, "I", 20)
        for site, callback in callbacks:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.note_function, begin=VISIT_FUNCTION, end=VISIT_FUNCTION)
        self.machine.hook_add(UC_HOOK_CODE, self.note_loop, begin=REVECTOR, end=REVECTOR)

    def provide_loops(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_RCX)
        assert function == self.owner and self.get(function + 0xA8, "Q")[0] != 0

    def open_event(self, uc, address, size, data):
        text, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert bytes(uc.mem_read(text, length)) == b"AngelFireReVectorizer"
        self.scopes += 1

    def close_event(self, uc, address, size, data):
        self.scopes -= 1

    def format_summary(self, uc, address, size, data):
        record, buffer, capacity = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        fmt, count = self.get(record + 8, "QI")
        encoded = FORMATS[fmt].replace(b"%zu", str(count).encode("ascii"))
        assert len(encoded) < capacity
        uc.mem_write(buffer, encoded + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(encoded))

    def note_function(self, uc, address, size, data):
        self.owner = uc.reg_read(UC_X86_REG_RDX)
        self.blocks, self.loop_labels = self.functions[self.owner]
        self.parents = (None, 0, 0)
        self.function_order.append(self.get(self.owner + 0x60, "Q")[0])

    def note_loop(self, uc, address, size, data):
        loop = uc.reg_read(UC_X86_REG_RDX)
        self.attempts.append((self.function_order[-1], self.loop_labels[loop]))

    def build_function(self, context, function, source, shape, code, repeats, spare):
        self.put(function + 0x60, "Q", source)
        self.put(function + 0xA0, "Q", context)
        blocks = tuple(self.reserve(0xD0) for _ in code)
        self.pointer_vector(function + 0x3E0, blocks)
        for block, rows, count in zip(blocks, code, (500, 10 if shape == "cold" else 50_000, 100), strict=True):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x98, "Q", count)
            self.write_block_code(block, rows, spare)
        labels, roots = {}, ()
        if shape != "empty":
            vector, scalar = (self.make_loop((block,), ()) for block in blocks[1:])
            pair = self.make_loop(blocks[1:], (vector, scalar))
            labels = {vector: "vector", scalar: "scalar", pair: "pair"}
            root = pair
            if shape == "nested":
                root = self.make_loop(blocks[1:], (pair,))
                labels[root] = "root"
            roots = (0, root) * repeats
        header = self.reserve(0x38)
        if roots:
            storage = self.reserve(8 * len(roots))
            self.put(storage, f"{len(roots)}Q", *roots)
            self.put(header + 0x18, "3Q", storage, storage + 8 * len(roots), storage + 8 * len(roots))
        self.put(function + 0xA8, "Q", header)
        self.functions[function] = blocks, labels

    def execute(self, functions, code, masks, repeats, spare, initial):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.visits, self.stages, self.function_order, self.attempts = [], [], [], []
        self.functions, self.scopes, self.live_masks = {}, 0, masks
        context, state, result, stream, buffer = (self.reserve(n) for n in (0x480, 0x48, 8, 0x40, 0x800))
        self.put(state + 0x10, "2I", *initial)
        self.put(result, "Q", 1)
        self.put(context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        self.put(context + 0x410, "Q", stream)
        header = self.reserve(0x500 * (1 + len(functions)))
        nodes = put_address_tree(self, header, ((source, 0) for source, _ in functions), stride=0x500)
        self.put(context + 0xB0, "2Q", header, len(functions))
        for source, shape in functions:
            self.build_function(context, nodes[source], source, shape, code, repeats, spare)
        for name, (address, _, _, default) in OPTIONS.items():
            self.put(address, "B" if name.endswith("-alo") else "I", default)
        assert self.call(PASS, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, context)),
                         count=900_000) == result
        assert self.get(result, "Q") == (0,) and self.scopes == 0
        output = {}
        for source, shape in functions:
            blocks, _ = self.functions[nodes[source]]
            rows = tuple(self.read_block_code(block) for block in blocks)
            if shape in ("flat", "nested"):
                rows = rows[0], tuple(row._replace(operands=row.operands[:-2]) for row in rows[1]), rows[2]
            output[source] = rows
        end, = self.get(stream + 0x20, "Q")
        log = bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")
        return output, self.get(state + 0x10, "2I"), log


def compare(image):
    probe = RevectorPassProbe(image)
    r = probe.register
    a = r("RAX")
    preheader = (
        Row("NOOP", 0x6000),
        Row("VADDPSYrr", 0x6001, (r("YMM1"), r("YMM1"), r("YMM0"))),
        Row("VADDPSrr", 0x6002, (r("XMM2"), r("XMM2"), r("XMM1"))),
        Row("JMP_1", 0x6003, ((SYMBOL, EXPRESSION),)),
    )
    vector = (
        Row("VADDPSYrr", 0x6100, (r("YMM0"), r("YMM1"), r("YMM2"))),
        Row("ADD64ri8", 0x6101, (a, a, (IMMEDIATE, 32))),
        Row("VMOVUPSYmr", 0x6102, (*probe.memory(1, 0), r("YMM0"))),
    )
    scalar = (Row("VADDSSrr", 0x6200, (r("XMM0"), r("XMM1"), r("XMM2"))),)
    code = preheader, vector, scalar
    live = {r("YMM1")[1], r("XMM2")[1]}
    widened, _ = model_block(probe, vector, model_strides(vector))
    assert widened[0]
    preheaders, _, _ = model_lanes(probe, (preheader,), live)
    optimized = preheaders[0], widened[1], scalar
    fixture = ((0x3200, "nested"), (0x1000, "cold"), (0x2800, "flat"), (0x8800, "empty"))
    sets = ((), fixture[:1], fixture[:2], fixture, fixture[::-1], ((0x4400, "empty"), (0x2800, "flat")))
    totals, samples = Counter(), []
    for functions, repeats, spare, initial in product(sets, (1, 2, 3), (0, 8), ((0, 0), (7, 3))):
        attempts, expected = [], {}
        accepted = 0
        for source, shape in sorted(functions):
            changed = shape in ("flat", "nested")
            expected[source] = optimized if changed else code
            accepted += changed
            if shape == "empty":
                continue
            for index in range(repeats):
                if shape == "nested":
                    attempts.append((source, "root"))
                if not changed or not index:
                    attempts.append((source, "pair"))
                attempts.extend(((source, "vector"), (source, "scalar")))
        counters = tuple(value + accepted for value in initial)
        log = b"".join(SUMMARY_PREFIX + fmt.replace(b"%zu", str(count).encode("ascii"))
                       for fmt, count in zip(FORMATS.values(), counters, strict=True)).decode("ascii")
        actual = probe.execute(functions, code, (live,) * len(vector), repeats, spare, initial)
        assert actual == (expected, counters, log), (functions, repeats, spare, initial, actual)
        assert probe.function_order == sorted(expected)
        assert probe.attempts == attempts, (functions, repeats, probe.attempts, attempts)
        totals.update(passes=1, functions=len(functions), loop_attempts=len(attempts),
                      optimized_loops=accepted, optimized_functions=accepted)
        if functions == fixture and repeats == 2 and spare == 0:
            samples.append(dict(initial_counts=initial, counters=counters, attempts=attempts, log=log))
    return dict(totals=dict(totals), samples=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
