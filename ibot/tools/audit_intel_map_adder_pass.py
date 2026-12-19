"""Replay the original MAPAdder pass through serial function scheduling."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_ext_tsp_inputs import NO_THREADS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_map_adder_annotations import POINTER_MASK, MapAdderAnnotationProbe
from .audit_intel_map_adder_records import ANNOTATION_TAG, CALLBACK, SKIP_LEA, WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_prefetch import RANGES as PREFETCH_RANGES, SUMMARY_TABLE
from .audit_intel_split_scheduler import BATCHES
from .audit_intel_x86_shortening import map_ranges


RUN, FORMAT, SCOPE_START, SCOPE_END = 0x388B80, 0x28FE70, 0x57D9E0, 0x57D9A0
PASS_NAME = b"AngelFireMAPAdder"
RANGES = {
    "run_memory_access_profile_pass": (RUN, 0x388D4F),
    "copy_pass_callback": (0x388F30, 0x388F46),
    "invoke_pass_callback": (0x388F50, 0x388F59),
    **{name: PREFETCH_RANGES[name] for name in (
        "initialize_serial_scheduler", "initialize_scheduler_batch_count", "calculate_and_dispatch_function_batches",
        "run_function_range", "destroy_scheduler_callable", "release_event_name", "append_prefetch_summary",
    )},
}
DATA = ((0x1902A50, 0x1902A60), (0x1753750, 0x1753760), (0x1F119E8, 0x1F11A1A), (0x1FAB118, 0x1FAB136))
FIXTURES = (
    (), ((0x4000, ()),), ((0x5000, ((2, 0),)),),
    ((0x9000, ((37, 1),)), (0x1000, ((UNKNOWN_COUNT, 3), (0x100000012, 2))), (0x5000, ())),
    ((0x9000, ((4, 2),)), (0x1000, ((0, 1), (0xFFFFFFFF, 1))), (0x5000, ((0x100000001, 2),))),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x388BAD], 1) == CALLBACK
    assert image.get_string_at_rva(rip_target(instructions[0x388C01], 1)) == PASS_NAME
    assert image.get_string_at_rva(rip_target(instructions[0x388CE3], 1)) == b" modified %zu Functions.\n"
    assert rip_target(instructions[0x388BA6], 1) == BATCHES
    assert rip_target(instructions[0x20C2F0], 0) == NO_THREADS and instructions[0x20C2F0].operands[1].imm == 1
    assert rip_target(instructions[0x20C3F3], 0) == BATCHES and instructions[0x20C3F3].operands[1].imm == 20
    for site, mnemonic, operands in (
        (0x388C82, "mov", "edx, 2"), (0x388C8A, "call", "0x3208d0"),
        (0x388F54, "jmp", "0x388570"), (0x320CD3, "call", "0x320f50"),
        (0x321063, "call", "qword ptr [rax + 0x10]"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, default_no_threads=True, default_batches=20,
                fixtures=["decoded functions and symbolic memory operands in source-address order",
                          "native annotation arena and BinaryContext name index",
                          "timing scope callbacks, runtime allocation and diagnostic formatting"])


class MapAdderPassProbe(MapAdderAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        services = {SCOPE_START: self.open_scope, SCOPE_END: self.close_scope, FORMAT: self.format_summary}
        native = tuple(span for name, span in RANGES.items() if not name.startswith("initialize_"))
        map_ranges(self.machine, image, (*native, *((site, site + 1) for site in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*DATA, (CALLBACK, CALLBACK + 48), (SUMMARY_TABLE, SUMMARY_TABLE + 16)),
                   UC_PROT_READ, reuse_pages=True)
        for address, size in ((CALLBACK, 6), (SUMMARY_TABLE, 2)):
            slots = struct.unpack(f"<{size}Q", read_rva(image, address, size * 8))
            self.put(address, f"{size}Q", *(slot - image.OPTIONAL_HEADER.ImageBase for slot in slots))
        self.machine.mem_map(NO_THREADS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(NO_THREADS, "B", 1)
        self.put(BATCHES, "I", 20)
        for site, callback in services.items():
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.note_function, begin=WORKER, end=WORKER)

    def open_scope(self, uc, address, size, data):
        text, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert length == len(PASS_NAME) and bytes(uc.mem_read(text, length)) == PASS_NAME
        assert self.scope == 0
        self.scope = 1
        self.scope_count += 1

    def close_scope(self, uc, address, size, data):
        assert self.scope == 1
        self.scope = 0

    def format_summary(self, uc, address, size, data):
        format_object, buffer, capacity = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        template, modified = self.get(format_object + 8, "QI")
        assert self.image.get_string_at_rva(template) == b" modified %zu Functions.\n"
        output = f" modified {modified} Functions.\n".encode("ascii")
        assert len(output) < capacity
        uc.mem_write(buffer, output + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(output))

    def note_function(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_RDX)
        assert uc.reg_read(UC_X86_REG_RCX) == self.pass_state and self.scope == 1
        self.visit_order.append(self.get(function - 8, "Q")[0])

    def run_pass(self, state, error, context):
        self.pass_state = state
        self.scope, self.scope_count, self.visit_order = 0, 0, []
        at = self.call(RUN, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, error), (UC_X86_REG_R8, context)), count=400_000)
        assert at == error and self.get(error, "Q") == (0,) and self.scope == 0

    def prepare_functions(self, source, context, groups):
        owned, = self.get(source + 0x3E0, "Q")
        stride = 0x500
        tree = self.reserve(stride)
        for _ in groups:
            self.reserve(stride)
        functions = put_address_tree(self, tree, tuple((address, 0) for address, _ in groups), stride=stride)
        self.put(context + 0xB0, "2Q", tree, len(groups))
        for address, blocks in groups:
            function = functions[address]
            self.machine.mem_write(function, bytes(self.machine.mem_read(source, 0x440)))
            self.put(function + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
            owned += 8 * len(blocks)
        return functions

    def execute(self, name, section, lookup, address, groups, width, initial):
        counts = tuple(block for _, layout in groups for block in layout)
        source, state, _, data, instructions = self.prepare_inputs(
            name, section, lookup, counts, width, initial, with_profile=False,
        )
        context, = self.get(source + 0xA0, "Q")
        functions = self.prepare_functions(source, context, groups)
        _, cleanup, sentinel, _ = self.prepare_owner_arena(instructions)
        stream, buffer, error = self.reserve(0x40), self.reserve(0x200), self.reserve(8)
        self.put(context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x200, buffer)
        self.put(error, "Q", 0x1234)
        self.put(SKIP_LEA, "B", 1)
        self.run_pass(state, error, context)
        assert self.scope_count == bool(groups) and self.visit_order == sorted(functions)
        profiled = [i for i, layout in groups if address is not None and any(length for _, length in layout)]
        native_flags = [i for i, function in functions.items() if self.get(function + 0x102, "B")[0]]
        assert native_flags == sorted(profiled)
        owners, records = set(), 0
        expected_counts = [count for count, length in counts for _ in range(length)]
        for code, count in zip(instructions, expected_counts, strict=True):
            operands = self.instruction(code)[3]
            if not name.startswith(b"DATAat"):
                assert len(operands) == 6
                continue
            marker, (kind, annotation) = operands[6:]
            assert marker == (MARKER, 0) and kind == IMMEDIATE and annotation >> 56 == ANNOTATION_TAG
            owner = annotation & POINTER_MASK
            rows, capacity = self.records(owner, data)
            assert capacity == 4 and owner not in owners
            owners.add(owner)
            weight = 0 if count == UNKNOWN_COUNT else count & 0xFFFFFFFF
            assert rows == (() if address is None else ((address, weight),))
            records += len(rows)
        modified = (initial + len(profiled)) & 0xFFFFFFFF
        assert set(self.registered(cleanup, sentinel)) == owners and self.get(state + 0x10, "I") == (modified,)
        end, = self.get(stream + 0x20, "Q")
        summary = bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")
        assert summary == f"IBOT-INFO: AngelFireMAPAdder modified {modified} Functions.\n"
        return tuple(self.visit_order), native_flags, len(owners), records, summary


def compare(image):
    probe = MapAdderPassProbe(image)
    data = ((b"DATAat0x1234", b".rdata", True, 0x1234), (b"DATAat0x1234", b".data", True, None),
            (b"DATAat0x1234", b".rdata", False, None), (b"DATAat0x123Z", b".rdata", True, None),
            (b"DATABt0x1234", b".rdata", True, None))
    cases, visits, records, witnesses = 0, 0, 0, []
    for (name, section, lookup, address), groups, width, initial in product(data, FIXTURES, (4, 8), (0, 0xFFFFFFFF)):
        order, flags, owners, appended, summary = probe.execute(name, section, lookup, address, groups, width, initial)
        cases += 1
        visits += len(order)
        records += appended
        if groups == FIXTURES[-1] and width == 8 and initial == 0:
            witnesses.append(dict(name=name.decode("ascii"), section=section.decode("ascii"), lookup=lookup,
                                  visit_order=order, profiled_functions=flags, owners=owners, records=appended, log=summary))
    return dict(cases=cases, function_visits=visits, records=records, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    payload = args.dll.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=payload, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
