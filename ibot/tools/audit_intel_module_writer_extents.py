"""Replay native block writing and function extents in one writer context."""

import argparse
from collections import Counter
from collections.abc import Mapping
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ

from ibot.reference.function_order import ProfiledFunction, function_emission_order
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, NOP_BYTES, NOP_TABLE
from .audit_intel_branch_layout import DONE as PLACED, START as PLACE
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import CONTROLLER, OPTIONS, OPTION_RECORDS, ORIGINAL_BASE, WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_module_writer_layout import FRAGMENT_MODE, ModuleBlockOrderProbe
from .audit_intel_optimized_static_execution import BASES, execute, write_and_read
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_static_image_emission import StaticEmissionProbe, align
from .audit_intel_thunk_function_records import RECORD_SIZE
from .audit_intel_thunk_layout_offsets import DONE as BOUND, ENTRY as BIND
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import OPCODE_COUNT, map_ranges


APPEND, APPENDED = 0x1569AD, 0x157877
INITIAL_PLACEMENT = (0x1553C9, PLACE)
RANGES = {
    "place_global_block_vector": (PLACE, PLACED),
    "append_function_blocks_and_finish_regions": (APPEND, APPENDED),
    "assign_region_to_function_layout_row": (0x142F70, 0x14306B),
    "bind_layout_extents_to_metadata": (BIND, BOUND),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x1555B4, "mov", "rcx, qword ptr [rax + 0x228]"), (0x156F6A, "call", "0x142f70"),
        (0x156FCE, "mov", "qword ptr [rcx + 0x18], r8"), (0x1570A9, "call", "0xd9c30"),
        (0x1577AA, "call", "0x142f70"), (0x15A135, "mov", "dword ptr [rax + 0x38], edx"),
        (0x15A160, "mov", "dword ptr [rax + 0x40], edx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return ranges


def padding_limit_map(values):
    return values if isinstance(values, Mapping) else dict.fromkeys(values, 1)


class ModuleByteWriterProbe(ModuleBlockOrderProbe):
    code_ranges = {**ModuleBlockOrderProbe.code_ranges, **RANGES, "initial_module_block_positions": INITIAL_PLACEMENT}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((NOP_TABLE, NOP_TABLE + 9 * 15 + 10),), UC_PROT_READ, reuse_pages=True)
        self.put(OPTIONS + 0x218, "2Q", OPTION_RECORDS + 0x100, OPTION_RECORDS + 0x140)
        self.put(OPTION_RECORDS + 0x130, "I", 0)
        self.put(OPTION_RECORDS + 0x170, "i", DEFAULT_THRESHOLD)

    def seed_encoded_blocks(self, layout, bodies, optional_alignments):
        limits = padding_limit_map(optional_alignments)
        begin, end = self.get(CONTROLLER + 0x228, "2Q")
        assert end - begin == 8 * len(layout) and layout
        blocks = self.get(begin, f"{len(layout)}Q")
        descriptors = self.read_tree(self.get(CONTROLLER + 0x368, "Q")[0])
        instructions, labels = [], []
        for key, block in zip(layout, blocks, strict=True):
            boundary, body = bodies[key]
            vector = self.reserve(32 * len(body)) if body else 0
            label = self.reserve(0x28)
            self.put(block, "3Q", vector, vector + 32 * len(body), vector + 32 * len(body))
            self.put(block + 0x68, "2Q", self.function_records[key[0]], label)
            self.put(block + 0x90, "2I", boundary, limits.get(key, 0))
            self.put(self.function_records[key[0]] + 0x2B, "B", 2)
            size = 0
            for i, (opcode, code) in enumerate(body):
                descriptor, buffer = self.reserve(0x48), self.reserve(len(code))
                instruction = vector + 32 * i
                self.put(instruction, "I", opcode)
                self.machine.mem_write(buffer, code)
                self.put(descriptor + 0x10, "3Q", buffer, len(code), len(code))
                instructions.append((instruction, descriptor))
                size += len(code)
            self.put(descriptors[block] + 4, "2I4x2Q", boundary, 0, size, 0)
            labels.append(label)
        head = self.reserve((1 + len(instructions)) * NODE_SIZE)
        put_address_tree(self, head, instructions)
        self.put(CONTROLLER + 0x358, "2Q", head, len(instructions))
        return blocks, descriptors, labels

    def prepare_output(self, layout, bodies, rebase, capacity, *, optional_alignments=()):
        records = self.seed_encoded_blocks(layout, bodies, optional_alignments)
        storage = self.reserve(capacity) if capacity else 0
        self.put(WRITER + 0x20, "3Q", storage, storage, storage + capacity)
        empty = self.reserve(NODE_SIZE)
        put_address_tree(self, empty, ())
        self.put(CONTROLLER + 0x248, "2Q", empty, 0)
        self.put(CONTROLLER + 0x60, "Q", 0)
        self.put(CONTROLLER + 0x2B0, "2Q", LAYOUT_BASE, LAYOUT_BASE - rebase)
        self.put(FRAME + 0x278, "Q", CONTROLLER + 0x228)
        self.put(FRAME + 0x298, "Q", CONTROLLER + 0x368)
        self.run_span(*INITIAL_PLACEMENT)
        return records

    def append_output(self):
        previous = len(self.diagnostics)
        self.run_span(PLACE, PLACED, instruction_limit=400_000)
        self.run_span(APPEND, APPENDED, instruction_limit=400_000)
        assert len(self.diagnostics) == previous

    def verify_output(self, layout, fragments, bodies, rebase, records, *, positions=None):
        blocks, descriptors, labels = records
        expected, run_starts, jump_pads = bytearray(), [], 0
        active = None
        for key, block, label in zip(layout, blocks, labels, strict=True):
            boundary, body = bodies[key]
            start = align(len(expected), boundary) if positions is None else positions[key]
            gap = start - len(expected)
            jump = bytes((0xEB, gap - 2)) if gap > DEFAULT_THRESHOLD else b""
            full, remainder = divmod(gap - len(jump), 10)
            expected.extend(jump + NOP_BYTES[10] * full + NOP_BYTES[remainder])
            jump_pads += bool(jump)
            native_gap, size, native_start = self.get(descriptors[block] + 8, "I4x2Q")
            assert (native_gap, native_start) == (gap, start)
            assert self.get(label + 8, "I12xQ") == (0x1000, LAYOUT_BASE + start)
            content = b"".join(code for _, code in body)
            assert len(content) == size
            region = key[0], fragments[key[0]][key[1]]
            if region != active:
                run_starts.append((region, start))
                active = region
            expected.extend(content)
        begin, end, limit = self.get(WRITER + 0x20, "3Q")
        assert begin <= end <= limit and end - begin == len(expected)
        binary = bytes(self.machine.mem_read(begin, end - begin))
        assert binary == expected

        limits = [start for _, start in run_starts[1:]] + [len(binary)]
        extents = {key: (start, end) for (key, start), end in zip(run_starts, limits, strict=True)}
        for row, address in zip(self.rows(CONTROLLER + 0x28, 0x58), self.emission.emitted, strict=True):
            for fragment in range(2):
                start, stop = extents.get((address, fragment), (0, 0))
                assert self.get(row + 0x20 + 16 * fragment, "2Q") == (start, stop - start)
        self.run_span(BIND, BOUND, instruction_limit=400_000)
        metadata = {}
        for row, address in zip(self.rows(WRITER + 0x60, RECORD_SIZE), self.emission.emitted, strict=True):
            assert self.get(row + 8, "I") == (address - ORIGINAL_BASE,)
            for fragment in range(2):
                actual = self.get(row + 0x38 + 8 * fragment, "2I")
                extent = extents.get((address, fragment))
                assert actual == (tuple(position + rebase for position in extent) if extent else (0, 0))
                if extent:
                    metadata[address, fragment] = actual
        return binary, metadata, jump_pads

    def write(self, layout, fragments, bodies, rebase, capacity):
        records = self.prepare_output(layout, bodies, rebase, capacity)
        self.append_output()
        return self.verify_output(layout, fragments, bodies, rebase, records)


def instructions(encoder):
    names = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    tokens = (('NOOP', (), b"\x90"), ('RET64', (), b"\xc3"),
              ('MOV64rr', ((REGISTER, 0x36), (REGISTER, 0x33)), bytes.fromhex("4889c1")))
    rows = []
    for name, operands, expected in tokens:
        opcode = names[name]
        encoder.set_instruction(opcode, operands)
        data, fixup = encoder.encode()
        assert data == expected and fixup is None
        rows.append((opcode, data))
    return rows


def compare(image):
    writer, encoder, pe_writer = ModuleByteWriterProbe(image), EmissionProbe(image), StaticEmissionProbe(image)
    nop, ret, mov = instructions(encoder)
    addresses = tuple(ORIGINAL_BASE + 0x1000 + 0x20 * i for i in range(3))
    indices = dict(zip(addresses, (1, 0, 2), strict=True))
    rows = tuple(ProfiledFunction(address, indices[address], 100, 1.0) for address in addresses)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for tags, mode, reorder, rebase, boundary in product(
        (((0, 0, 1), (0, 1), (0, 0)), ((0,), (0, 0), (0,))), (0, 1), (False, True), (0, 0x80), (1, 16, 64),
    ):
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, "I", mode)
        actual = writer.emit(writer.seed_functions(rows), (), reorder)
        assert actual == function_emission_order(indices, (), reorder=reorder)
        fragments = dict(zip(addresses, tags, strict=True))
        layout, diagnostics = writer.flatten(fragments)
        bodies = {}
        for address, i in layout:
            group = fragments[address]
            fragment = group[i]
            terminal = fragment not in group[i + 1:]
            body = (nop,) * (i + 1)
            if terminal:
                body += (mov, ret) if fragment == 0 else (ret,)
            bodies[address, i] = (boundary, body)
        binary, metadata, jumps = writer.write(layout, fragments, bodies, rebase, capacity=0x400 if mode else 0)
        static, _, static_rva, image_hash = write_and_read(pe_writer, binary, (), b"\xc3", ((0, 1),), 1, 0x1000, 0x200)
        assert static == binary
        for (_, fragment), (start, _) in metadata.items():
            for base in BASES:
                acc, arg = 0x123456789ABCDEF, 19
                actual = execute(static, base + static_rva, zero_flag=False, accumulator=acc, argument=arg, entry_offset=start - rebase)
                assert actual == (acc, acc if fragment == 0 else arg)
                totals["executed_entries"] += 1
        totals.update(images=1, blocks=len(layout), bytes=len(binary), extents=len(metadata), jump_padding=jumps,
                      secondary_extents=sum(fragment for _, fragment in metadata), initial_diagnostics=diagnostics)
        digest.update(repr(tuple(metadata.items())).encode("ascii") + bytes.fromhex(image_hash))
        if boundary == 64 and mode and reorder and not rebase:
            witnesses.append(dict(extents=[(addr - ORIGINAL_BASE, frag, pair) for (addr, frag), pair in metadata.items()],
                                  block_tags=tags, jump_pads=jumps, file_sha256=image_hash))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["module-writer-layout.json", "block-alignment.json", "thunk-layout-offsets.json"],
                  fixtures=["synthetic code and supplied block alignment requests", "native functions and block descriptor tables in one writer",
                            "pre-encoded x86 instructions without symbolic fixups", "PE output and execution at two emulated bases"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
