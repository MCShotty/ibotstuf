"""Run two separately linked Windows callers through the original pass, writer, and host CPU."""

import argparse
from collections import defaultdict
import ctypes
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_opcodes import lookup_packed_opcode
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest, expected_byte
from .audit_intel_compiled_vectorizer_filter import CompiledFilter, profile
from .audit_intel_indexed_vectorizer_filter import RETURNS, link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_caller_layout import LOCAL_BRANCHES
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_loop_filter import EMPTY, GATES, SURVIVORS
from .audit_intel_vectorizer_relocated_calls import emit_rows, row_symbol
from .audit_intel_vectorizer_sibling_selection import PACKED_BODY, SiblingSelectionProbe
from .audit_intel_vectorizer_translation_metadata import place_caller
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import DESCRIPTORS, MASK64, RETURN
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


SOURCE = Path(__file__).with_name("fixtures") / "vectorizer_sequential_reads.S"
MODES = ("count_reads", "keep_last_read")
PE_BASE = 0x4000


class CompiledSiblings(SiblingSelectionProbe):
    def __init__(self, image):
        super().__init__(image)
        for site in RETURNS:
            self.machine.hook_add(UC_HOOK_CODE, self.returned_gate, begin=site, end=site)

    def returned_gate(self, machine, site, size, data):
        self.returned_gates.append((RETURNS[site], machine.reg_read(reg.UC_X86_REG_AL)))

    def run_linked(self, caller, helper, rvas, mode, *, until=RETURN, instruction_limit=9_000_000,
                   selection=None, expected_packed=None, expected_packed_body=None, block_profile=None):
        heads = tuple(i for i, parents in enumerate(caller.predecessors) if i in parents)
        assert heads == tuple(self.roles)
        visits, edges = block_profile if block_profile is not None else profile(caller, *heads)
        self.load = "VMOVSSrm"
        self.seed_arithmetic_defaults()
        self.function, self.blocks = CompiledFilter.prepare_with_profile(self, caller, helper, rvas, set(heads), visits, edges)
        if block_profile is not None:
            self.put(self.function + 0x1a8, "Q", visits[0])
            self.put(self.helper + 0x1a8, "Q", 3 * visits[heads[0]])
        self.visited, self.selected, self.lift_order, self.filter_results = [], [], [], []
        self.candidates, self.lowered_heads, self.checks = [], [], defaultdict(list)
        self.returned_gates = []
        self.results, self.invalidations, self.materializations, self.differences = [], [], [], []
        self.preheader_predecessors, self.stack_ops = [], []
        self.nested = self.supply_type = False
        self.preheader = self.blocks[3]
        leaf, = self.pointer_vector(self.helper + 0x3E0)
        original_helper = self.read_block_code(leaf)
        if selection is None:
            names = {row.instruction.opcode for fn in (caller, helper) for block in fn.blocks for row in block}
            flags = {name: self.image.get_qword_at_rva(DESCRIPTORS - 32 * self.opcodes[name] + 16) for name in names}
            eligible = {rvas["twice"]} if helper.screen_callee(flags).admitted else set()
            selection = caller.select_loops(flags, self.opcodes, eligible)
        self.put(leaf + 0x98, "Q", 3 * visits[heads[0]])
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, _, self.main = self.setup_native_module(self.context, self.stack_pointer, state=self.state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, until, count=instruction_limit)
        assert self.machine.reg_read(reg.UC_X86_REG_RIP) == until
        if until != RETURN:
            return
        assert self.machine.reg_read(reg.UC_X86_REG_RAX) == output
        assert self.get(output, "Q") == (0,) and self.module not in self.allocations and not self.locked
        selected = bool(selection.blocks)
        assert self.visited == [rvas[mode]] and self.selected == ([rvas[mode]] if selected else [])
        assert self.lift_order == ([self.helper, self.function] if selected else [])
        assert self.read_block_code(leaf) == original_helper
        packed = bool(self.lowered_heads) if expected_packed is None else expected_packed
        if selected:
            assert self.candidates == [selection.blocks] == [heads]
            assert self.checks["signature"] == ["memory_bases"]
            assert self.checks["load"] == (list(GATES.values()) if packed else list(GATES.values())[:3])
            assert self.filter_results == [SURVIVORS if packed else EMPTY]
        else:
            assert not (self.candidates or self.returned_gates or self.checks or self.filter_results)
        assert self.lowered_heads == ([heads[1]] if packed else [])
        assert self.results == self.invalidations == ([1] if packed else [])
        comparison = caller.blocks[heads[1]][-2].instruction
        assert comparison.opcode == "CMP64rr"
        bound = self.names[comparison.operands[1][1]]
        assert self.counts == ([("add", (MASK64, ("register", bound)))] if packed else [])
        layout = self.pointer_vector(self.function + 0x410)
        assert len(layout) == len(self.blocks) + (6 if packed else 0)
        opcodes = tuple(r.opcode for r in self.read_block_code(layout[-1])) if packed else ()
        if expected_packed_body is not None:
            assert packed and opcodes == expected_packed_body
        elif packed:
            operations = tuple(lookup_packed_opcode(row.instruction.opcode, 32, 256) for row in caller.blocks[heads[1]][1:-3])
            assert opcodes == (PACKED_BODY[0], *operations, *PACKED_BODY[1:])
        else:
            assert not opcodes
        return dict(caller_rva=rvas[mode], selected_loop_rvas=[caller.blocks[i][0].address for i in selection.blocks],
                    gates=dict(self.checks), lowered_loop_rvas=[caller.blocks[i][0].address for i in self.lowered_heads],
                    backedge_counts=self.counts, packed_instructions=opcodes, original_blocks=len(self.blocks),
                    returned_blocks=len(layout), worker_results=self.results, requested_helpers=0)

    def emit(self, encoder, cs, entry, helper, layout):
        blocks = self.pointer_vector(self.function + 0x410)
        groups = [[r for r in self.read_block_code(b) if r.opcode not in LOCAL_BRANCHES and r.opcode != "PHI"] for b in blocks]
        target, = {row_symbol(self, row) for group in groups for row in group if row.opcode == "CALL64pcrel32"}
        parts = []
        for group, offset in zip(groups, layout["offsets"], strict=True):
            part = emit_rows(self, encoder, cs, group, entry + offset, {target: ("twice", helper)})
            parts.append(dict(part, address=offset))
        body = place_caller(parts, layout)
        decoded = list(cs.disasm(body, entry))
        assert sum(ins.size for ins in decoded) == len(body)
        calls = [ins for ins in decoded if ins.mnemonic == "call"]
        assert len(calls) == 3 and all(ins.operands[0].imm == helper for ins in calls)
        loads = [ins for ins in decoded if ins.mnemonic == "vmovdqu" and ins.operands[1].type == capstone.x86.X86_OP_MEM]
        assert all(i.operands[1].size == 32 for i in loads)
        stack_loads = [ins for ins in loads if ins.operands[1].mem.base == capstone.x86.X86_REG_RSP]
        assert len(stack_loads) == sum(op == "restore" and name.startswith("YMM") for op, _, name in self.stack_ops)
        loads = [ins for ins in loads if ins.operands[1].mem.base != capstone.x86.X86_REG_RSP]
        assert len(loads) == len(self.lowered_heads)
        return dict(entry=entry, code=body.hex(), calls=[ins.address for ins in calls],
                    packed_loads=[ins.address for ins in loads], branches=layout["fixups"])


def without_call_displacements(code, start, decoder):
    normalized = bytearray(code)
    for ins in decoder.disasm(code, start):
        if ins.mnemonic == "call":
            assert ins.size == 5 and ins.bytes[0] == 0xE8
            offset = ins.address - start + 1
            normalized[offset:offset + 4] = bytes(4)
    return normalized


def check_hardware(work, memory, cases, *, packed_count_check=None, arithmetic_loads=16, observed_vector=0,
                   lane_result=None, float_inputs=None, array_results=None, preserved_vectors=(), packed_exit_lanes=None):
    assert 0 <= observed_vector < 16
    assert len(set(preserved_vectors)) == len(preserved_vectors)
    assert all(0 <= r < 16 and r != observed_vector for r in preserved_vectors)
    loads = [f"vmovdqu {32 * i}(%r12), %ymm{r}" for i, r in enumerate(preserved_vectors, 1)]
    stores = [f"vmovdqu %ymm{r}, {32 * i}(%r12)" for i, r in enumerate(preserved_vectors, 1 + len(preserved_vectors))]
    assembly = [".text", ".p2align 12", ".Lmapped:", '.incbin "numeric-image.bin"']
    (work / "numeric-image.bin").write_bytes(memory)
    fmaf = ctypes.CDLL("libm.so.6").fmaf
    fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
    for name, (entry, _) in cases.items():
        assembly.extend((".p2align 4", f".globl {name}", f".type {name},@function", f"{name}:",
                         "push %r12", "sub $32, %rsp", "mov %r8, %r12", "mov %rcx, %r9", "mov %rdx, %r8",
                         "mov %rsi, %rdx", "mov %rdi, %rcx", f"vpxor %xmm{observed_vector}, %xmm{observed_vector}, %xmm{observed_vector}",
                         *loads, f"call .Lmapped+{entry}", f"vmovdqu %ymm{observed_vector}, (%r12)", *stores,
                         "vzeroupper", "add $32, %rsp", "pop %r12", "ret", f".size {name}, .-{name}"))
    assembly.append('.section .note.GNU-stack,"",@progbits')
    (work / "abi.S").write_text("\n".join(assembly) + "\n")
    subprocess.run(["gcc", "-shared", "-fPIC", "abi.S", "-o", "numeric.so"], cwd=work, check=True)
    lib = ctypes.CDLL(str(work / "numeric.so"))
    passed, eight_lane = 0, {}
    alignments = (0, 4, 12, 28)
    for name, (_, packed) in cases.items():
        fn = getattr(lib, name)
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
        fn.restype = ctypes.c_uint64
        witnesses = 0
        for alignment in alignments:
            xs = (float_inputs(alignment) if float_inputs is not None else
                  [((5 * i + alignment + 3) % 19 + 1) / 16 for i in range(65)])
            max_count = 65
            assert len(xs) >= max_count
            expected = bytes(expected_byte(x, arithmetic_loads, fmaf, arithmetic=True) for x in xs[:max_count])
            if array_results is not None:
                assert lane_result is None
                results = array_results(xs, fmaf)
            else:
                results = xs if lane_result is None else [lane_result(x, fmaf) for x in xs]
            assert len(results) >= max_count
            original = bytearray(b"\xd1" * max(384, 96 + 4 * len(xs)))
            source = ctypes.create_string_buffer(len(original))
            start = 32 + (alignment - ctypes.addressof(source)) % 32
            struct.pack_into(f"<{len(xs)}f", original, start, *xs)
            ctypes.memmove(source, bytes(original), len(original))
            for count in range(max_count + 1):
                output, record = [ctypes.create_string_buffer(b"\xa5" * n, n) for n in (100, 48)]
                # Distinct words identify a swapped register, a lost upper half, or a stale value from another call.
                seeds = b"".join(struct.pack("<I", 0xA4000000 | r << 20 | alignment << 11 | count << 4 | lane)
                                 for r in preserved_vectors for lane in range(8))
                lane_memory = b"\xa5" * 48 + seeds + b"\xa5" * (len(seeds) + 16)
                lanes = ctypes.create_string_buffer(lane_memory, len(lane_memory))
                returned = fn(ctypes.byref(output, 16), ctypes.byref(source, start), count, ctypes.byref(record, 16), ctypes.byref(lanes, 16))
                stored, = struct.unpack_from("<Q", record.raw, 16)
                if packed and packed_count_check is not None:
                    packed_count_check(name, alignment, count, returned, stored)
                else:
                    assert returned == stored == count, (name, alignment, count, returned, stored)
                assert source.raw == original
                assert output.raw == b"\xa5" * 16 + expected[:count] + b"\xa5" * (84 - count)
                want = bytearray(b"\xa5" * 48)
                struct.pack_into("<Q", want, 16, stored)
                if name.startswith("keep_last_read") and count:
                    struct.pack_into("<f", want, 24, results[count - 1])
                assert record.raw == want
                wide = packed and count > 8 and count % 8 == 0
                values = results[count - 8:count] if wide else [results[count - 1] if count else 0.0] + [0.0] * 7
                if packed and count > 8 and packed_exit_lanes is not None:
                    values = packed_exit_lanes(xs, count, wide, values, fmaf)
                expected_lanes = struct.pack("<8f", *values)
                assert lanes.raw == b"\xa5" * 16 + expected_lanes + seeds + seeds + b"\xa5" * 16, (
                    name, alignment, count, lanes.raw[16:48].hex(), expected_lanes.hex())
                witnesses += int(wide)
                passed += 1
        eight_lane[name] = witnesses
    report = dict(hardware_calls=passed, input_lengths=[0, 65], alignments_mod_32=alignments, final_eight_lane_loads=eight_lane)
    if preserved_vectors:
        report.update(preserved_ymm_registers=list(preserved_vectors), full_register_checks=passed * len(preserved_vectors))
    return report


def audit(dll, work, tool):
    raw = dll.read_bytes()
    if digest(raw) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=raw, fast_load=True)
    encoder, writer, native = EmissionProbe(vendor), BranchFixupProbe(vendor), NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    raw_pe, image, rvas, sizes = link(work, source=SOURCE, modes=MODES)
    helper = decode_graph(tool, native, cs, image, rvas["twice"], sizes["twice"])
    assert tuple(helper.loads.values()) == tuple(rvas["offsets"] + i * 4 for i in range(16))
    mapped = image.get_memory_mapped_image()
    image_end = PE_BASE + len(mapped)
    high = (image_end + 0xFFF) & -0x1000
    memory = bytearray(high + 0x2000)
    memory[PE_BASE:image_end] = mapped
    cases, entries = {}, {}
    for i, mode in enumerate(MODES):
        caller = decode_graph(tool, native, cs, image, rvas[mode], sizes[mode])
        probe = CompiledSiblings(vendor)
        initialize_terminal_trap(probe, vendor)
        case = probe.run_linked(caller, helper, rvas, mode)
        code = image.get_data(rvas[mode], sizes[mode])
        case.update(source_bytes=code.hex(), placements={})
        entries[mode + "_source"] = PE_BASE + rvas[mode], False
        layout = check_layout(writer, cs, measure_blocks(probe, encoder), False, 1, True)
        normalized = []
        for side, base in (("below", 0x1000), ("above", high)):
            entry = base + i * 0x800
            emitted = probe.emit(encoder, cs, entry, PE_BASE + rvas["twice"], layout)
            body = bytes.fromhex(emitted["code"])
            assert len(body) <= 0x800 and (entry + len(body) <= PE_BASE or entry >= image_end)
            memory[entry:entry + len(body)] = body
            case["placements"][side] = emitted
            entries[mode + "_" + side] = entry, bool(probe.lowered_heads)
            normalized.append(without_call_displacements(body, entry, cs))
        assert normalized[0] == normalized[1]
        case["source_equal_except_call_displacements"] = normalized[0] == without_call_displacements(code, rvas[mode], cs)
        assert case["source_equal_except_call_displacements"] == (mode == "keep_last_read")
        cases[mode] = case
    return dict(sha256=REFERENCE_SHA256, linked_pe_sha256=digest(raw_pe), assembly_sha256=digest(SOURCE.read_bytes()),
                source_image_position=PE_BASE, linked_helper_rva=rvas["twice"], cases=cases, **check_hardware(work, memory, entries))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
