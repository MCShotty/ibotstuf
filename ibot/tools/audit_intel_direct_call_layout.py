"""Trace native call counts through function ordering and direct calls into moved blocks."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.function_order import CallSample, FunctionNode, ProfiledFunction, normalize_call_graph
from .audit_intel_direct_call_profiles import CALLEE, CALLER, ModuleProfileProbe
from .audit_intel_ext_tsp_inputs import RANGES as SIZE_RANGES
from .audit_intel_function_data_emission import SHIMS as EMISSION_SERVICES
from .audit_intel_function_order_pipeline import CONSTRUCT, INVALID_INDEX, NativeFunctionOrderPipeline, verify_placement
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_jump_validation import BC, TABLE
from .audit_intel_inline_call_graph import NativeCallGraphBuilder
from .audit_intel_inline_late_cfg import REPAIR, encode_rows
from .audit_intel_inline_traversal import CALL_PROFILE_NAME, RANGES as TRAVERSAL_RANGES
from .audit_intel_module_layout import GRAPH_DEFAULTS, SUPPORT
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import FunctionImage, ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profile_nop_flow import LOCK, UNLOCK
from .audit_intel_secondary_entry_layout import run_function
from .audit_intel_secondary_entry_ordinals import INSERT
from .audit_intel_split_profile_call_graph import METHODS as CALL_METHODS, RANGES as CALL_RANGES
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe, initialize_encoder
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, SUBTARGET, map_ranges


class CallLayoutProbe(NativeFunctionOrderPipeline, NativeCallGraphBuilder, ModuleProfileProbe):
    heap_size, max_allocation_size = 0x50000, 0x20000
    install_encoder = initialize_encoder
    context = BC
    stack_pointer = 0x672F008

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(self.stack_pointer & -0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.install_call_graph_builder(image)
        self.install_function_order_pipeline(image)
        self.install_encoder(image)
        map_ranges(self.machine, image, (*SUPPORT, *CALL_RANGES.values(), *SIZE_RANGES.values(), TRAVERSAL_RANGES["destroy_heap"]), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CALL_PROFILE_NAME, CALL_PROFILE_NAME + 12),), UC_PROT_READ, reuse_pages=True)
        fill = EMISSION_SERVICES["zero"]
        self.machine.mem_write(fill, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=fill, end=fill)
        for table, slot, target in CALL_METHODS:
            self.put(table + slot, "Q", target)

    def vector(self, pointer, step=None):
        if step is None:
            return ModuleProfileProbe.vector(self, pointer)
        return NativeFunctionOrderPipeline.vector(self, pointer, step)

    def registry_lock(self, vm, site, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) in (BUILDER + 0x198, BC + 0x328)
        assert self.locked == (site == UNLOCK)
        self.locked = site == LOCK

    def prepare_owners(self, bodies):
        super().prepare_owners(bodies)
        arg, result = self.reserve(8), self.reserve(16)
        for start, primary in self.primary.items():
            self.put(arg, "Q", primary)
            assert self.invoke(INSERT, BC + 0x2E8, result, arg) == result
            node, = self.get(result, "Q")
            self.put(node + 0x18, "Q", self.functions[start])
            self.put(self.functions[start] + 0x290, "I", INVALID_INDEX)
        self.put(BC + 0x3B0, "Q", ENCODER)
        self.put(BC + 0x3D0, "Q", SUBTARGET)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)

    def resolve_call_entry(self, symbol):
        out = self.reserve(8)
        owner = self.invoke(CALL_RANGES["find_function_for_symbol"][0], BC, symbol, out)
        assert owner and not self.locked
        ordinal, = self.get(out, "Q")
        address, = self.get(owner + 0x60, "Q")
        blocks = self.vector(owner + 0x410)
        if ordinal == 0:
            assert self.get(blocks[0] + 0x70, "Q") == (symbol,)
            return address, 0
        for i, block in enumerate(blocks):
            label, = self.get(block + 0x70, "Q")
            if self.invoke(0x29C6B0, owner, label) == symbol:
                return address, i
        raise AssertionError("Registered call symbol has no block in the output layout")

    def order_functions(self, sizes, calls, writer):
        addresses = tuple(self.functions)
        rows = tuple(ProfiledFunction(addr, None, self.get(self.functions[addr] + 0x1A8, "Q")[0], 1.0) for addr in addresses)
        nodes = tuple(FunctionNode(sizes[addr], row.count) for addr, row in zip(addresses, rows, strict=True))
        expected = normalize_call_graph(nodes, calls)
        owners = self.functions
        self.functions = tuple(owners[addr] for addr in addresses)
        try:
            self.pass_state = self.reserve(0xD0)
            args = ((x86.UC_X86_REG_RCX, self.pass_state + 0x10),)
            assert self.call(CONSTRUCT, args, count=10_000) == self.pass_state + 0x10
            clusters, placement = self.order_prepared(rows, GRAPH_DEFAULTS)
            result = verify_placement(self, writer, (0, 1), expected, rows, clusters, placement)
        finally:
            self.functions = owners
        return result.emitted, [group.functions for group in clusters]


def encode_module(probe, encoder):
    bodies, transfers, fragments = {}, {}, {}
    for start, owner in probe.functions.items():
        blocks = probe.vector(owner + 0x410)
        fragments[start] = (0,) * len(blocks)
        symbols = {probe.get(block + 0x70, "Q")[0]: (start, i) for i, block in enumerate(blocks)}
        for i, block in enumerate(blocks):
            key = start, i
            alignment, = probe.get(block + 0x90, "I")
            encoded = []
            for row, opcode, code, fixup in encode_rows(probe.read_block_code(block), encoder, probe.opcodes):
                if fixup is not None:
                    arg, = (value for kind, value in row.operands if kind == SYMBOL)
                    symbol, = probe.get(arg + 0x10, "Q")
                    condition = None
                    if row.opcode == "CALL64pcrel32":
                        assert start == CALLER and symbol == probe.call_symbol
                        target = probe.resolve_call_entry(symbol)
                    else:
                        assert row.opcode.startswith(("JCC_", "JMP_"))
                        target = symbols[symbol]
                        if row.opcode.startswith("JCC_"):
                            condition = next(value for kind, value in row.operands if kind == IMMEDIATE)
                    transfers[key, len(encoded)] = target, opcode, code, fixup, condition
                encoded.append((opcode, code))
            bodies[key] = alignment, tuple(encoded)
    return bodies, transfers, fragments


def block_padding_limits(probe):
    limits = {}
    for address, owner in probe.functions.items():
        for index, block in enumerate(probe.vector(owner + 0x410)):
            maximum, = probe.get(block + 0x94, "I")
            if maximum:
                limits[address, index] = maximum
    return limits


class CheckedImage(NamedTuple):
    translation: FunctionImage
    code: bytes
    file_sha256: str
    callee_positions: dict
    call_site: int | None
    call_target: int | None
    displacement: int | None
    comparisons: int


def check_image(source, call_at, entry, order, has_call, bodies, transfers, fragments, writer, pe_writer, cs, *,
                padding_limits=()):
    layout, warnings = writer.flatten(fragments)
    assert not warnings
    output = writer.write_with_fixups(layout, fragments, bodies, transfers, optional_alignments=padding_limits)
    source_offsets = {a: a - TABLE for a in source}
    section_rva = TABLE - BASES[0]
    extents = tuple((source_offsets[a], source_offsets[a] + len(body)) for a, body in source.items())
    baseline = (b"\x90" * source_offsets[CALLEE] + source[CALLEE]).ljust(source_offsets[CALLER], b"\x90") + source[CALLER]
    binary, entry_rva, static, image_hash = write_linked_image(
        pe_writer, cs, output, baseline, extents, entry_offset=source_offsets[CALLER], section_alignment=section_rva)
    assert entry_rva == CALLER - BASES[0]
    positions = {old: output.positions[CALLEE, i] for i, old in enumerate(order)}
    instructions = tuple(cs.disasm(binary, static))
    assert sum(ins.size for ins in instructions) == len(binary)
    calls = [ins for ins in instructions if ins.mnemonic == "call"]
    assert len(calls) == int(has_call)
    site, target, distance = None, None, None
    nested = {}
    if has_call:
        inst, = calls
        site, target = inst.address - static, positions[entry]
        assert site == output.positions[CALLER, 0] + call_at and inst.operands[0].imm == static + target
        distance = target - (site + inst.size)
        assert int.from_bytes(inst.bytes[1:], "little", signed=True) == distance
        nested[output.positions[CALLER, 0]] = site + inst.size
    src_entries = [source_offsets[CALLER], *(source_offsets[CALLEE] + old for old in positions)]
    dst_entries = [output.positions[CALLER, 0], *positions.values()]
    comparisons = 0
    for base in BASES:
        original = run_function(baseline, src_entries, base=base + section_rva,
                                nested_returns={src_entries[0]: src_entries[0] + call_at + 5})
        emitted = run_function(binary, dst_entries, base=base + static,
                               nested_returns=nested)
        assert original == emitted
        for i, registers in enumerate(emitted):
            callee_offset = (entry, *positions)[i // 4]
            zero_flag = (i % 4) >= 2
            selected = 2 if callee_offset == 2 or (callee_offset == 0 and zero_flag) else 3
            assert registers[0] == registers[selected]
        comparisons += len(emitted)
    return CheckedImage(output, binary, image_hash, positions, site, target, distance, comparisons)


def compare(image, *, on_image=None, register_both=False):
    probe, decoder = CallLayoutProbe(image), NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    encoder = EmissionProbe(image)
    writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for prefix, entry, variant, external, infer in product((1, 2), (0, 2, 6), ("missing", "zero", "sampled", "above_entry"),
                                                          (23, 180, 12_000), (False, True)):
        registered = (2, 6) if register_both else ((entry,) if entry else ())
        source, call_at, states, count = probe.profile(decoder, regs, cs, prefix, entry, variant, external, infer,
                                                      registered=registered)
        probe.active_owner = probe.functions[CALLEE]
        order, blocks = probe.order_blocks(states[CALLEE])
        block_weight, = states[CALLER]["block_counts"]
        writer.put(FRAGMENT_MODE, "I", 1)
        functions, clusters = probe.order_functions({a: len(b) for a, b in source.items()},
                                                    (CallSample(1, 0, block_weight, call_at),), writer)
        probe.repair_blocks(blocks, registered)
        probe.call(REPAIR, ((x86.UC_X86_REG_RCX, probe.functions[CALLER]),), count=120_000)
        bodies, transfers, fragments = encode_module(probe, encoder)
        assert len(transfers) == 2
        checked = check_image(
            source, call_at, entry, order, True, bodies, transfers, fragments, writer, pe_writer, cs,
            padding_limits=block_padding_limits(probe))
        if on_image is not None:
            on_image(probe, encoder, functions, source, entry, registered, checked)
        distance = checked.displacement
        positions = checked.callee_positions
        totals["execution_pairs"] += checked.comparisons
        arc, = probe.graph.arcs
        record = dict(prefix=prefix, call_entry=entry, profile=variant, external=external, inference=infer,
                      call_annotation=count, caller_block_count=block_weight, arc_weight=arc.weight,
                      clusters=clusters, functions=functions, block_order=order, callee_positions=positions,
                      call_at=checked.call_site, target=checked.call_target, displacement=distance, output=checked.code.hex(),
                      image_sha256=checked.file_sha256)
        totals.update(images=1, forward_calls=int(distance >= 0), backward_calls=int(distance < 0),
                      secondary_calls=int(bool(entry)), merged_pairs=int(len(clusters) == 1),
                      annotated_calls_with_other_arc_weight=int(count is not None and count != arc.weight),
                      moved_target_blocks=int(positions[entry] - positions[0] != entry),
                      native_fixups=len(checked.translation.fixups))
        digest.update(repr(record).encode("ascii"))
        if prefix == 1 and entry in (0, 6) and variant == "sampled" and external != 180:
            examples.append(record)
    assert totals["forward_calls"] and totals["backward_calls"] and totals["moved_target_blocks"]
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=examples)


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
    result = dict(sha256=digest, components=["direct-call-profiles.json", "function-order-pipeline.json", "module-writer-relocations.json"],
                  fixtures=["two original CFG objects throughout raw profiling, normalization, callee block ordering and default HFSort",
                            "writer context seeded from assigned indices and symbol identities; shared native relocation queue and PE writer",
                            "two constructed x64 functions and branch profiles; both primary entries and both callee arms executed"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
