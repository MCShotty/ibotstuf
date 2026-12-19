"""Feed upstream LLVM register operands into Intel's vector allocator and compare the complete linked callers."""

import argparse
from collections import Counter
from functools import partial
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.vector_lift_operands import EXPRESSION_INDEX, IMMEDIATE_INDEX, lift_operands, llvm_lift_tables
from ibot.reference.vector_register_interference import VIRTUAL_BASE
from ibot.reference.x86_shortening import ANNOTATION_MARKER, IMMEDIATE
from .audit_intel_allocated_read_callers import compare
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_vector_register_discovery import additional_definitions, program
from .audit_intel_vector_register_intervals import IntervalProbe
from .audit_intel_vectorizer_instruction_lift import VectorizerInstructionProbe
from .audit_intel_vectorizer_lift_memory import Address, VectorizerLiftMemoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import DESCRIPTORS, OPCODE_COUNT
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


def compare_tables(vendor, tables):
    roots, descriptors = tables
    native = VectorizerInstructionProbe(vendor)
    assert roots == tuple(native.roots)
    assert descriptors.keys() == native.opcodes.keys() and len(descriptors) == OPCODE_COUNT
    checksum = hashlib.sha256()
    histogram = Counter()
    for name, number in sorted(native.opcodes.items()):
        address = DESCRIPTORS - 32 * number
        origin, _, definitions, reads, writes, index = struct.unpack_from("<3H2x2BH", read_rva(vendor, address, 32))
        count = reads + writes
        location = address + 2 * ((origin + 1) * 16 + index)
        registers = struct.unpack(f"<{count}H", read_rva(vendor, location, 2 * count)) if count else ()
        descriptor = descriptors[name]
        assert descriptor == (definitions, registers[:reads], registers[reads:]), name
        histogram[definitions] += 1
        checksum.update(json.dumps([name, *descriptor], separators=(",", ":")).encode() + b"\n")
    return dict(physical_registers=len(roots) - 1, opcodes=len(descriptors),
                explicit_definition_counts=dict(sorted(histogram.items())), descriptors_sha256=checksum.hexdigest(),
                register_roots_sha256=digest(struct.pack(f"<{len(roots)}H", *roots)))


def annotation_controls(vendor, tables):
    roots, descriptors = tables
    p = VectorizerLiftMemoryProbe(vendor)
    function, blocks, module, context, state = p.prepare_instructions(((),))
    p.seed_constants(module, context, state, {1, 4, 16})
    operations = (p.row("MOV64rr", 0x100, "R11", "R10"), p.row("ADD8rr", 0x104, "R11B", "R11B", "R10B"),
                  p.row("XCHG64rr", 0x108, "R10", "R11", "R10", "R11"), p.row("ADC64rr", 0x10c, "R10", "R10", "R11"),
                  p.encode(Address("R10", "R11", 4, 16), False, 64, 0x110, {}))
    suffix = ((ANNOTATION_MARKER, 0), (IMMEDIATE, 71), (IMMEDIATE, 73))
    rows = [row._replace(operands=(*row.operands, *suffix[:n])) for n in range(4) for row in operations]
    p.write_block_code(blocks[0], rows, 0)
    abstract = p.run_native_lift(function, module, context)
    block = p.read_tree(p.get(abstract, "Q")[0])[blocks[0]]
    nodes = p.read_vector(block + 0x10)
    for row, node in zip(rows, nodes, strict=True):
        result = lift_operands(row.operands, descriptors[row.opcode], roots)
        assert p.get(node + 0x110, "2I") == (result.primary, result.raw_definition)
        assert additional_definitions(p, node + 0x138) == result.additional
        assert p.read_vector(node + 0x1B8) == result.indices
    return dict(instructions=len(rows), suffix_lengths=list(range(4)), opcodes=[row.opcode for row in operations])


class DecodedOperandProbe(IntervalProbe):
    def __init__(self, image, tables):
        super().__init__(image)
        self.llvm_roots, self.llvm_descriptors = tables
        self.decoded = {}

    def decoded_operands(self, node):
        mc, = self.get(node + 0x38, "Q")
        opcode, _, _, operands = self.instruction(mc)
        descriptor = self.llvm_descriptors[opcode]
        result = lift_operands(operands, descriptor, self.llvm_roots)
        native = super().operand_accesses(node)
        assert (result.raw_definition, result.primary, result.additional, result.reads) == native, (opcode, result, native)
        assert result.indices == super().operand_indices(node), (opcode, result.indices)
        assert self.get(node + 0x160, "2Q") == (len(result.indices), len(descriptor.implicit_reads))
        self.decoded[node] = opcode, result
        return result

    def operand_accesses(self, node):
        result = self.decoded_operands(node)
        return result.raw_definition, result.primary, result.additional, result.reads

    def operand_indices(self, node):
        return self.decoded_operands(node).indices

    def report(self):
        counts, opcodes, examples = Counter(), Counter(), {}
        for opcode, result in self.decoded.values():
            opcodes[opcode] += 1
            counts.update(instructions=1, indices=len(result.indices), register_reads=len(result.reads),
                          virtual_reads=sum(r >= VIRTUAL_BASE for r in result.reads),
                          immediates=result.indices.count(IMMEDIATE_INDEX), expressions=result.indices.count(EXPRESSION_INDEX),
                          implicit_definitions=len(result.additional))
            if opcode in ("XCHG64rr", "DIV64r", "LEA64r", "ADC64ri8", "MOV16ri"):
                examples[opcode] = result._asdict()
        return dict(counts=dict(counts), opcodes=dict(sorted(opcodes.items())), examples=examples,
                    intervals=sum(map(len, self.predicted_ranges.values())))


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    tables = llvm_lift_tables(tool)
    catalog = compare_tables(vendor, tables)
    annotations = annotation_controls(vendor, tables)
    decoder, emitter, writer = NativeX86Decoder(vendor), EmissionProbe(vendor), BranchFixupProbe(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = (
        ("baseline", "rsi", 0, ()),
        ("exchange_and_lea", "rsi", 0, ("xchgq %r10, %r11", "xchgq %r10, %r11", "movw $0x1234, %r11w",
                                         "leaq 16(%r11,%r10,2), %r11")),
        ("flags", "rsi", 0, ("btq $3, %r11", "cmovnzq %r10, %r11", "adcq $0, %r11", "setnz %r11b")),
        ("stack_and_simd", "rsi", 0, ("pushq %r10", "popq %r10", "vpxor %xmm3, %xmm3, %xmm3")),
        ("eight_live", "r13", 8, ()),
        ("fifteen_live", "rsi", 15, ()),
    )
    variants, totals = {}, Counter()
    for name, base, pressure, prefix in cases:
        work = directory / name
        work.mkdir()
        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool,
                         probe_class=partial(DecodedOperandProbe, tables=tables), instruction_limit=16_000_000,
                         source_text=program(base, pressure, prefix), extra_evidence=lambda p: {"lift": p.report()})
        variants[name] = result
        totals.update(result["lift"]["counts"])
        totals.update(intervals=result["lift"]["intervals"], matched_bytes=sum(o["bytes"] for o in result["outputs"]),
                      placements=len(result["outputs"]), hardware_calls=result["hardware_calls"])
    assert variants["exchange_and_lea"]["lift"]["opcodes"]["XCHG64rr"] == 2
    return dict(sha256=REFERENCE_SHA256, tables=catalog, annotation_controls=annotations, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
