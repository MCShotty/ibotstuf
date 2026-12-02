"""Execute native Intel promotion guards and their fallbacks from a private PE image."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import x86_const as x86

from ibot.reference.function_order import ProfiledFunction
from .audit_intel_branch_layout import RIP_METHODS
from .audit_intel_decoded_call_promotion import MODULE_RVA, call_operands, compare as compare_selection
from .audit_intel_decoded_promotion_guards import GuardReplay
from .audit_intel_guard_address_annotation import TAG
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import DESTINATIONS, IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL, SECOND_SYMBOL
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_static_execution import BASES, STACK, STOP, source_image
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_static_image_emission import NT, SECTION_TABLE, StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT, VTABLE


STATIC_RVA = MODULE_RVA + 0x1000
TARGETS = {FIRST_SYMBOL: MODULE_RVA + 0x80, SECOND_SYMBOL: MODULE_RVA + 0xB0, 0: MODULE_RVA + 0xE0}
CELL = STACK + 0x3000
INPUT_FORMS = ("ffd0", "41ffd2", "ff5020")
RANGES = {
    "read_ip_relative_operand_during_native_placement": (0x1558A7, 0x155901),
    "read_original_symbol_and_addend": (0x1559C1, 0x1559F3),
    "decode_x86_memory_operand": (0x39F590, 0x39F6EA),
    "read_assembler_symbol_and_addend": (0x39A240, 0x39A2C2),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in RIP_METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    for site, operand in ((0x1558EB, "qword ptr [rax + 0x4f0]"), (0x1559D8, "qword ptr [rax + 0x5f0]"),
                          (0x39F5A6, "qword ptr [rax + 0x4d0]")):
        assert instructions[site].op_str == operand, hex(site)
    return ranges


def with_leaf_targets(caller):
    assert len(caller) <= min(TARGETS.values()) - MODULE_RVA
    code = bytearray(caller.ljust(0xF0, b"\xcc"))
    for mark, rva in enumerate(TARGETS.values(), 1):
        offset = rva - MODULE_RVA
        helper = b"\xb9" + struct.pack("<I", mark) + b"\x31\xd2\xc3"
        code[offset:offset + len(helper)] = helper
    return bytes(code)


def source_program(binary, decoded):
    prefix = decoded.address - FUNCTION_ADDRESS - 2
    caller = b"\x90" * prefix + b"\xeb\x00" + binary + b"\xc3"
    return with_leaf_targets(caller), len(caller)


def source_pe(code):
    source, _, raw, overlay = source_image(code, 1, 0x1000, 0x200)
    struct.pack_into("<I", source, NT + 0x28, MODULE_RVA)
    struct.pack_into("<I", source, NT + 0x50, STATIC_RVA)
    struct.pack_into("<I", source, SECTION_TABLE + 12, MODULE_RVA)
    return source, STATIC_RVA, raw, overlay


def source_fixture(binary, decoded):
    code, size = source_program(binary, decoded)
    return code, size, source_pe(code)


def execute(base, code, output, decoded, target, calls, *, extra_sections=(), inline_sites=None):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    sections = [(MODULE_RVA, code)]
    if output:
        sections.append((STATIC_RVA, output))
    sections.extend(extra_sections)
    for rva, data in sections:
        assert len(data) <= 0x1000
        vm.mem_map(base + rva, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(base + rva, data)
    vm.mem_map(STACK, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(CELL, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    sp = STACK + 0xFC8
    vm.mem_write(sp, struct.pack("<Q", STOP))
    vm.reg_write(x86.UC_X86_REG_RSP, sp)
    vm.reg_write(x86.UC_X86_REG_EFLAGS, 0x202)
    vm.reg_write(x86.UC_X86_REG_RBX, 0xFEDCBA9876543210)
    (kind, operand, _), = decoded.operands
    if kind == 2:
        name = REG64[operand].upper()
        vm.reg_write(getattr(x86, f"UC_X86_REG_{name}"), base + target)
    else:
        assert (operand.segment, operand.base, operand.index) == (None, "rax", None)
        vm.reg_write(x86.UC_X86_REG_RAX, CELL - operand.displacement)
        vm.mem_write(CELL, struct.pack("<Q", base + target))
    start = STATIC_RVA if output else MODULE_RVA
    call_sites = {base + rva: mode for rva, mode in calls.items()}
    entries = {base + rva: rva for rva in (*TARGETS.values(), *(address for address, _ in extra_sections))}
    inline_entries = {base + rva: destination for rva, destination in (inline_sites or {}).items()}
    visited_calls, visited_targets, visited_inline = [], [], []

    def record(uc, address, size, data):
        if address in call_sites:
            visited_calls.append(call_sites[address])
        if address in entries:
            visited_targets.append(entries[address])
        if address in inline_entries:
            visited_inline.append(inline_entries[address])

    vm.hook_add(UC_HOOK_CODE, record)
    vm.emu_start(base + start, STOP, count=128)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == sp + 8
    if visited_inline:
        assert visited_inline == [target] and not visited_calls and not visited_targets
        path = "inline"
    else:
        assert visited_targets == [target] and len(visited_calls) == 1
        path = visited_calls[0]
    registers = (x86.UC_X86_REG_RAX, x86.UC_X86_REG_RBX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_EFLAGS)
    return tuple(vm.reg_read(reg) for reg in registers), path


class ExecutionProbe:
    writer_class = ModuleRelocationWriter

    def __init__(self, image):
        self.encoder, self.pe_writer = EmissionProbe(image), StaticEmissionProbe(image)
        self.opcodes = {self.encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.writer = self.writer_class(image, self.opcodes["CALL64pcrel32"], extra_opcodes=(self.opcodes["LEA64r"],))
        self.disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembly.detail = True
        self.registers = {name.lower(): i for i, name in enumerate(decode_aliases(image)[0])}
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def write(self, builder, built, rewritten, repair):
        physical = (0, *repair.inserted_blocks)
        blocks = tuple((built[group][0], rewritten[group]) for group in physical)
        source_symbols = {DESTINATIONS: TARGETS[FIRST_SYMBOL], DESTINATIONS + 0x40: TARGETS[SECOND_SYMBOL]}
        return self.write_blocks(builder, blocks, source_symbols)

    def write_blocks(self, context, blocks, source_symbols, *, fragment_ids=None, alignments=None, function_count=100):
        function = BASES[0] + MODULE_RVA
        fragments = None if fragment_ids is None else {function: fragment_ids}
        requests = None if alignments is None else {function: alignments}
        return self.write_functions(context, {function: blocks}, source_symbols, fragments=fragments, alignments=requests,
                                    function_counts={function: function_count})

    def write_functions(self, context, functions, source_symbols, *, primary_symbols=None, fragments=None,
                        alignments=None, function_counts=None, function_indices=None):
        """Pass one module's block vectors and cross-function symbols to the native writer."""
        fragments = fragments if fragments is not None else {f: (0,) * len(bb) for f, bb in functions.items()}
        requests = alignments if alignments is not None else {f: ((1, 0),) * len(bb) for f, bb in functions.items()}
        assert functions.keys() == fragments.keys() == requests.keys()
        assert all(len(blocks) == len(fragments[f]) == len(requests[f]) for f, blocks in functions.items())
        counts = {} if function_counts is None else function_counts
        writer = self.writer
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, "I", 1)
        indices = {f: i for i, f in enumerate(functions)} if function_indices is None else function_indices
        assert functions.keys() <= indices.keys()
        excluded = indices.keys() - functions.keys()
        profiles = tuple(ProfiledFunction(f, i, counts.get(f, 100), 1.0) for f, i in indices.items())
        writer.emit(writer.seed_functions(profiles), excluded, function_indices is not None)
        if excluded:
            fragments = {**fragments, **dict.fromkeys(excluded, ())}
        layout, diagnostics = writer.flatten(fragments)
        assert not diagnostics
        block_labels = {label: (f, i) for f, blocks in functions.items() for i, (label, _) in enumerate(blocks)}
        assert len(block_labels) == len(layout)
        for symbol, owner in (primary_symbols or {}).items():
            assert owner in functions and symbol not in block_labels
            block_labels[symbol] = owner, 0
        bodies, transfers, originals, relative_operands = {}, {}, {}, {}
        limits = {}
        for key in layout:
            f, i = key
            _, instructions = functions[f][i]
            body = []
            for opcode, _, raw in instructions:
                ops = []
                for kind, value in raw:
                    if kind == MARKER:
                        break
                    if kind == IMMEDIATE and value >= 1 << 63:
                        value -= 1 << 64
                    ops.append((kind, value))
                name = self.encoder.opcode_name(opcode)
                self.encoder.set_instruction(opcode, tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in ops))
                code, fixup = self.encoder.encode()
                assert code
                if fixup:
                    value, = (value for kind, value in ops if kind == SYMBOL)
                    kind, location, symbol = context.get(value, "B7xQQ")
                    assert (kind, location) == (2, 0)
                    destination = block_labels.get(symbol)
                    if destination is None:
                        rva = source_symbols[symbol]
                        destination = BASES[0] + rva, -1
                        originals[destination] = rva
                    condition = ops[-1][1] if name.startswith("JCC_") else None
                    transfers[key, len(body)] = destination, opcode, code, fixup, condition
                    if name == "LEA64r":
                        relative_operands[key, len(body)] = tuple(ops)
                    if fixup.kind == 4:
                        annotation, = (value for kind, value in raw[len(ops):] if kind == IMMEDIATE and value >> 56 == TAG)
                        source_owner = annotation & ((1 << 56) - 1)
                        owner = writer.reserve(16)
                        writer.put(owner, "QB", *context.get(source_owner, "QB"))
                        relative_operands[key, len(body)] = (*ops, (MARKER, 0), (IMMEDIATE, (TAG << 56) | owner))
                body.append((opcode, code))
            boundary, budget = requests[f][i]
            bodies[key] = boundary or 1, tuple(body)
            if budget:
                limits[key] = budget
        return writer.write_with_fixups(layout, fragments, bodies, transfers, original_targets=originals,
                                       translated_rva=STATIC_RVA, relative_operands=relative_operands,
                                       optional_alignments=limits)

    def verify_at_base(self, base, source, decoded, output, preferred):
        calls = {inst.address: "direct" if bytes(inst.bytes)[0] == 0xE8 else "indirect"
                 for inst in self.disassembly.disasm(output, STATIC_RVA) if inst.mnemonic == "call"}
        assert len(calls) == len(preferred) + 1
        for mark, target in enumerate(TARGETS.values(), 1):
            before, native = execute(base, source, b"", decoded, target, {decoded.address - BASES[0]: "indirect"})
            after, promoted = execute(base, source, output, decoded, target, calls)
            assert native == "indirect" and promoted == ("direct" if target in preferred else "indirect")
            assert before == after and after[2:4] == (mark, 0)
            self.totals.update(execution_pairs=1, direct_paths=promoted == "direct", fallback_paths=promoted == "indirect")
        return calls

    def replay(self, decoded, builder, built, rewritten, repair, admitted, relative):
        if not relative or any(not row.symbol for row in admitted):
            return
        opcode, operands = call_operands(decoded, self.registers)
        self.encoder.set_instruction(opcode, operands)
        binary, fixup = self.encoder.encode()
        assert fixup is None
        source, size, fixture = source_fixture(binary, decoded)
        translated = self.write(builder, built, rewritten, repair)
        # The supplied PE maps its source section at the address used by the decoder.
        output, entry, static_rva, image_hash = write_linked_image(
            self.pe_writer, self.disassembly, translated, source, ((0, size),), source_layout=fixture,
        )
        assert entry == MODULE_RVA and static_rva == STATIC_RVA
        preferred = {TARGETS[row.symbol] for row in admitted}
        assert len(translated.original_fixups) == 2 * len(admitted)
        for base in BASES:
            calls = self.verify_at_base(base, source, decoded, output, preferred)
        self.totals.update(images=1, original_fixups=len(translated.original_fixups), local_fixups=len(translated.fixups))
        self.digest.update(bytes.fromhex(image_hash))
        self.witnesses.setdefault(f"{binary.hex()}_{len(admitted)}", dict(source=decoded, calls=calls, targets=sorted(preferred),
                                                                       layout=repair.inserted_blocks, file_sha256=image_hash))


def compare(image):
    execution = ExecutionProbe(image)
    guards = GuardReplay(image, on_rewrite=execution.replay)
    compare_selection(image, forms=INPUT_FORMS, on_selection=guards.replay)
    assert execution.totals["direct_paths"] and execution.totals["fallback_paths"]
    return dict(totals=dict(execution.totals), result_sha256=execution.digest.hexdigest(), witnesses=execution.witnesses)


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
                  components=["decoded-promotion-guards.json", "module-writer-relocations.json"],
                  fixtures=["RIP-relative guards for symbolic targets and three original function definitions",
                            "generated rows and native CFG order copied into encoder state",
                            "two emulated loaded image bases and native helper bodies with known flag results"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
