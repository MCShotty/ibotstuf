"""Execute Intel's aggressive index guards and relocated PIC fallback tables in private images."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import x86_const as x86

from ibot.reference.function_order import ProfiledFunction
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_jump_fetches import compare as compare_fetches
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_validation import FUNCTION, TABLE
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_optimized_static_execution import BASES, STACK, STOP
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_table_emission import LAYOUT_BASE, ORIGINAL_BASE, PicDataWriter
from .audit_intel_promotion_guard_execution import STATIC_RVA
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT


TEXT_RVA = FUNCTION - BASES[0]
TABLE_RVA = TABLE - BASES[0]
SAVED_REGISTERS = (x86.UC_X86_REG_RBX, x86.UC_X86_REG_RBP, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDI,
                   x86.UC_X86_REG_R12, x86.UC_X86_REG_R13, x86.UC_X86_REG_R14, x86.UC_X86_REG_R15)
CANARIES = tuple(0xA0B1C2D3E4F50000 + i for i in range(len(SAVED_REGISTERS)))


def execute(base, rva, body, index, argument, *, data=None, fallback=None):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    address = base + rva
    assert len(body) <= 0x1000
    vm.mem_map(address, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(address, body)
    if data is not None:
        vm.mem_map(base + TABLE_RVA, 0x1000, UC_PROT_READ)
        vm.mem_write(base + TABLE_RVA, data)
    vm.mem_map(STACK, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    sp = STACK + 0xFC8
    vm.mem_write(sp, struct.pack("<Q", STOP))
    vm.reg_write(x86.UC_X86_REG_RSP, sp)
    vm.reg_write(index, argument)
    for register, value in zip(SAVED_REGISTERS, CANARIES, strict=True):
        vm.reg_write(register, value)
    visited = []
    if fallback is not None:
        def reached(uc, address, size, data):
            visited.append(address)

        vm.hook_add(UC_HOOK_CODE, reached, begin=address + fallback, end=address + fallback)
    vm.emu_start(address, STOP, count=100)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == sp + 8
    assert tuple(vm.reg_read(register) for register in SAVED_REGISTERS) == CANARIES
    assert len(visited) <= 1
    return vm.reg_read(x86.UC_X86_REG_RAX), bool(visited)


def resolve_image_base_load(writer, image, load, table_offset):
    operands, code, field, offset = load
    assert image.code[offset:offset + len(code)] == code
    _, fixups, diagnostics = writer.resolve(operands, code, field, offset, table_offset, 0, True, True)
    assert not diagnostics and fixups == ((4, 1, 1, table_offset, offset, offset + field.offset, 0),)
    return fixups


class PicIndexExecution:
    table_alignment = 1
    table_writer_class = PicDataWriter

    def __init__(self, image):
        self.encoder = EmissionProbe(image)
        self.opcodes = {self.encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.registers = decode_aliases(image)[0]
        self.writer = ModuleRelocationWriter(image, self.opcodes["CALL64pcrel32"], extra_opcodes=(self.opcodes["LEA64r"],))
        self.table_writer, self.runtime = self.table_writer_class(image), RuntimeRelocationProbe(image)
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def write(self, builder, guards, fallback, source, selected, targets, *, translated_rva=STATIC_RVA,
              image_base_anchor=False, address_guard_location=None):
        writer = self.writer
        cases = tuple(dict.fromkeys(targets))
        fragments = {FUNCTION: (0,) * (len(guards) + len(cases) + 2)}
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, "I", 1)
        writer.emit(writer.seed_functions((ProfiledFunction(FUNCTION, 0, 100, 1.0),)), (), False)
        layout, diagnostics = writer.flatten(fragments)
        assert not diagnostics
        guard_blocks = layout[:len(guards)]
        fallback_key = layout[len(guards)]
        case_blocks = dict(zip(cases, layout[len(guards) + 1:-1], strict=True))
        table_key = layout[-1]
        bodies, transfers, relative, originals = {}, {}, {}, {}
        indexed_load = None
        case_by_symbol = {group.symbol: case for group, case in selected}
        for block, instructions in zip((*guard_blocks, fallback_key), (*guards, fallback), strict=True):
            body = []
            for ordinal, (name, _, location, raw) in enumerate(instructions):
                operands = raw[:raw.index((MARKER, 0))] if (MARKER, 0) in raw else raw
                opcode = self.opcodes[name]
                self.encoder.set_instruction(opcode, tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in operands))
                code, fixup = self.encoder.encode()
                assert code
                if fixup:
                    if name == "MOVSX64rm32":
                        assert image_base_anchor and fixup.kind == 0x84
                        assert indexed_load is None
                        indexed_load = block, operands, code, fixup, sum(len(prior) for _, prior in body)
                        body.append((opcode, code))
                        continue
                    elif name == "LEA64r":
                        destination, condition = table_key, None
                        if location == address_guard_location:
                            kind, expression_location, symbol = builder.get(operands[4][1], "B7xQQ")
                            assert operands[4][0] == SYMBOL and (kind, expression_location) == (2, 0)
                            destination = case_blocks[case_by_symbol[symbol]]
                        elif image_base_anchor:
                            destination = BASES[0], 0
                            originals[destination] = 0
                        relative[block, ordinal] = operands
                    else:
                        assert name == "JCC_1" and operands[0][0] == SYMBOL
                        kind, location, symbol = builder.get(operands[0][1], "B7xQQ")
                        assert (kind, location) == (2, 0)
                        destination, condition = case_blocks[case_by_symbol[symbol]], 4
                    transfers[block, ordinal] = destination, opcode, code, fixup, condition
                body.append((opcode, code))
            bodies[block] = 1, tuple(body)
        for offset, key in case_blocks.items():
            assert source[offset] == 0xB8 and source[offset + 5] == 0xC3
            bodies[key] = 1, ((self.opcodes["MOV32ri"], source[offset:offset + 5]), (self.opcodes["RET64"], b"\xc3"))
        bodies[table_key] = self.table_alignment, ((self.opcodes["NOOP"], bytes(4 * len(targets))),)
        result = writer.write_with_fixups(layout, fragments, bodies, transfers, original_targets=originals,
                                          translated_rva=translated_rva, relative_operands=relative)
        assert len(result.original_fixups) == int(image_base_anchor) and len(result.fixups) == len(transfers) - len(originals)
        assert bool(indexed_load) == image_base_anchor
        if indexed_load is not None:
            block, operands, code, fixup, offset = indexed_load
            indexed_load = operands, code, fixup, result.positions[block] + offset
        destinations = {i: result.positions[k] for i, k in case_blocks.items()}
        return result, result.positions[fallback_key], result.positions[table_key], destinations, indexed_load

    def emit_table(self, table_offset, cases, placed_cases, code, *, image_base_anchor=False):
        anchor = ORIGINAL_BASE if image_base_anchor else LAYOUT_BASE + table_offset
        entries = tuple((LAYOUT_BASE + placed_cases[case], anchor) for case in cases)
        return self.table_writer.emit_pic(entries, table_offset, 0x100)

    def replay(self, builder, built, fallback, original, index, targets, selected):
        load, jump = fallback[1], fallback[-1]
        if load[0] != "MOVSX64rm32" or load[3][4] != (IMMEDIATE, 0) or self.registers[jump[3][0][1]] not in ("RAX", "R9"):
            return
        text, table = original
        guards = tuple(code for _, code in built[:-1])
        chosen = tuple((row, targets[row.indices[0]]) for row in selected)
        image, fallback_offset, table_offset, destinations, _ = self.write(builder, guards, fallback, text, chosen, targets)
        assert len(targets) == len(table) // 4 or len(targets) == 2
        staged, values, table_fixups = self.emit_table(table_offset, targets, destinations, image.code)
        assert tuple(dst - table_offset for dst in (destinations[case] for case in targets)) == values
        assert staged[table_offset:] == image.code[table_offset:]
        fixups = (*image.fixups, *table_fixups)
        hits = {row.indices[0] for row in selected}
        register = getattr(x86, f"UC_X86_REG_{self.registers[index]}")
        for base in BASES:
            translated = base + STATIC_RVA
            accepted, output = self.runtime.apply(fixups, (), base, translated, body=image.code)
            expected = bytearray(image.code)
            assert apply_runtime_relocations(expected, fixups, (), base, translated)
            assert accepted and output == expected
            assert struct.unpack_from(f"<{len(targets)}i", output, table_offset) == values
            for i, case in enumerate(targets):
                reference, _ = execute(base, TEXT_RVA, text, register, i, data=table)
                result, used_fallback = execute(base, STATIC_RVA, output, register, i, fallback=fallback_offset)
                assert result == reference == struct.unpack_from("<I", text, case + 1)[0]
                assert used_fallback == (i not in hits)
                self.totals.update(execution_pairs=1, direct_cases=not used_fallback, fallback_cases=used_fallback)
            self.digest.update(output)
        self.totals.update(translations=1, table_entries=len(targets), code_fixups=len(image.fixups))
        snapshot = dict(index=self.registers[index], selected=sorted(hits), targets=targets, table_offset=table_offset,
                        fallback_offset=fallback_offset, translated_destinations=destinations, table_fixups=table_fixups)
        self.witnesses.setdefault(f"{self.registers[index]}_{len(targets)}_{len(hits)}", snapshot)


def compare(image):
    execution = PicIndexExecution(image)
    compare_fetches(image, on_fallback=execution.replay)
    assert execution.totals["direct_cases"] and execution.totals["fallback_cases"]
    return dict(totals=dict(execution.totals), witnesses=execution.witnesses, result_sha256=execution.digest.hexdigest())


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
    result = dict(sha256=digest, components=["decoded-jump-fetches.json", "pic-table-emission.json", "module-writer-relocations.json"],
                  fixtures=["decoded switches with signed table loads, zero load displacement and volatile registers",
                            "native guard, fallback and table rows copied into the writer with supplied destination labels",
                            "isolated baseline and translated code at two bases"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
