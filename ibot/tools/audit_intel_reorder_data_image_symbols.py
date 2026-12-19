"""Replay the native image writer's retargeting of references to moved data."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_image_writer import ReorderDataImageWriterProbe
from .audit_intel_x86_shortening import VTABLE, map_ranges


RETARGET, NEXT_INSTRUCTION = 0x151FC9, 0x151500
RETARGET_METHOD, EXPRESSION_METHOD = 0x30E350, 0x39A2D0
PREFIX = 0x1ED1C8D
RANGES = {
    "look_up_source_data_and_require_hot_split": (RETARGET, 0x15221E),
    "retarget_and_register_moved_data_operand": (0x15221E, 0x152665),
    "write_builder_symbol_expression_into_operand": (RETARGET_METHOD, 0x30E46A),
    "select_raw_x86_symbol_expression": (EXPRESSION_METHOD, 0x39A2D4),
}
SUPPORT = ((0x7D1890, 0x7D1950), (0x2AD430, 0x2AD4AF))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x151FE9, "call", "0x307ed0"), (0x152058, "call", "0x32ed20"), (0x152078, "call", "0x32eae0"),
        (0x152229, "add", "rax, qword ptr [rbx + 0x2b8]"), (0x152271, "call", "0x288100"),
        (0x1522E9, "call", "qword ptr [rax + 0x580]"), (0x15234C, "call", "0x2fe780"),
        (0x15248F, "mov", "qword ptr [r11 + 0x28], rdi"), (0x30E459, "movups", "xmmword ptr [rax + rcx*8], xmm0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    assert rip_target(instructions[0x152245], 1) == PREFIX
    assert image.get_string_at_rva(PREFIX) == b"NewDataAddressAt0x"
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, method in ((0x580, RETARGET_METHOD), (0x600, EXPRESSION_METHOD)):
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + method,)
    return dict(ranges=ranges, fixtures=["decoded instructions and placements from the native data passes",
                                        "native writer address cursor and a supplied emitted-section descriptor",
                                        "COFF MC context, runtime allocation and memory movement"])


class ReorderDataImageSymbolsProbe(ReorderDataImageWriterProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((PREFIX, PREFIX + 19),), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x580, "Q", RETARGET_METHOD)
        self.put(VTABLE + 0x600, "Q", EXPRESSION_METHOD)

    def prepare_profiled_functions(self, context, expressions, first_count, second_count, third_cold):
        functions, instructions = super().prepare_profiled_functions(
            context, expressions, first_count, second_count, third_cold,
        )
        self.source_instructions = instructions
        return functions, instructions

    def seed_symbol_context(self, controller, base):
        data_names = self.get(self.context + 0x2C0, "Q4I")
        absolute, mc, _ = self.prepare_zero_context(self.context, False)
        self.put(self.context + 0x2C0, "Q4I", *data_names)
        emission_section, sections, symbols, fragment = (self.reserve(size) for size in (0x150, 0x90, 0x30, 0x30))
        self.put(emission_section + 0x48, "2Q", base, self.page)
        self.inline_string(emission_section + 8, ".translated")
        put_address_tree(self, sections, ((0, absolute), (base, emission_section)), stride=0x30)
        self.put(self.context + 0x78, "2Q", sections, 2)
        self.put(controller + 0x218, "Q", fragment)
        put_address_tree(self, symbols, ())
        self.put(controller + 0x348, "2Q", symbols, 0)
        return mc, emission_section, symbols, fragment

    def bind_data_symbols(self, mode, cold, fixed, inplace, alignment, base, reverse):
        layout = self.run_pipeline(37, 73, cold, fixed, mode, inplace, alignment)
        self.page, self.system_queries = 0x1000, 0
        controller, _, _, _ = self.seed_controller(base, b"", 16, 1)
        mc, section, symbols, fragment = self.seed_symbol_context(controller, base)
        self.bound_controller, self.bound_instructions = controller, []
        self.open_image_writer(controller)
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        self.put(frame + 0x280, "Q", controller + 0x348)
        expect_moved = layout["output_offsets"] if layout["split"] else {}
        replacements, names, target_symbols = [], {}, {}
        original_count = self.get(self.context + 0x2E0, "Q")[0]
        accesses = self.source_instructions[::-1] if reverse else self.source_instructions
        for instruction, name, width, _ in accesses:
            operand_vector, length = self.get(instruction + 0x10, "QI")
            operand = operand_vector + 4 * 16
            before = bytes(self.machine.mem_read(operand_vector, length * 16))
            assert self.get(operand, "B")[0] == SYMBOL
            self.put(frame + 0x3D8, "Q", instruction)
            self.machine.reg_write(UC_X86_REG_RDI, operand)
            self.machine.reg_write(UC_X86_REG_R15, operand)
            self.machine.emu_start(RETARGET, NEXT_INSTRUCTION, count=70000)
            assert self.machine.reg_read(UC_X86_REG_RIP) == NEXT_INSTRUCTION
            after = bytes(self.machine.mem_read(operand_vector, length * 16))
            if name not in expect_moved or not width:
                assert after == before
                continue

            assert after[:64] == before[:64] and after[80:] == before[80:] and after[64:80] != before[64:80]
            kind, expression = self.get(operand, "B7xQ")
            expr_kind, symbol = self.get(expression, "B15xQ")
            assert kind == SYMBOL and expr_kind == 2
            absolute = base + expect_moved[name]
            owner, flags, address = self.get(symbol, "QI12xQ")
            assert owner == fragment and flags & 0x7001 == 0x1001 and address == absolute
            entry, = self.get(symbol - 8, "Q")
            length, stored = self.get(entry, "2Q")
            rendered = bytes(self.machine.mem_read(entry + 0x18, length)).decode("ascii")
            assert stored == symbol and rendered == f"NewDataAddressAt0x{absolute:x}"
            assert target_symbols.setdefault(name, symbol) == symbol
            names[name] = rendered
            replacements.append((name, width, absolute))
            self.bound_instructions.append((instruction, name, width, absolute))

        assert set(target_symbols) == set(expect_moved)
        assert self.get(mc + 0x5CC, "I") == (len(target_symbols),)
        assert self.get(controller + 0x350, "Q") == (len(target_symbols),)
        objects = {name: obj for obj, name in self.keys.items()}
        mapped = {key: value for key, value in (self.get(node + 0x20, "2Q") for node in self.nodes(symbols))}
        assert mapped == {symbol: objects[name] for name, symbol in target_symbols.items()}
        head, count = self.get(self.context + 0x2D8, "2Q")
        assert count == original_count + len(target_symbols)
        index = {key: value for key, value in (self.get(node + 0x20, "2Q") for node in self.nodes(head))}
        for name, symbol in target_symbols.items():
            absolute = base + expect_moved[name]
            obj = index[absolute]
            assert self.get(obj + 0x28, "3Q") == (section, absolute, self.get(objects[name] + 0x38, "Q")[0])
            label, = self.get(obj + 0x10, "Q")
            assert self.get(label, "Q") == (symbol,)
        return dict(split=layout["split"], original_operands=len(accesses), replacements=replacements, names=names)


def compare(image):
    probe = ReorderDataImageSymbolsProbe(image)
    layouts = ((0, 0, None, 0, 0), (1, 1, None, 0, 1), (0, 0, None, 1, 1), (1, 1, "first", 1, 0))
    cases, checked, rewritten, created, witnesses = 0, 0, 0, 0, []
    for layout, base, reverse in product(layouts, (0x800000, 0x890FF0, 0x100000003), (False, True)):
        row = probe.bind_data_symbols(*layout, base, reverse)
        cases += 1
        checked += row["original_operands"]
        rewritten += len(row["replacements"])
        created += len(row["names"])
        if not reverse:
            witnesses.append(dict(layout=layout, image_data_base=base, **row))
    return dict(cases=cases, operands_checked=checked, operands_rewritten=rewritten, symbols_created=created,
                witnesses=witnesses)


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
