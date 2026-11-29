"""Verify emitted RIP-relative displacements and relocations for moved data."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RAX,
    UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_branch_fixup import BIND, BOUND, RANGES as BRANCH_RANGES
from .audit_intel_function_data_emission import (
    FIXUP_DESTROY, FIXUP_VTABLE, RANGES as WRITER_RANGES, RESOLVE, RESOLVED, FunctionDataEmissionProbe,
)
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_reorder_data_image_symbols import ReorderDataImageSymbolsProbe
from .audit_intel_x86_emission import BACKEND, BACKEND_VTABLE, EMIT_CONTEXT, ENCODER, initialize_encoder
from .audit_intel_x86_shortening import SUBTARGET, map_ranges


CAN_RESOLVE, NATIVE_STACK = 0x5F02000, 0x5F03000
RANGES = {
    **BRANCH_RANGES,
    **{name: WRITER_RANGES[name] for name in (
        "load_pending_symbolic_fixup", "resolve_normal_item_and_eh_trampoline", "test_first_symbol_map_key",
        "test_second_symbol_map_and_append_fixup", "offset_from_base", "build_fixup_row", "append_fixup_row",
        "destroy_fixup_row",
    )},
    "find_instruction_descriptor": (0x141F00, 0x142015),
    "encode_symbolic_mov": (0x768A20, 0x768A9C),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x157431, "add", "rcx, qword ptr [rdx + 0x2b0]"), (0x157438, "mov", "qword ptr [rax + 8], rcx"),
        (0x158476, "call", "0x30ab30"), (0x15875D, "mov", "dword ptr [rcx + rdx], eax"),
        (0x158772, "mov", "rcx, qword ptr [rcx + 0x348]"), (0x158A0B, "mov", "rdx, qword ptr [rcx + 0x2b8]"),
        (0x157A6A, "call", "0xdacc0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["retargeted operands and moved-symbol map produced by the native writer",
                                        "COFF assembler fragment and same-fragment object-writer callback",
                                        "initial code offsets and runtime memory services"])


class ReorderDataImageFixupProbe(ReorderDataImageSymbolsProbe):
    data_rows = FunctionDataEmissionProbe.data_rows

    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((FIXUP_VTABLE, FIXUP_VTABLE + 8),), UC_PROT_READ, reuse_pages=True)
        self.put(FIXUP_VTABLE, "Q", FIXUP_DESTROY)
        self.put(BACKEND_VTABLE + 0x40, "Q", 0x76F890)
        self.machine.mem_map(NATIVE_STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.stack_pointer = NATIVE_STACK + 0x4008
        self.machine.mem_map(CAN_RESOLVE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(CAN_RESOLVE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.resolve_local_symbol, begin=CAN_RESOLVE, end=CAN_RESOLVE)
        self.machine.hook_add(UC_HOOK_CODE, self.unexpected_diagnostic, begin=0x94010, end=0x94010)
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.decoder.detail = True

    def resolve_local_symbol(self, uc, address, size, data):
        symbol, fragment = (uc.reg_read(reg) for reg in (UC_X86_REG_R8, UC_X86_REG_R9))
        assert fragment == self.fragment and self.get(symbol, "Q") == (fragment,)
        self.local_resolutions += 1
        uc.reg_write(UC_X86_REG_RAX, 1)

    def unexpected_diagnostic(self, uc, address, size, data):
        raise AssertionError("Unexpected fixup diagnostic")

    def emit_instruction(self, inst):
        descriptor, fixups, stream, output, expressions = (
            self.reserve(size) for size in (0x48, 0xA0, 0x18, 0x20, 0x100)
        )
        self.put(EMIT_CONTEXT + 0xE8, "2Q", expressions, expressions + 0x100)
        self.put(stream, "3Q", output, 0, 0x20)
        self.put(descriptor, "QII", fixups, 0, 4)
        self.put(self.stack_pointer + 0x28, "Q", SUBTARGET)
        self.call(0x768A20, ((UC_X86_REG_RCX, ENCODER), (UC_X86_REG_RDX, inst),
                              (UC_X86_REG_R8, stream), (UC_X86_REG_R9, descriptor)), count=7000)
        assert self.get(descriptor + 8, "I") == (1,)
        length, = self.get(stream + 8, "Q")
        expression, field, kind = self.get(fixups, "2QI")
        assert field + 4 == length and kind & ~3 == 128
        assert bytes(self.machine.mem_read(output + field, 4)) == bytes(4)
        self.put(descriptor + 0x10, "3Q", output, length, 0x20)
        self.put(descriptor + 0x40, "Q", field)
        return descriptor, fixups, expression, output, field, length

    def prepare_resolution(self):
        controller = self.bound_controller
        self.fragment, = self.get(controller + 0x218, "Q")
        section, assembler, object_writer, table = (self.reserve(size) for size in (0x80, 0x100, 0x20, 0x30))
        self.put(self.fragment + 8, "Q", section)
        self.put(section + 0x30, "B", 4)
        mc, = self.get(self.context + 0x360, "Q")
        self.put(assembler, "4Q", mc, BACKEND, 0, object_writer)
        self.put(object_writer, "Q", table)
        self.put(table + 0x20, "Q", CAN_RESOLVE)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        for offset in (0x328, 0x338):
            head = self.reserve(0x30)
            put_address_tree(self, head, ())
            self.put(controller + offset, "2Q", head, 0)
        stack = self.reserve(0x3000) + 0x1800
        frame = stack + 0x80
        self.put(frame + 0x3E0, "Q", controller)
        self.put(frame + 0x280, "Q", assembler)
        self.put(frame + 0x3A8, "Q", controller + 0x358)
        return stack, frame

    def run_fixups(self, layout, base, reverse, code_prefix):
        self.bind_data_symbols(*layout, base, reverse)
        assert self.bound_instructions
        controller = self.bound_controller
        writer, = self.get(controller + 0x20, "Q")
        code_base, hot_base = self.get(controller + 0x2B0, "2Q")
        assert hot_base == base and code_base > base
        stack, frame = self.prepare_resolution()
        records, expected, queue, entries = [], [], [], []
        cursor = code_prefix
        for inst, name, width, target in self.bound_instructions:
            descriptor, fixups, expression, buffer, field, length = self.emit_instruction(inst)
            _, left, right = self.get(expression + 8, "3Q")
            operands, = self.get(inst + 0x10, "Q")
            assert self.get(operands + 72, "Q") == (left,) and self.get(right + 0x10, "q") == (-4,)
            for reg, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame),
                               (UC_X86_REG_R12, descriptor), (UC_X86_REG_R13, cursor)):
                self.machine.reg_write(reg, value)
            self.machine.emu_start(BIND, BOUND, count=1000)
            assert self.machine.reg_read(UC_X86_REG_RIP) == BOUND
            start = code_base + cursor
            assert self.get(fixups + 8, "Q") == (start + field,)
            expected.append((1, 1, 1, target - base, start - base, start + field - base, 4))
            entries.append((inst, descriptor))
            queue.append(inst)
            records.append((buffer, length, width, start, target, name))
            cursor += length
        head, pending = self.reserve(0x30 * (len(entries) + 1)), self.reserve(8 * len(queue))
        put_address_tree(self, head, entries, stride=0x30)
        self.put(controller + 0x358, "2Q", head, len(entries))
        self.put(pending, f"{len(queue)}Q", *queue)
        self.put(controller + 0x300, "3Q", pending, pending + 8 * len(queue), pending + 8 * len(queue))
        self.local_resolutions = 0
        for reg, value in ((UC_X86_REG_RAX, pending), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, frame + 0x2A0)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(RESOLVE, RESOLVED, count=300000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RESOLVED
        assert self.local_resolutions == len(queue) and self.data_rows(writer + 0xF0) == expected
        assert not self.data_rows(writer + 0xD8)
        data_pointer, data_length = self.get(self.outputs[0][0] + 0x38, "2Q")
        data = bytes(self.machine.mem_read(data_pointer, data_length))
        execution = Uc(UC_ARCH_X86, UC_MODE_64)
        data_page = base & -0x1000
        code_end = (code_base + cursor + 0xFFF) & -0x1000
        execution.mem_map(data_page, code_end - data_page, UC_PROT_READ | UC_PROT_EXEC)
        execution.mem_write(base, data)
        outputs = []
        for buffer, length, width, start, target, name in records:
            code = bytes(self.machine.mem_read(buffer, length))
            inst, = self.decoder.disasm(code, start)
            assert inst.size == length and inst.mnemonic == "mov"
            memory = inst.operands[1]
            assert memory.type == X86_OP_MEM and memory.mem.base == X86_REG_RIP and memory.size == width
            assert inst.address + inst.size + memory.mem.disp == target
            execution.mem_write(start, code)
            execution.reg_write(UC_X86_REG_RAX, 0xFFFFFFFFFFFFFFFF)
            execution.emu_start(start, start + length, count=1)
            value = int.from_bytes(data[target - base:target - base + width], "little")
            assert execution.reg_read(UC_X86_REG_RAX) == value
            outputs.append(dict(object=name, data_address=target, instruction_address=start, bytes=code.hex(),
                                loaded_value=value))
        return outputs, expected


def compare(image):
    probe = ReorderDataImageFixupProbe(image)
    layouts = ((0, 0, None, 0, 0), (1, 1, None, 0, 1), (1, 1, "first", 1, 0))
    cases, instructions, relocations, witnesses = 0, 0, 0, []
    for layout, base, reverse, prefix in product(layouts, (0x800000, 0x890FF0, 0x100000003), (False, True), (0, 23)):
        emitted, rows = probe.run_fixups(layout, base, reverse, prefix)
        cases += 1
        instructions += len(emitted)
        relocations += len(rows)
        if not reverse and not prefix:
            witnesses.append(dict(layout=layout, image_data_base=base, code=emitted, relocations=rows))
    return dict(cases=cases, instructions=instructions, relocations=relocations, witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
