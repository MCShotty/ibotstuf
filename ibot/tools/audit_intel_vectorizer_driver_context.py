"""Replay the forward vectorizer driver's original compiler and module setup."""

import argparse
import hashlib
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE
from .audit_intel_inline_multiblock import FILL, LOCK, MAKE_LABEL, UNLOCK
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_entry_values import VectorizerEntryValueProbe
from .audit_intel_vectorizer_lowering_body import VectorizerLoweringBodyProbe
from .audit_intel_vectorizer_lowering_recurrences import CALLOC, STRLEN
from .audit_intel_vectorizer_lowering_scaffold import LAYOUT_STRING
from .audit_intel_vectorizer_opcode_tables import ATEXIT
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import map_ranges


ENTER, MAIN_CALL, VISIT = 0x346F40, 0x347080, 0x347085
RANGES = {
    "set_up_the_forward_vectorizer": (ENTER, VISIT),
    "construct_compiler_context": (0x5A05A0, 0x5A05E5),
    "construct_the_function_value": (0x338270, 0x3382D1),
}
CODE = (
    0x34000, 0x172000, 0x273000, 0x274000, 0x27B000, 0x280000, 0x281000, 0x282000,
    0x2BD000, 0x2BE000, 0x2BF000, 0x32E000, 0x338000, 0x346000, 0x347000, 0x3A7000,
    0x3BA000, 0x45D000, 0x45E000, 0x481000, 0x482000, 0x484000, 0x486000, 0x4C1000,
    0x4C2000, 0x4C3000, 0x4C4000, 0x51E000, 0x527000, 0x56F000, 0x5A0000, 0x5A1000,
    0x5C4000, 0x5C5000, 0x613000, 0x614000, 0x615000, 0x616000, 0x617000, 0x6FA000,
    0x82E000, 0x82F000, 0x830000, 0xAD5000, 0xAD7000, 0xAD8000, 0xB1D000, 0x1706000,
    0x1708000, 0x170A000, 0x172C000, 0x172D000,
)
DATA = (
    0x1BF7000, 0x1EDF000, 0x1EE0000, 0x1EE1000, 0x1EE4000, 0x1EE8000, 0x1EFA000, 0x1EFB000,
    0x1F00000, 0x1F04000, 0x1F09000, 0x1F0A000, 0x1F14000, 0x1F15000, 0x1F1F000, 0x1F21000,
    0x1F2D000, 0x1F2E000, 0x1F2F000, 0x1F30000, 0x1F34000, 0x1F37000, 0x1F3F000, 0x1F40000,
    0x1F42000, 0x1F43000, 0x1F45000, 0x1F48000, 0x1F49000, 0x1F4B000, 0x1F4C000, 0x1F4D000,
    0x1F4E000, 0x1F55000, 0x1F58000, 0x1F6F000, 0x1F79000, 0x215B000, 0x21D2000,
)
PRIMITIVES = ((0x728, 2), (0x818, 0x80D), (0x830, 0x100D), (0x848, 0x200D), (0x860, 0x400D))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x346F84, 0x5A05A0), (0x346FC8, 0x82EFA0), (0x346FEF, 0x8306A0),
                         (0x34705E, 0x4C1A00), (MAIN_CALL, 0x338270)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    for site, name in ((0x346F89, "AbstractModule"), (0x347063, "main")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name.encode("ascii")
    return dict(ranges=ranges, support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest()
                                       for page in (*CODE, *DATA)}, fixtures=[
        "call the original driver before it visits the binary function tree",
        "binary context, original x86 builder methods, and runtime allocation and memory services",
        "compiler context, module, function type, and main value built by the original driver",
    ])


class NativeVectorizerDriverContext:
    def install_driver_context(self, image, *, extra_code=(), extra_data=()):
        code, data = (*CODE, *extra_code), (*DATA, *extra_data)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in code),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in data), UC_PROT_READ, reuse_pages=True)
        image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        owned = set(code) | set(data)
        for block in image.DIRECTORY_ENTRY_BASERELOC:
            for entry in block.entries:
                if entry.type == 10 and entry.rva & -0x1000 in owned:
                    absolute, = unpack("<Q", read_rva(image, entry.rva, 8))
                    self.put(entry.rva, "Q", absolute - image.OPTIONAL_HEADER.ImageBase)
        runtime = (FILL, LOCK, UNLOCK, MAKE_LABEL, CALLOC, STRLEN, ALIGNED_ALLOCATE, ALLOCATION_FREE, ATEXIT)
        for site in (*self.service_hooks, *runtime):
            if site & -0x1000 in owned:
                self.machine.mem_write(site, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.record_main_type, begin=MAIN_CALL, end=MAIN_CALL)

    def record_main_type(self, uc, address, size, data):
        self.main_type = uc.reg_read(UC_X86_REG_RCX)

    def setup_native_module(self, context, stack, *, state=None, output=None):
        if state is None:
            state = self.reserve(0x40)
        if output is None:
            output = self.reserve(0x40)
        self.main_type = 0
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RCX, state),
                                (UC_X86_REG_RDX, output), (UC_X86_REG_R8, context)):
            self.machine.reg_write(register, value)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(ENTER, VISIT, count=1_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == VISIT and not self.locked
        rsp = self.machine.reg_read(UC_X86_REG_RSP)
        module, = self.get(rsp + 0x30, "Q")
        main = self.machine.reg_read(UC_X86_REG_RAX)
        compiler, target = self.get(module + 0x1D0, "Q8xQ")
        compiler_state, = self.get(compiler, "Q")
        assert compiler == rsp + 0x48 and self.allocations[compiler_state] == 0xC28
        assert self.get(target + 0x20, "Q") == (module,)
        assert self.get(main + 0x18, "Q") == (self.main_type,)
        descriptor, tag, children, types = self.get(self.main_type, "QIIQ")
        assert (descriptor, tag, children) == (compiler, 0xE, 3)
        result, argument, pointer = self.get(types, "3Q")
        assert result == argument == compiler_state + 0x848 and self.get(pointer, "QII") == (compiler, 0xF, 0)
        assert self.get(main + 8, "Q") == (pointer,)
        for offset, metadata in PRIMITIVES:
            assert self.get(compiler_state + offset, "QI") == (compiler, metadata)
        return module, compiler_state, main


class VectorizerDriverContextProbe(NativeVectorizerDriverContext, VectorizerLoweringBodyProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_driver_context(image)


def compare(probe):
    probe.heap_cursor, probe.allocations = probe.heap_base, {}
    contexts, modules, compilers, mains = set(), set(), set(), set()
    for i in range(2):
        _, context, _ = VectorizerEntryValueProbe.prepare_register_context(probe, REGISTER_COUNT)
        module, compiler_state, main = probe.setup_native_module(context, probe.stack_pointer - i * 0x2000)
        contexts.add(context)
        modules.add(module)
        compilers.add(compiler_state)
        mains.add(main)
    assert len(contexts) == len(modules) == len(compilers) == len(mains) == 2
    layout = probe.image.get_string_at_rva(LAYOUT_STRING).decode("ascii")
    return dict(contexts=len(contexts), module_name="AbstractModule", main_type=["i32", ["i32", "ptr"]],
                primitive_headers=PRIMITIVES, module_data_layout=layout)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverContextProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
