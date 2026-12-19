"""Replay Intel's numeric configuration registration and exported dispatch."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone.x86_const import X86_REG_R15, X86_REG_RAX, X86_REG_RDI
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_XMM0,
)

from .audit_intel_application_overrides import ApplicationOverrideProbe, observe as observe_options, qualified
from .audit_intel_application_presets import READY, STACK
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


SET_CONFIG, PROXY, SWITCH_TABLE = 0x202AC0, 0x203A00, 0x1ECEA2C
TLS_SLOT, STATIC_EPOCH, TEB = 0x22191F0, 0x2254678, 0x5400000
MAP_INIT, REGISTER_KEYS = (0x617C7, 0x6186D), (0x69426, 0x69987)
FIXTURE_SETTER = 0x5401000
AFFINITY, MODULES = "PinnedThreadAffinity", "TargetImageList"
OPTIONS = {
    0xFFFFFD89: (AFFINITY, 0x6942D, 0x69434, 0x1EC3128, (0x83850, 0x83BD9)),
    0xFFFFFD8A: (MODULES, 0x69445, 0x6944C, 0x1EC31A8, (0x85690, 0x862B3)),
}
RANGES = {
    "construct_numeric_index": MAP_INIT,
    "register_compiled_numeric_ids": REGISTER_KEYS,
    "assign_numeric_buckets": (0x76690, 0x768AB),
    "clear_numeric_map": (0x794E0, 0x79895),
    "set_ibt_config": (SET_CONFIG, 0x203831),
    "set_ibt_config_proxy": (PROXY, 0x203A19),
    **{f"parse_{key}": span for key, _, _, _, span in OPTIONS.values()},
}


def observe(path, image, indices):
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    exports = {entry.name: entry.address for entry in image.DIRECTORY_ENTRY_EXPORT.symbols}
    assert (exports[b"SetIbtConfig"], exports[b"SetIbtConfigProxy"]) == (SET_CONFIG, PROXY)
    code, spans = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0x202E26], 1) == SWITCH_TABLE
    assert code[0x203A0E].op_str == hex(SET_CONFIG)
    base = image.OPTIONAL_HEADER.ImageBase
    registered = []
    for number, (name, load, store, table, parse) in OPTIONS.items():
        option = qualified(name)
        selector = code[load].operands[1].mem
        assert selector.base == X86_REG_RDI and selector.disp == 0x80 + 8 * indices[option]
        assert code[store].operands[1].imm & 0xFFFFFFFF == number
        assert struct.unpack("<Q", read_rva(image, table + 8, 8))[0] - base == parse[0]
        registered.append(dict(id=number, option=option, option_index=indices[option], setter_rva=parse[0]))
    routes = {}
    raw = read_rva(image, SWITCH_TABLE, 4 * len(indices))
    for name, index in indices.items():
        target = SWITCH_TABLE + struct.unpack_from("<i", raw, index * 4)[0]
        load = code[target]
        selector = load.operands[1].mem
        assert load.mnemonic == "mov" and selector.base == X86_REG_R15
        assert selector.disp == 0x80 + 8 * index
        load_table = code[target + load.size]
        load_text = code[load_table.address + load_table.size]
        method = code[load_text.address + load_text.size]
        assert load_table.op_str == "rax, qword ptr [rcx]"
        assert load_text.op_str == "rdx, [rbp - 0x20]"
        assert method.mnemonic == "call" and method.operands[0].mem.base == X86_REG_RAX
        assert method.operands[0].mem.disp == 8
        routes[name] = target
    return spans, registered, routes


class ConfigExportProbe(ApplicationOverrideProbe):
    def __init__(self, image, applications, indices, literals):
        super().__init__(image, applications, indices, literals)
        vm = self.machine
        map_ranges(vm, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(vm, image, ((SWITCH_TABLE, SWITCH_TABLE + 4 * len(indices)), (0x1ECD750, 0x1ECD788)),
                   UC_PROT_READ, reuse_pages=True)
        vm.mem_map(TLS_SLOT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(TEB, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(FIXTURE_SETTER, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(FIXTURE_SETTER, b"\xc3")
        vm.hook_add(UC_HOOK_CODE, self.record_setter, begin=FIXTURE_SETTER, end=FIXTURE_SETTER)
        vm.reg_write(UC_X86_REG_GS_BASE, TEB)
        self.put(TEB + 0x58, "Q", TEB + 0x100)
        self.put(TEB + 0x100, "Q", TEB + 0x200)
        self.put(TLS_SLOT, "I", 0)
        self.put(STATIC_EPOCH, "I", 0)
        self.called = []

    def record_setter(self, vm, address, size, data):
        this, payload = (vm.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        self.called.append((self.read_string(this + 8), self.read_string(payload)))
        vm.reg_write(UC_X86_REG_RAX, self.setter_result)

    def initialize(self, reverse, native):
        context, values = self.seed_options({MODULES: ("fixture.dll", "long-named-before.dll")}, reverse)
        vtables = self.reserve(16 * len(OPTIONS))
        frame = STACK + 0x4100
        vm = self.machine
        vm.reg_write(UC_X86_REG_RBP, frame)
        vm.reg_write(UC_X86_REG_RSP, self.stack_pointer & -16)
        vm.reg_write(UC_X86_REG_RSI, context)
        vm.reg_write(UC_X86_REG_XMM0, 0)
        self.put(frame + 0x1C68, "Q", context)
        for start, end in (MAP_INIT, REGISTER_KEYS):
            vm.emu_start(start, end, count=5000)
            assert vm.reg_read(UC_X86_REG_RIP) == end
        head, count, buckets = self.get(context + 0x3D8, "3Q")
        assert count == len(OPTIONS)
        expected_options = {}
        for index, (number, (name, _, _, _, parse)) in enumerate(OPTIONS.items()):
            option = qualified(name)
            slot, = self.get(context + 0x80 + 8 * self.indices[option], "Q")
            expected_options[number] = slot
            self.machine.mem_write(slot + 8, bytes(vm.mem_read(self.make_string(option), 32)))
            table = vtables + 16 * index
            self.put(table + 8, "Q", parse[0] if native else FIXTURE_SETTER)
            self.put(slot, "Q", table)
            values[name] = slot + 0x30
        first, last = self.get(head, "2Q")
        assert self.get(first + 8, "Q") == (head,) and self.get(last, "Q") == (head,)
        assert self.get(first, "Q") == (last,) and self.get(last + 8, "Q") == (first,)
        assert dict(self.get(node + 0x10, "I4xQ") for node in (first, last)) == expected_options
        assert buckets and self.get(context + 0x400, "2Q") == (7, 8)
        self.put(values[AFFINITY], "I", 0x1234)
        self.put(READY, "B", 1)
        return values

    def set_config(self, number, text, proxy):
        data = self.reserve(80)
        self.machine.mem_write(data, struct.pack("<I", number) + text.encode("ascii") + b"\0")
        allocations = set(self.allocations)
        status = self.call(PROXY, data) if proxy else self.call(SET_CONFIG, number, data + 4)
        assert self.allocations.keys() <= allocations
        return status


def compare(image, applications, indices, literals):
    probe = ConfigExportProbe(image, applications, indices, literals)
    affinity, modules = OPTIONS
    statuses = []
    for proxy in (False, True):
        for reverse in (False, True):
            values = probe.initialize(reverse, native=True)
            assert probe.set_config(affinity, "", proxy) == 4
            assert probe.get(values[AFFINITY], "I") == (0x1234,)
            before, _, limit = probe.get(values[MODULES], "3Q")
            assert probe.set_config(modules, "", proxy) == 0
            assert probe.get(values[MODULES], "3Q") == (before, before, limit)
            statuses.extend((4, 0))
            probe.initialize(reverse, native=False)
            for number, (name, _, _, _, _) in OPTIONS.items():
                for value in ("0x31", "fixture.dll,long-named-after.dll"):
                    for accept in (False, True):
                        probe.called.clear()
                        probe.setter_result = int(accept)
                        status = probe.set_config(number, value, proxy)
                        assert status == (0 if accept else 4)
                        assert probe.called == [(qualified(name), value)]
                        statuses.append(status)
            probe.called.clear()
            assert probe.set_config(0xFFFFFD8B, "fixture", proxy) == 3 and not probe.called
            probe.put(READY, "B", 0)
            assert probe.set_config(affinity, "0x31", proxy) == 1 and not probe.called
            statuses.extend((3, 1))
    assert probe.call(PROXY, 0) == 2
    statuses.append(2)
    return dict(cases=len(statuses), return_codes={str(code): statuses.count(code) for code in sorted(set(statuses))},
                native_empty_affinity="reject without changing value", native_empty_module_list="accept and clear")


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
    _, applications, indices, literals = observe_options(args.dll, image)
    ranges, keys, routes = observe(args.dll, image, indices)
    result = dict(sha256=digest, ranges=ranges, registered_options=keys, dispatch_rvas=routes,
                  fixtures=["initialized TLS and named option objects", "runtime allocation and byte movement",
                            "recording virtual setters for nonempty dispatch cases"],
                  comparison=compare(image, applications, indices, literals))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
