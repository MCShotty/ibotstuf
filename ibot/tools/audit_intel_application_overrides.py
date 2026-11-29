"""Replay all compiled Intel application callbacks and their settings changes."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path

from capstone.x86_const import X86_OP_IMM, X86_REG_RBP, X86_REG_RDX, X86_REG_RIP
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_application_presets import (
    HEAP, OPTIONS_POINTER, READY, STRING_FROM_C, ApplicationPresetProbe, observe as observe_presets,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


CALLBACKS = {
    0x87870: (0x887E8, {"TestSection::bool_config": 1, "TestSection::int_config": 1, "TestSection::ulong_config": 1024,
                        "TestSection::str_config": "Override", "EnableAllPersistentStorage": 0, "TargetImageList": (),
                        "ExcludeExe": 0, "PinHotThreads": 0}),
    0x89680: (0x898A0, {"DoFilterIncompleteFunc": 1}),
    0x89940: (0x89B5D, {"PinnedThreadExclusiveCores": 1}),
    0x89C00: (0x8A775, {"TargetImageList": ("FC_m64d3d12.dll", "nvwgf2umx.dll"), "ExcludeExe": 1, "DoSpecFilter": 1,
                        "HotThreadThreshold": 12, "PinnedThreadIdentityMap": 1, "PinnedThreadExclusiveCores": 1}),
    0x8AC70: (0x8B1FE, {"TargetImageList": ("UnityPlayer.dll", "UnityPlayer_LVB.dll", "nvwgf2umx.dll"),
                        "DoSpecFilter": 1, "ExcludeExe": 1}),
    0x8B520: (0x8B740, {"ParallelRun": 0}),
    0x8B7E0: (0x8BDCB, {"TargetImageList": ("UnityPlayer.dll", "nvwgf2umx.dll"),
                        "DebugNoOptimizeFuncAddresses": "0x1414a7980", "ExcludeExe": 1}),
    0x8C1D0: (0x8C559, {"TargetImageList": ("UnityPlayer.dll", "GameAssembly.dll", "nvwgf2umx.dll"), "ExcludeExe": 1}),
    0x8C7E0: (0x8C9FD, {"PinHotThreads": 0}),
    0x8CAA0: (0x8CCBD, {"PinnedThreadIdentityMap": 1}),
    0x8CD60: (0x8D182, {"PinnedThreadIdentityMap": 1, "PinnedThreadExclusiveCores": 1}),
    0x8D2D0: (0x8D79E, {"TargetImageList": (), "ExcludeExe": 1, "PinHotThreads": 0}),
    0x8D9D0: (0x8DD29, {"TargetImageList": ("Returnal-Engine-Win64-Shipping.dll", "nvwgf2umx.dll"), "ExcludeExe": 1}),
    0x8DFA0: (0x8E2F9, {"TargetImageList": ("WHGame.dll", "nvwgf2umx.dll"), "ExcludeExe": 1}),
    0x8E570: (0x8E81C, {"DebugNoOptimizeFuncAddresses": "0x143a2f840,0x145bced20,0x14392bf20,0x143913430"}),
}
SCALAR_DEFAULTS = {
    "TestSection::bool_config": (0x63BB1, 0x63B9C, 0, "B"),
    "TestSection::int_config": (0x63C1B, 0x63C03, 0, "I"),
    "TestSection::ulong_config": (0x63C7B, 0x63C63, 0, "I"),
    "DoSpecFilter": (0x65F08, 0x65EF0, 0, "I"),
    "DoFilterIncompleteFunc": (0x65F68, 0x65F50, 0, "I"),
    "EnableAllPersistentStorage": (0x66028, 0x66010, 1, "I"),
    "ParallelRun": (0x660E8, 0x660D0, 1, "I"),
    "ExcludeExe": (0x667F9, 0x66855, 0, "B"),
    "PinnedThreadIdentityMap": (0x66CFE, 0x66CDE, 0, "B"),
    "PinnedThreadExclusiveCores": (0x66E82, 0x66EDE, 0, "B"),
    "PinHotThreads": (0x66F85, 0x66F65, 1, "B"),
    "HotThreadThreshold": (0x67045, 0x6702D, 6, "I"),
}
DEFAULT_NAMES = (0x6218C, 0x63339)
CONSTRUCTOR = (0x63B9C, 0x67C4D)
RANGES = {
    "construct_option_key_index": DEFAULT_NAMES,
    "construct_option_default_values": CONSTRUCTOR,
    "construct_temporary_string_vector": (0x787B0, 0x788A7),
    "replace_named_string_vector": (0x88F80, 0x89494),
    "assign_string_value": (0x88E30, 0x88F80),
    "destroy_string_value": (0x348C0, 0x34946),
    **{f"callback_{rva:x}": (rva, end) for rva, (end, _) in CALLBACKS.items()},
}
DEFAULTS = {name: row[2] for name, row in SCALAR_DEFAULTS.items()}
DEFAULTS.update({"TestSection::str_config": "", "DebugNoOptimizeFuncAddresses": "", "TargetImageList": ("nvwgf2umx.dll",)})
VALUE_LANES = {name: row[3] for name, row in SCALAR_DEFAULTS.items()}


def qualified(option):
    return option if "::" in option else f"Settings::{option}"


def observe(path, image):
    _, applications = observe_presets(path, image)
    callbacks = {row["callback_rva"] for row in applications if row["callback_rva"]}
    assert callbacks == set(CALLBACKS)
    instructions, spans = observe_instruction_ranges(path, image, RANGES)
    indices, literals = {}, {}
    ordered = tuple(instructions.values())
    for i, inst in enumerate(ordered):
        if (inst.mnemonic != "lea" or inst.operands[0].reg != X86_REG_RDX
                or inst.operands[1].mem.base != X86_REG_RIP):
            continue
        if DEFAULT_NAMES[0] <= inst.address < DEFAULT_NAMES[1]:
            call, nop, store = ordered[i + 1:i + 4]
            assert call.op_str == hex(STRING_FROM_C) and nop.mnemonic == "nop"
            assert store.mnemonic == "mov" and store.operands[1].type == X86_OP_IMM
            index = store.operands[1].imm
            assert index == len(indices) and store.operands[0].mem.base == X86_REG_RBP
            assert store.operands[0].mem.disp == 0x208 + 40 * index
            indices[image.get_string_at_rva(rip_target(inst, 1)).decode("ascii")] = index
        if any(start <= inst.address < end for start, (end, _) in CALLBACKS.items()):
            pointer = rip_target(inst, 1)
            literals[pointer] = image.get_string_at_rva(pointer).decode("ascii")
    assert len(indices) == 103
    for option, (name_site, store_site, default, lane) in SCALAR_DEFAULTS.items():
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)).decode("ascii") == qualified(option)
        store = instructions[store_site]
        assert store.mnemonic == "mov" and store.operands[1].imm == default
        assert store.operands[0].size == (1 if lane == "B" else 4)
    for site, literal in ((0x63CD1, b""), (0x64A46, b""), (0x65148, b"nvwgf2umx.dll")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == literal
    return spans, applications, indices, literals


def option_hash(name):
    digest = 0xCBF29CE484222325
    for byte in name.encode("ascii"):
        digest = ((digest ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return digest


class ApplicationOverrideProbe(ApplicationPresetProbe):
    def __init__(self, image, applications, indices, literals):
        super().__init__(image, applications)
        self.indices = indices
        code = tuple(span for role, span in RANGES.items() if not role.startswith("construct_option_"))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        strings = tuple((address, address + len(label) + 1) for address, label in literals.items())
        map_ranges(self.machine, image, strings, UC_PROT_READ, reuse_pages=True)

    def write_value(self, pointer, name, value):
        if name in VALUE_LANES:
            self.put(pointer, VALUE_LANES[name], value)
        elif isinstance(value, str):
            self.machine.mem_write(pointer, bytes(self.machine.mem_read(self.make_string(value), 32)))
        else:
            begin = self.reserve(32 * len(value)) if value else 0
            for i, string in enumerate(value):
                self.machine.mem_write(begin + 32 * i, bytes(self.machine.mem_read(self.make_string(string), 32)))
            self.put(pointer, "3Q", begin, begin + 32 * len(value), begin + 32 * len(value))

    def read_string(self, address):
        inline, length, capacity = self.get(address, "16s2Q")
        assert length <= capacity < 256
        if capacity < 16:
            return inline[:length].decode("ascii")
        pointer = int.from_bytes(inline[:8], "little")
        return self.machine.mem_read(pointer, length).decode("ascii")

    def read_value(self, address, name, example):
        if name in VALUE_LANES:
            return self.get(address, VALUE_LANES[name])[0]
        if isinstance(example, str):
            return self.read_string(address)
        begin, end, limit = self.get(address, "3Q")
        assert 0 <= begin <= end <= limit and (end - begin) % 32 == 0
        return tuple(self.read_string(ptr) for ptr in range(begin, end, 32))

    def seed_options(self, initial, reversed_index):
        self.heap, self.allocations = HEAP, {}
        context, head = self.reserve(0x410), self.reserve(0x38)
        buckets = self.reserve(128 * 16)
        end = buckets + 128 * 16
        self.put(context + 0x40, "f4x7Q", 1.0, head, len(self.indices), buckets, end, end, 127, 128)
        records, pointers = defaultdict(list), {}
        reverse_names = {qualified(option): option for option in initial}
        options = reversed(tuple(self.indices)) if reversed_index else self.indices
        for name in options:
            index = self.indices[name]
            node, option = self.reserve(0x38), self.reserve(0x50)
            self.put(context + 0x80 + 8 * index, "Q", option)
            self.machine.mem_write(node + 0x10, bytes(self.machine.mem_read(self.make_string(name), 32)))
            self.put(node + 0x30, "I", index)
            records[option_hash(name) & 127].append(node)
            if name in reverse_names:
                key = reverse_names[name]
                pointers[key] = option + 0x30
                self.write_value(option + 0x30, key, initial[key])
            else:
                self.put(option + 0x30, "4Q", 13, 17, 23, 29)
        ordered = [head, *(node for group in records.values() for node in group), head]
        for before, node, after in zip(ordered[:-2], ordered[1:-1], ordered[2:], strict=True):
            self.put(node, "2Q", after, before)
        self.put(head, "2Q", ordered[1], ordered[-2])
        for bucket in range(128):
            nodes = records.get(bucket, (head,))
            self.put(buckets + 16 * bucket, "2Q", nodes[0], nodes[-1])
        self.put(OPTIONS_POINTER, "Q", context)
        return context, pointers

    def override(self, callback, initial, reverse):
        context, pointers = self.seed_options(initial, reverse)
        self.call(callback, READY, context)
        named_values = set(pointers.values())
        for index in self.indices.values():
            option, = self.get(context + 0x80 + index * 8, "Q")
            if option + 0x30 not in named_values:
                assert self.get(option + 0x30, "4Q") == (13, 17, 23, 29)
        return {name: self.read_value(pointer, name, initial[name]) for name, pointer in pointers.items()}


def compare(image, applications, indices, literals):
    probe = ApplicationOverrideProbe(image, applications, indices, literals)
    assert all(qualified(option) in indices for option in DEFAULTS)
    configured = {name: 1 - DEFAULTS[name] if lane == "B" else 73 for name, lane in VALUE_LANES.items()}
    configured.update({"TestSection::str_config": "existing option string",
                       "DebugNoOptimizeFuncAddresses": "existing option string",
                       "TargetImageList": ("fixture.dll", "other-fixture.dll")})
    runs, changed, witnesses = 0, 0, []
    for callback, (_, updates) in CALLBACKS.items():
        for initial in (DEFAULTS, configured):
            for reverse in (False, True):
                result = probe.override(callback, initial, reverse)
                assert result == {**initial, **updates}, (hex(callback), result)
                runs += 1
                changed += sum(result[name] != value for name, value in initial.items())
        witnesses.append(dict(callback_rva=callback,
                              applications=[row["name"] for row in applications if row["callback_rva"] == callback],
                              assignments=updates, changes_from_defaults={name: value for name, value in updates.items()
                                                                          if value != DEFAULTS[name]}))
    return dict(runs=runs, settings_changes=changed, known_settings=len(indices), witnesses=witnesses)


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
    spans, applications, indices, literals = observe(args.dll, image)
    result = dict(sha256=digest, ranges=spans, option_indices=indices, constructor_values=DEFAULTS,
                  fixtures=["constructor defaults and preconfigured option objects", "native name index layout",
                            "runtime allocation and string copying"],
                  comparison=compare(image, applications, indices, literals))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
