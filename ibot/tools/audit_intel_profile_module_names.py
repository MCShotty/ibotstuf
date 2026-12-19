"""Compare Intel's ordered module-name vector with the reference for every shipped application preset."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ..reference.application_profiles import profile_module_names
from .audit_intel_application_dispatch import API_STUBS, ApplicationDispatchProbe, observe as observe_startup
from .audit_intel_application_overrides import observe as observe_options
from .audit_intel_application_presets import MEMCMP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_pass_sequence import RANGES as SEQUENCE_RANGES, SequenceProbe, observe as observe_sequence
from .audit_intel_x86_shortening import map_ranges


BUILD, NAMES_READY = 0x109DB6, 0x10A5B3
RANGES = {
    "build_ordered_module_names": (BUILD, NAMES_READY),
    "concatenate_image_name": (0xBE9F0, 0xBEB06),
    "append_configured_name": (0xBF890, 0xBFBD5),
    "search_device_name": (0x3B8B70, 0x3B8D5B),
}
API_CALLS = {"RegOpenKeyExA": (0x10A3DE,), "RegEnumKeyExA": (0x10A48E,), "RegCloseKey": (0x10A550, 0x10A5A8)}
PCI_PATH = r"SYSTEM\CurrentControlSet\Enum\PCI"
DRIVER = "nvwgf2umx.dll"
PCI_CASES = {"key unavailable": None, "empty key": (), "other vendors": ("VEN_8086&DEV_0001", "VEN_1002&DEV_0002"),
             "NVIDIA present": ("VEN_8086&DEV_0001", "VEN_10DE&DEV_0003", "VEN_1002&DEV_0002")}
FRAME, HANDLE = 0x5501000, 0xABCD


def observe(path, image, indices):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, option in ((0x109DD5, "ExcludeExe"), (0x10A21F, "TargetImageList")):
        assert instructions[site].operands[1].mem.disp == 0x80 + 8 * indices["Settings::" + option]
    assert rip_target(instructions[0x109DCE], 1) == rip_target(instructions[0x10A218], 1) == OPTIONS_GLOBAL
    assert instructions[0x109E00].op_str == "0xbe9f0" and instructions[0x10A36A].op_str == "0xbf890"
    assert instructions[0x10A44B].op_str == hex(MEMCMP) and instructions[0x10A4DF].op_str == "0x3b8b60"
    assert instructions[0x10A380].operands[1].imm == len(DRIVER)
    name = DRIVER.encode("ascii")
    for pc, offset in ((0x10A398, 0), (0x10A3A9, 5)):
        assert instructions[pc].operands[1].imm.to_bytes(8, "little") == name[offset:offset + 8]
    strings = {}
    for site, operand, data in ((0x10A3CE, 1, PCI_PATH), (0x10A4D8, 1, "VEN_10DE")):
        address = rip_target(instructions[site], operand)
        assert image.get_string_at_rva(address) == data.encode("ascii")
        strings[address] = data
    imports = {i.name.decode(): i.address - image.OPTIONAL_HEADER.ImageBase for dll in image.DIRECTORY_ENTRY_IMPORT
               for i in dll.imports if i.name and i.name.decode() in API_CALLS}
    assert set(imports) == set(API_CALLS)
    for name, sites in API_CALLS.items():
        assert all(rip_target(instructions[site], 0) == imports[name] for site in sites)
    return ranges, strings, imports


class ModuleNameProbe(ApplicationDispatchProbe):
    def __init__(self, image, applications, indices, literals, startup_imports, defaults, initialized, strings, imports):
        super().__init__(image, applications, indices, literals, startup_imports, defaults, initialized)
        code = (*RANGES.values(), (0x3B8B60, 0x3B8B65), (0x3BAB10, 0x3BAB2E))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        data = [(s, s + len(value) + 1) for s, value in strings.items()]
        map_ranges(self.machine, image, (*data, (0x215BEC0, 0x215BEC8), *((s, s + 8) for s in imports.values())),
                   UC_PROT_READ, reuse_pages=True)
        for i, name in enumerate(API_CALLS):
            stub = API_STUBS + 0x200 + 16 * i
            self.put(imports[name], "Q", stub)
            self.machine.mem_write(stub, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, self.registry, name, begin=stub, end=stub)
        self.machine.mem_map(FRAME - 0x1000, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def registry(self, machine, address, size, name):
        first, second, third, fourth, sp = (machine.reg_read(reg) for reg in
            (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9, x86.UC_X86_REG_RSP))
        ret, = self.get(sp, "Q")
        assert ret - 6 in API_CALLS[name]
        if name == "RegOpenKeyExA":
            assert first == 0xFFFFFFFF80000002 and third == 0 and fourth == 0x20019
            assert bytes(machine.mem_read(second, len(PCI_PATH) + 1)) == PCI_PATH.encode() + b"\0"
            result = 2 if self.pci is None else 0
            if result == 0:
                self.put(self.get(sp + 0x28, "Q")[0], "Q", HANDLE)
            self.events.append(("open", result))
        elif name == "RegEnumKeyExA":
            assert first == HANDLE and self.pci is not None and second <= len(self.pci)
            assert self.get(fourth, "I") == (256,) and self.get(sp + 0x28, "4Q") == (0, 0, 0, 0)
            result = 259 if second == len(self.pci) else 0
            if result == 0:
                payload = self.pci[second].encode("ascii")
                assert len(payload) < 256
                machine.mem_write(third, payload + b"\0")
                self.put(fourth, "I", len(payload))
            self.events.append(("enumerate", second, result))
        else:
            assert first == HANDLE
            result = 0
            self.events.append(("close", ret - 6))
        machine.reg_write(x86.UC_X86_REG_RAX, result)

    def published_settings(self):
        return (bool(self.read_value(self.values["ExcludeExe"], "ExcludeExe", 0)),
                self.read_value(self.values["TargetImageList"], "TargetImageList", ()))

    def names(self, stem, pci):
        exclude, configured = self.published_settings()
        self.pci, self.events = pci, []
        self.machine.mem_write(FRAME - 0x80, bytes(0x400))
        self.machine.reg_write(x86.UC_X86_REG_RBP, FRAME)
        self.machine.reg_write(x86.UC_X86_REG_RSP, FRAME - 0x80)
        descriptor = self.reserve(0x140)
        self.put(FRAME + 0x278, "Q", descriptor)
        for offset, value in ((0x28, stem), (0x88, ".exe")):
            self.machine.mem_write(descriptor + offset, bytes(self.machine.mem_read(self.make_string(value), 32)))
        self.run_to(BUILD, NAMES_READY)
        actual = self.read_value(FRAME + 0x280, "TargetImageList", ())
        assert actual == profile_module_names(stem + ".exe", configured, exclude_executable=exclude, pci_subkeys=pci)
        assert self.published_settings() == (exclude, configured)
        expected = []
        for module in configured:
            if module != DRIVER:
                continue
            if pci is None:
                expected.append(("open", 2))
                continue
            expected.append(("open", 0))
            for index, subkey in enumerate(pci):
                expected.append(("enumerate", index, 0))
                if "VEN_10DE" in subkey:
                    expected.append(("close", 0x10A5A8))
                    break
            else:
                expected.extend((("enumerate", len(pci), 259), ("close", 0x10A550)))
        assert self.events == expected
        return dict(names=actual, registry_events=self.events)


def make_replay(path, image, probe_type=ModuleNameProbe):
    _, startup_imports, initialized = observe_startup(path, image)
    _, applications, indices, literals = observe_options(path, image)
    ranges, strings, imports = observe(path, image, indices)
    _, sites, defaults = observe_sequence(path, image, observe_dispatch(path))
    sequence = SequenceProbe(image, sites, SEQUENCE_RANGES.values())
    calls = tuple(site for site, row in sites.items() if row["option_slot"] is None or defaults[row["option_slot"]]["value"])
    probe = probe_type(image, applications, indices, literals, startup_imports, defaults, initialized, strings, imports)
    return probe, applications, sequence, calls, ranges, imports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.sha256(args.dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(args.dll), fast_load=True)
    probe, applications, sequence, calls, ranges, imports = make_replay(args.dll, image)
    cases = []
    for row in [*applications, None]:
        key = row["name"] if row else "RenderLab"
        probe.evaluate(f"C:\\Programs\\{key}.exe", key, row, sequence, calls)
        exclude, configured = probe.published_settings()
        inventories = {label: probe.names(key, pci) for label, pci in PCI_CASES.items()}
        cases.append(dict(application=key, recognized=bool(row), exclude_executable=exclude,
                          configured_modules=configured, inventories=inventories))
    # Use the same unlisted profile to distinguish substring matching from prefix
    # matching and to exercise the native short-string branch.
    device_controls = []
    for subkeys, included in ((("USB", "X_VEN_10DE_tail"), True), (("VEN_10DE",), True),
                              (("ven_10de", "VEN_10D"), False)):
        control = probe.names("RenderLab", subkeys)
        assert (DRIVER in control["names"]) == included
        device_controls.append(dict(subkeys=subkeys, **control))
    # Supply repeated names to exercise both equal-name branches and ordering.
    duplicates = ("RenderLab.exe", "work.dll", "work.dll", "Work.dll", "render-stage.dll", "work.dll")
    probe.write_value(probe.values["TargetImageList"], "TargetImageList", duplicates)
    duplicate_result = probe.names("RenderLab", ())
    assert duplicate_result["names"] == ("RenderLab.exe", "work.dll", "Work.dll", "render-stage.dll")
    counts = Counter()
    for case in cases:
        for result in case["inventories"].values():
            counts["candidate_lists"] += 1
            counts["empty_lists"] += not result["names"]
            counts["lists_with_main"] += case["application"] + ".exe" in result["names"]
            counts["lists_with_driver"] += DRIVER in result["names"]
            counts["registry_queries"] += bool(result["registry_events"])
    result = dict(sha256=digest, ranges=ranges, imports=imports, key=PCI_PATH, device_substring="VEN_10DE",
                  fixtures=["published native application settings, recovered defaults and an existing image descriptor",
                            "ASCII stem and .exe descriptor fields supplied for each input",
                            "four simulated read-only Windows PCI inventories and original name selection",
                            "runtime allocation, string copy and byte comparison supplied by the existing replay"],
                  pci_inventories=PCI_CASES, shipped_presets=len(applications), unlisted_cases=1, totals=dict(counts),
                  device_name_controls=device_controls, duplicate_control=dict(configured=duplicates, **duplicate_result),
                  cases=cases)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
