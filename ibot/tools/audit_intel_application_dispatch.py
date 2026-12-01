"""Follow the main executable's name through Intel preset selection, settings publication and pass dispatch."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_application_overrides import CALLBACKS, DEFAULTS, ApplicationOverrideProbe, observe as observe_options
from .audit_intel_application_presets import HEAP, OPTIONS_POINTER, READY, SELECTED, STACK, TABLE_READY
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_pass_sequence import RANGES as SEQUENCE_RANGES, SequenceProbe, observe as observe_sequence
from .audit_intel_x86_shortening import map_ranges


PATH_CALL, KEY_READY, LOOKUP_DONE = 0x1FD7B2, 0x1FD7BB, 0x1FD88D
PUBLISH, PUBLISHED = 0x1FED67, 0x1FED92
CODEPAGE, FILL = 0x3B9DB4, 0x203A30
API_STUBS = 0x5400000
IMPORT_NAMES = ("GetModuleFileNameA", "MultiByteToWideChar", "WideCharToMultiByte")
CODE = ((0x34000, 0x37000), (0x5A000, 0x5D000), (0x3B8000, 0x3BA000), (0x1706EA0, 0x1706F34))
DATA = ((0x1753F00, 0x1753F04), (0x215BE80, 0x215BE84), (0x1ECE000, 0x1ECF000),
        (0x1ECD000, 0x1ECE000), (0x1ED4FF9, 0x1ED4FFE))
RANGES = {
    "build_process_preset_hash_table": (TABLE_READY, PATH_CALL),
    "query_process_key_and_select_callback": (PATH_CALL, LOOKUP_DONE),
    "retrieve_main_module_path": (0x5AC30, 0x5AD24),
    "select_filename_or_stem": (0x5B0D0, 0x5B565),
    "publish_options_and_call_selected_preset": (PUBLISH, PUBLISHED),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    expected_imports = {name.encode() for name in IMPORT_NAMES}
    imports = {entry.name.decode(): entry.address - image.OPTIONAL_HEADER.ImageBase
               for dll in image.DIRECTORY_ENTRY_IMPORT for entry in dll.imports if entry.name in expected_imports}
    assert set(imports) == set(IMPORT_NAMES) and rip_target(instructions[0x5AC5B], 0) == imports["GetModuleFileNameA"]
    assert image.get_string_at_rva(rip_target(instructions[0x5B275], 1)) == b".exe"
    assert rip_target(instructions[0x1FD87B], 0) == READY and rip_target(instructions[0x1FD886], 0) == SELECTED
    assert rip_target(instructions[0x1FED67], 1) == OPTIONS_POINTER and rip_target(instructions[0x1FED75], 0) == OPTIONS_GLOBAL
    assert (instructions[0x1FED88].mnemonic, instructions[0x1FED88].op_str) == ("call", "rax")
    return ranges, imports, rip_target(instructions[0x1FED8B], 0)


class ApplicationDispatchProbe(ApplicationOverrideProbe):
    def __init__(self, image, applications, indices, literals, imports, defaults, initialized):
        super().__init__(image, applications, indices, literals)
        self.initialized, self.defaults = initialized, defaults
        map_ranges(self.machine, image, (*CODE, *RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*DATA, *((s, s + 8) for s in imports.values())), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(OPTIONS_GLOBAL & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(API_STUBS, 4096, UC_PROT_READ | UC_PROT_EXEC)
        services = {CODEPAGE: "code page", FILL: "fill"}
        for i, name in enumerate(IMPORT_NAMES):
            stub = API_STUBS + 16 * i
            self.put(imports[name], "Q", stub)
            services[stub] = name
        for pc, name in services.items():
            self.machine.mem_write(pc, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, self.runtime, name, begin=pc, end=pc)
        for pc in CALLBACKS:
            self.machine.hook_add(UC_HOOK_CODE, self.record_callback, begin=pc, end=pc)
        self.options, self.values = self.seed_options(DEFAULTS, False)
        self.pass_slots = {}
        self.gate_writes = []
        for slot, row in defaults.items():
            assert slot == 0x80 + 8 * indices[row["name"]]
            pointer, = self.get(self.options + slot, "Q")
            self.put(pointer + 0x30, "I", row["value"])
            self.pass_slots[slot] = pointer + 0x30
            self.machine.hook_add(UC_HOOK_MEM_WRITE, self.record_gate_write, row["name"],
                                  begin=pointer + 0x30, end=pointer + 0x33)
        self.construct(applications)
        self.run_to(TABLE_READY, PATH_CALL)
        self.frame = self.machine.reg_read(x86.UC_X86_REG_RBP)
        self.start_registers = self.machine.context_save()
        self.start_allocations, self.start_heap = self.allocations.copy(), self.heap
        self.heap_bytes = bytes(self.machine.mem_read(HEAP, self.heap - HEAP))
        self.stack_bytes = bytes(self.machine.mem_read(STACK, 0x8000))
        self.application_globals = bytes(self.machine.mem_read(READY, 32))

    def run_to(self, start, stop):
        self.machine.ctl_flush_tb()
        self.machine.emu_start(start, stop, count=2_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == stop

    def runtime(self, machine, address, size, name):
        rcx, rdx, r8, r9, stack = (machine.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                                     x86.UC_X86_REG_R8, x86.UC_X86_REG_R9, x86.UC_X86_REG_RSP))
        if name == "fill":
            assert r8 < 4096
            machine.mem_write(rcx, bytes([rdx & 255]) * r8)
            result = rcx
        elif name == "code page":
            result = 65001
        elif name == "GetModuleFileNameA":
            payload = self.path.encode("ascii")
            assert rcx == 0 and r8 == 260 and 0 < len(payload) < r8
            machine.mem_write(rdx, payload + b"\0")
            self.path_queries += 1
            result = len(payload)
        else:
            destination, capacity = self.get(stack + 0x28, "2Q")
            units = r9 & 0xFFFFFFFF
            assert rcx & 0xFFFFFFFF == 65001 and 0 < units < 260
            if name == "MultiByteToWideChar":
                converted = bytes(machine.mem_read(r8, units)).decode("ascii").encode("utf-16-le")
                result = len(converted) // 2
            else:
                converted = bytes(machine.mem_read(r8, 2 * units)).decode("utf-16-le").encode("ascii")
                result = len(converted)
            if destination:
                assert capacity & 0xFFFFFFFF >= result
                machine.mem_write(destination, converted)
        machine.reg_write(x86.UC_X86_REG_RAX, result)

    def record_callback(self, machine, address, size, user_data):
        assert machine.reg_read(x86.UC_X86_REG_RCX) == READY and machine.reg_read(x86.UC_X86_REG_RDX) == self.options
        assert self.get(OPTIONS_GLOBAL, "Q") == (self.options,)
        self.callbacks.append(address)

    def record_gate_write(self, machine, access, address, size, value, name):
        self.gate_writes.append(name)

    def evaluate(self, path, key, row, sequence, expected_calls):
        self.machine.context_restore(self.start_registers)
        self.machine.mem_write(HEAP, self.heap_bytes)
        self.machine.mem_write(STACK, self.stack_bytes)
        self.machine.mem_write(READY, self.application_globals)
        self.put(OPTIONS_GLOBAL, "Q", 0)
        self.put(self.initialized, "B", 0)
        self.heap, self.allocations = self.start_heap, self.start_allocations.copy()
        self.path, self.path_queries, self.callbacks, self.gate_writes = path, 0, [], []
        self.run_to(PATH_CALL, KEY_READY)
        normalized = self.read_string(self.frame - 0x50)
        assert self.path_queries == 1 and normalized == key, (path, normalized)
        self.run_to(KEY_READY, LOOKUP_DONE)
        matched, = self.get(READY, "B")
        callback, = self.get(SELECTED, "Q")
        assert matched == int(row is not None) and callback == (row["callback_rva"] if row else 0)
        assert self.get(OPTIONS_POINTER, "Q") == (self.options,) and self.get(OPTIONS_GLOBAL, "Q") == (0,)
        self.run_to(PUBLISH, PUBLISHED)
        assert self.get(OPTIONS_GLOBAL, "Q") == (self.options,) and self.get(self.initialized, "B") == (1,)
        assert self.callbacks == ([callback] if callback else []) and not self.gate_writes
        assigned = CALLBACKS[callback][1] if callback else {}
        expected = {**DEFAULTS, **assigned}
        assert all(self.read_value(self.values[name], name, DEFAULTS[name]) == value for name, value in expected.items())
        options = {slot: self.get(pointer, "I")[0] for slot, pointer in self.pass_slots.items()}
        assert options == {slot: row["value"] for slot, row in self.defaults.items()}
        events, errors, _ = sequence.dispatch(options, (), 0, False)
        calls = tuple(address for operation, address in events if operation == "run")
        assert not errors and calls == expected_calls
        return dict(path=path, normalized_key=normalized, recognized=bool(matched), callback_rva=callback or None,
                    assigned_settings=sorted(assigned), pass_calls=len(calls))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    digest = hashlib.sha256(args.dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(args.dll), fast_load=True)
    ranges, imports, initialized = observe(args.dll, image)
    _, applications, indices, literals = observe_options(args.dll, image)
    _, sites, defaults = observe_sequence(args.dll, image, observe_dispatch(args.dll))
    probe = ApplicationDispatchProbe(image, applications, indices, literals, imports, defaults, initialized)
    sequence = SequenceProbe(image, sites, SEQUENCE_RANGES.values())
    calls = tuple(site for site, data in sites.items() if data["option_slot"] is None or defaults[data["option_slot"]]["value"])
    assert len(calls) == 13 and all(sites[site]["name"] != "AngelFireVect" for site in calls)
    cases = []
    for row in applications:
        key = row["name"]
        for path, normalized in ((f"C:\\Programs\\{key}.exe", key), (f"D:/Work Files/{key.swapcase()}.ExE", key.swapcase())):
            cases.append(probe.evaluate(path, normalized, row, sequence, calls))
    for filename, key in (("RenderLab.exe", "RenderLab"), ("ordinary.app.EXE", "ordinary.app"),
                          ("noextension", "noextension"), ("ordinary.bench", "ordinary.bench"),
                          ("ordinary.exe.config", "ordinary.exe.config"), ("Cinebench.exe", "Cinebench")):
        cases.append(probe.evaluate("C:\\Programs\\" + filename, key, None, sequence, calls))
    counts = dict(callback=sum(bool(c["callback_rva"]) for c in cases),
                  known_without_callback=sum(c["recognized"] and not c["callback_rva"] for c in cases),
                  unknown=sum(not c["recognized"] for c in cases))
    result = dict(sha256=digest, ranges=ranges, imports=imports, initialized_flag=initialized,
                  fixtures=["main module path and ASCII character conversions supplied at the Windows runtime boundary",
                            "original preset hash table, filename handling, case-insensitive lookup and selected callbacks",
                            "103-entry typed settings layout seeded with the recovered pass and callback defaults",
                            "published gate values passed to the original dispatcher with successful pass-body stand-ins"],
                  applications=len(applications), paths=len(cases), lookup_results=counts,
                  pass_gate_values_watched=len(defaults), native_pass_gate_writes=0,
                  default_passes=[dict(rva=site, name=sites[site]["name"]) for site in calls],
                  total_pass_calls=sum(c["pass_calls"] for c in cases), cases=cases)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
