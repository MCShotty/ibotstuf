"""Replay the native pass dispatcher with observable pass results and cleanup."""

import argparse
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_builders import RELATIVIZER
from .audit_intel_pass_dispatch import (
    DISPATCH_END, DISPATCH_START, observe as observe_dispatch, observe_instruction_ranges, read_rva, rip_target,
)
from .audit_intel_pass_gates import OPTIONS, RANGES as GATE_RANGES, GateProbe, discover_gates, settings
from .audit_intel_x86_shortening import RETURN, map_ranges


ALLOCATE, RELEASE, LOG = 0x3BA2AC, 0x3BA304, 0x39250
RELATIVE_CALLBACK, CALLBACK_INSTANCE, CALLBACK_TABLE = 0x273C10, 0x220C7F8, 0x1753BC0
STATIC_BT = 0x360
FIXUP, MAP_ADDER, REORDER_DATA, ICP = 0x176E19, 0x176F00, 0x17705A, 0x176868
FAILURE_MESSAGES = {0x176AAB: 0x1EDA547, 0x176DA8: 0x1EDA531, 0x17731E: 0x1EDA51F}
LOG_STREAM = 0x220CCF0
FIXTURE, HEAP, STACK = 0x5400000, 0x5800000, 0x5900000
ENGINE, CONTEXT, PROFILE, PROFILE_END = FIXTURE, FIXTURE + 0x400, FIXTURE + 0x900, FIXTURE + 0xC00
ERROR_TABLE, ERROR_DELETE = FIXTURE + 0xC40, 0x5910000
RANGES = {
    "dispatcher": (DISPATCH_START, DISPATCH_END),
    "publish_relativizer_callback": (0x216BCC, 0x216BE8),
    "invoke_relativizer_callback": (RELATIVE_CALLBACK, RELATIVE_CALLBACK + 3),
    "delete_16_byte_pass": (0x370E0, 0x3711B),
    "delete_24_byte_pass": (0x5A8F0, 0x5A92B),
    "delete_32_byte_pass": (0x53800, 0x5383B),
    "delete_pass_derived_state": (0x1796B0, 0x17A316),
    "release_profile_and_layout_maps": (0x179500, 0x1795B3),
    "release_function_address_map": (0x179040, 0x1791B5),
    "release_function_order_vector": (0x179220, 0x1793BD),
    "release_data_count_map": (0x76CF0, 0x76E65),
    "release_indirect_promotion_map": (0xF5E10, 0xF5F85),
    "release_vectorizer_tree": (0x179F00, 0x179F75),
    "release_vectorizer_auxiliary_tree": (0x9CF70, 0x9CFC3),
}


def observe(path, image, dispatch):
    instructions, ranges = observe_instruction_ranges(path, image, {**GATE_RANGES, **RANGES})
    gates = discover_gates(instructions)
    defaults = settings(image, instructions)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, CALLBACK_TABLE + 16, 8)) == (base + RELATIVE_CALLBACK,)
    assert rip_target(instructions[0x216BCC], 1) == CALLBACK_TABLE
    assert rip_target(instructions[0x216BE1], 0) == CALLBACK_INSTANCE
    assert rip_target(instructions[0x1766CF], 0) == RELATIVIZER
    assert rip_target(instructions[0x1766D5], 1) == CALLBACK_INSTANCE
    assert instructions[RELATIVE_CALLBACK].mnemonic == "ret"

    sites = {}
    for row in dispatch["pass_sites"]:
        call, = row["invocation_rvas"]
        gate, = [gate for gate in gates if gate.admitted <= call < gate.skipped] or [None]
        assert (gate is None) == (call == FIXUP)
        dump_rva = rip_target(instructions[row["construction_rva"] - 14], 1)
        assert 0x2253000 <= dump_rva < 0x2254000
        table = row["vtable_rva"]
        delete, = struct.unpack("<Q", read_rva(image, table + 8, 8))
        sites[call] = dict(name=row["rtti"].split("@", 1)[0][4:],
                           run_rva=row["run_method_rva"], delete_rva=delete - base,
                           vtable_rva=table, return_rva=call + instructions[call].size,
                           dump_flag_rva=dump_rva, option_slot=None if gate is None else gate.slot,
                           value_bytes=None if gate is None else gate.width)
    return ranges, sites, defaults


class SequenceProbe(GateProbe):
    def __init__(self, image, sites, ranges):
        super().__init__(image)
        self.sites = sites
        self.returns = {site["return_rva"]: call for call, site in sites.items()}
        self.messages = {address: image.get_string_at_rva(address) for address in FAILURE_MESSAGES.values()}
        self.dump_flags = sorted({site["dump_flag_rva"] for site in sites.values()})
        services = {ALLOCATE: self.allocate, RELEASE: self.release, LOG: self.log_failure,
                    **dict.fromkeys({site["run_rva"] for site in sites.values()}, self.run_pass)}
        map_ranges(self.machine, image, (*ranges, *((rva, rva + 1) for rva in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        tables = {site["vtable_rva"]: 5 for site in sites.values()}
        tables[CALLBACK_TABLE] = 3
        map_ranges(self.machine, image, tuple((table, table + 8 * count) for table, count in tables.items()),
                   UC_PROT_READ, reuse_pages=True)
        base = image.OPTIONAL_HEADER.ImageBase
        for table, count in tables.items():
            slots = struct.unpack(f"<{count}Q", read_rva(image, table, 8 * count))
            self.put(table, f"{count}Q", *(slot - base for slot in slots))
        map_ranges(self.machine, image, tuple((address, address + len(message) + 1)
                                             for address, message in self.messages.items()),
                   UC_PROT_READ, reuse_pages=True)
        for address, length in ((FIXTURE, 0x2000), (HEAP, 0x10000), (STACK, 0x8000),
                                (0x2253000, 0x1000), (RELATIVIZER & -0x1000, 0x1000)):
            self.machine.mem_map(address, length, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(ERROR_DELETE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.put(ERROR_TABLE, "Q", ERROR_DELETE)
        self.put(ENGINE + 0x220, "Q", CONTEXT)
        self.put(ENGINE + 0x288, "Q", PROFILE)
        self.put(PROFILE + 0x248, "Q", PROFILE_END)
        self.put(PROFILE_END, "2Q", PROFILE_END, PROFILE_END)
        for rva, callback in {**services, ERROR_DELETE: self.release_error}.items():
            self.machine.mem_write(rva, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=rva, end=rva)
        self.machine.hook_add(UC_HOOK_CODE, self.use_static_option, begin=RELATIVE_CALLBACK, end=RELATIVE_CALLBACK)
        self.machine.emu_start(0x216BCC, 0x216BE8, count=4)
        instance, = self.get(CALLBACK_INSTANCE, "Q")
        assert self.get(instance, "Q") == (CALLBACK_TABLE,)

    def put(self, location, layout, *values):
        self.machine.mem_write(location, struct.pack(f"<{layout}", *values))

    def get(self, location, layout):
        return struct.unpack(f"<{layout}", self.machine.mem_read(location, struct.calcsize(f"<{layout}")))

    def allocate(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX)
        pointer = self.heap
        self.heap += (length + 15) & -16
        assert length > 0 and self.heap < HEAP + 0x10000
        self.allocations[pointer] = length
        uc.mem_write(pointer, bytes(length))
        uc.reg_write(UC_X86_REG_RAX, pointer)

    def release(self, uc, address, size, data):
        pointer, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        assert self.allocations.pop(pointer) == length
        if pointer in self.pass_objects:
            self.timeline.append(("delete", self.pass_objects.pop(pointer)))

    def run_pass(self, uc, address, size, data):
        return_address, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        call = self.returns[return_address]
        site = self.sites[call]
        assert address == site["run_rva"] and uc.reg_read(UC_X86_REG_R8) == CONTEXT
        owner, result = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        assert owner in self.allocations and owner not in self.pass_objects
        assert self.get(owner, "QB") == (site["vtable_rva"], self.get(site["dump_flag_rva"], "B")[0])
        self.pass_objects[owner] = call
        self.timeline.append(("run", call))
        error = self.error_pointers.get(call, 0)
        self.put(result, "Q", error)
        uc.reg_write(UC_X86_REG_RAX, result)

    def release_error(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == 1
        self.timeline.append(("consume_error", self.errors.pop(uc.reg_read(UC_X86_REG_RCX))))

    def log_failure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == LOG_STREAM
        text = uc.reg_read(UC_X86_REG_RDX)
        assert bytes(uc.mem_read(text, len(self.messages[text]) + 1)) == self.messages[text] + b"\0"
        self.timeline.append(("failure_message", self.messages[text].decode("ascii").rstrip()))

    def use_static_option(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.get(CALLBACK_INSTANCE, "Q")[0]
        option, = self.get(OPTIONS + STATIC_BT, "Q")
        assert uc.reg_read(UC_X86_REG_RDX) == option + 0x30
        value, = self.get(option + 0x30, "B")
        assert self.get(RELATIVIZER, "B") == (value,)
        self.timeline.append(("set_icp_relativizer", value))

    def dispatch(self, options, fail_calls, direct, dump):
        self.heap, self.allocations, self.pass_objects = HEAP, {}, {}
        self.timeline, self.errors, self.error_pointers = [], {}, {}
        for i, (slot, value) in enumerate(options.items()):
            option = FIXTURE + 0x1000 + i * 0x40
            self.put(OPTIONS + slot, "Q", option)
            self.put(option + 0x30, "I", value)
        for i, address in enumerate(self.dump_flags):
            self.put(address, "B", (i + 1) if dump else 0)
        for i, call in enumerate(fail_calls):
            pointer = FIXTURE + 0xD00 + 16 * i
            self.put(pointer, "Q", ERROR_TABLE)
            self.error_pointers[call] = pointer
            self.errors[pointer] = call
        stack_pointer = STACK + 0x4008
        self.put(stack_pointer, "Q", RETURN)
        self.put(RELATIVIZER, "B", 0x99)
        for register, value in ((UC_X86_REG_RSP, stack_pointer), (UC_X86_REG_RCX, ENGINE), (UC_X86_REG_RDX, direct)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(DISPATCH_START, RETURN, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        assert self.machine.reg_read(UC_X86_REG_RSP) == stack_pointer + 8
        assert not self.allocations and not self.pass_objects
        return self.timeline, set(self.errors.values()), self.get(RELATIVIZER, "B")[0]


def compare(image, sites, defaults):
    probe = SequenceProbe(image, sites, RANGES.values())
    default_values = {slot: row["value"] for slot, row in defaults.items()}
    enabled = dict.fromkeys(default_values, 1)
    configurations = [("defaults", default_values), ("all", enabled), ("none", dict.fromkeys(default_values, 0))]
    configurations.extend((f"disable {defaults[slot]['name']}", {**enabled, slot: 0}) for slot in enabled)
    configurations.extend((f"static {value:#x}", {**enabled, STATIC_BT: value}) for value in (0x100, 0x102, 0xFFFFFFFF))
    cases, calls, destroyed, errors, messages, witnesses = 0, 0, 0, 0, 0, []
    for label, options in configurations:
        admitted = [call for call, site in sites.items()
                    if site["option_slot"] is None or options[site["option_slot"]] & ((1 << (8 * site["value_bytes"])) - 1)]
        for failures, direct in (((), 0), (tuple(sites), 1), (tuple(FAILURE_MESSAGES), 0)):
            actual, pending, relative = probe.dispatch(options, failures, direct, bool(failures))
            expected, callback_value = [], options[STATIC_BT] & 0xFF
            for call in admitted:
                if call == ICP:
                    expected.append(("set_icp_relativizer", callback_value))
                expected.append(("run", call))
                if call in failures:
                    expected.append(("consume_error", call))
                    if call in FAILURE_MESSAGES:
                        expected.append(("failure_message", probe.messages[FAILURE_MESSAGES[call]].decode("ascii").rstrip()))
                if call not in (FIXUP, MAP_ADDER):
                    expected.append(("delete", call))
                if call == REORDER_DATA:
                    expected.append(("delete", MAP_ADDER))
            expected.append(("delete", FIXUP))
            assert actual == expected and pending == set(failures) - set(admitted), (label, direct, actual)
            assert relative == (callback_value if ICP in admitted else 0x99)
            cases += 1
            calls += len(admitted)
            destroyed += sum(kind == "delete" for kind, _ in actual)
            errors += sum(kind == "consume_error" for kind, _ in actual)
            messages += sum(kind == "failure_message" for kind, _ in actual)
            if label in {"defaults", "all", "none", "static 0x100", "static 0x102"} and (not failures or direct):
                witnesses.append(dict(configuration=label, failures="all" if failures else "none",
                                      pass_calls=admitted, icp_relativizer=relative, timeline=actual))
    return dict(cases=cases, invoked_passes=calls, deleted_passes=destroyed, errors_consumed=errors,
                generic_failure_messages=messages, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    dispatch = observe_dispatch(args.dll)
    image = pefile.PE(str(args.dll), fast_load=True)
    ranges, sites, defaults = observe(args.dll, image, dispatch)
    result = dict(sha256=dispatch["sha256"], ranges={name: ranges[name] for name in RANGES}, pass_sites=sites,
                  fixtures=["empty startup profile list", "success or a supplied error for each pass body",
                            "allocation and failure log callbacks"],
                  comparison=compare(image, sites, defaults))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
