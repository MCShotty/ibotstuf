"""Replay the native registry consumers and identify each selected writer method."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_exception_writer_registry import CONTEXT, FRAME, OPTION, TABLES, WORK, WriterRegistryProbe
from .audit_intel_fh3_lift import vtable_entries
from .audit_intel_fh4_header import FUNCTION, IMAGE, SP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges


BIND, BIND_CALL, BIND_SKIP = 0x166270, 0x1663EA, 0x16619E
STATES, STATE_CALL, STATE_SKIP = 0x17523C, 0x17543C, 0x1752A5
LOOKUP, FOUND, EMIT, EMIT_CALL, EMIT_SKIP = 0x15A4C9, 0x15A56C, 0x15A68B, 0x15A6ED, 0x15A330
RANGES = {
    "binding_settings_and_kind_lookup": (BIND, 0x1663F2),
    "initialize_scope_kind_masks": (0x166141, 0x16615D),
    "state_settings_and_exact_metadata_lookup": (STATES, STATE_SKIP),
    "state_writer_kind_and_registry_dispatch": (0x175370, 0x175446),
    "emission_registry_lookup": (LOOKUP, FOUND),
    "invoke_selected_emitter": (EMIT, 0x15A6EF),
}
METHODS = {
    0: (None, None, 0x11EF20), 1: (0x11F650, 0x11FA30, 0x120D60),
    2: (0x127E50, 0x128270, 0x128B60), 3: (0x123950, 0x123C00, 0x124700),
    4: (None, None, 0x11F2F0), 5: (0x11F650, 0x11FA30, 0x120D60),
    6: (0x127E50, 0x128270, 0x128B60), 7: (0x123950, 0x123C00, 0x124700),
}
METADATA_OWNER, METADATA_MAP, RECORD, METADATA_TREE, OWNER = (WORK + offset for offset in (0x1900, 0x1A00, 0x1B00, 0x1C00, 0x2800))
FNV_SEED, FNV_PRIME = 0xCBF29CE484222325, 0x100000001B3


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[BIND], 1) == OPTIONS_GLOBAL
    assert tuple(code[site].operands[1].imm for site in (0x16614B, 0x166151, 0x166157)) == (0x22, 0x44, 0x88)
    for site, operands in (
        (BIND_CALL, "qword ptr [rax + 8]"), (STATE_CALL, "qword ptr [rax + 0x10]"),
        (EMIT_CALL, "rax"), (0x15A6C4, "rax, qword ptr [rax + 0x20]"),
        (0x1662FE, "eax, 0xfffffffb"), (0x17538A, "ecx, 0xfffffffb"),
        (0x16630A, "byte ptr [r13 + 0x127], 1"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class ExceptionDispatchProbe(WriterRegistryProbe):
    def __init__(self, image):
        super().__init__(image)
        checkpoints = tuple((site, site + 1) for site in (BIND_SKIP, STATE_SKIP, FOUND, EMIT_SKIP))
        map_ranges(self.machine, image, (*RANGES.values(), *checkpoints), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, _, _, _ in TABLES.values():
            map_ranges(self.machine, image, ((table, table + 40),), UC_PROT_READ, reuse_pages=True)
            self.put(table, "5Q", *vtable_entries(image, table, 5))
        for address in (BIND_CALL, STATE_CALL, EMIT_CALL):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_failure, begin=address, end=address)

    def select(self, tag, present, *, enable, static, buckets):
        self.register(exception=enable, static=static, buckets=buckets, bases=(WORK + 0x4800, WORK + 0x5800, IMAGE, IMAGE + 0x5000))
        initial = set(self.allocations)
        key = IMAGE + FUNCTION
        self.put(CONTEXT + 0x288, "Q", METADATA_OWNER)
        self.put(METADATA_OWNER + 0x198, "Q", METADATA_MAP)
        self.put(METADATA_MAP, "Q", METADATA_TREE)
        self.put(RECORD + 8, "I", tag)
        entries = put_address_tree(self, METADATA_TREE, ((key, RECORD),) if present else (), stride=0x48)
        shared = entries[key] if present else 0
        self.put(OWNER + 0x60, "Q", key)
        self.put(FRAME + 0x1D0, "Q", CONTEXT)
        self.put(FRAME + 0x70, "Q", CONTEXT)
        self.put(FRAME + 0x3E0, "Q", CONTEXT)
        self.put(FRAME + 0x3C0, "Q", 0x2300)
        owner_node = OWNER - 0x28
        bound, states, emit = METHODS.get(tag, (None, None, None)) if enable and present else (None, None, None)
        registers = self.machine.reg_write
        get = self.machine.reg_read

        def run_until(entry, end, values):
            registers(x86.UC_X86_REG_RBP, FRAME)
            registers(x86.UC_X86_REG_RSP, SP - 8)
            for register, value in values:
                registers(register, value)
            self.failure = 0
            self.machine.emu_start(entry, end, count=2_000)
            assert get(x86.UC_X86_REG_RIP) == (self.failure or end)

        run_until(BIND, BIND_SKIP, ((x86.UC_X86_REG_R12, 0x88), (x86.UC_X86_REG_R14, 0x22), (x86.UC_X86_REG_R15, 0x44),
                                   (x86.UC_X86_REG_R13, owner_node), (x86.UC_X86_REG_RSI, OWNER), (x86.UC_X86_REG_RBX, FNV_SEED)))
        assert self.failure == (BIND_CALL if bound else 0), (tag, present, enable, static, buckets)
        if bound:
            assert self.read(get(x86.UC_X86_REG_RAX) + 8, "Q") == (bound,)
            assert (get(x86.UC_X86_REG_RDX), get(x86.UC_X86_REG_R8)) == (OWNER, shared)
        marked = int(bool(enable and present and tag & 0xFFFFFFFB))
        kind = ((tag - 1) % 4 + 1) if bound else 0
        assert self.read(owner_node + 0x127, "B") == (marked,)
        assert self.read(owner_node + 0x52, "B") == (kind,)

        run_until(STATES, STATE_SKIP, ((x86.UC_X86_REG_RAX, OPTION), (x86.UC_X86_REG_R14, owner_node),
                                       (x86.UC_X86_REG_R15, FNV_SEED), (x86.UC_X86_REG_RBX, FNV_PRIME)))
        assert self.failure == (STATE_CALL if states else 0)
        if states:
            assert self.read(get(x86.UC_X86_REG_RAX) + 16, "Q") == (states,)
            assert (get(x86.UC_X86_REG_RDX), get(x86.UC_X86_REG_R8)) == (OWNER, shared)

        if present:
            run_until(LOOKUP, FOUND if emit else EMIT_SKIP, ((x86.UC_X86_REG_R12, shared - 0x28),))
            assert self.failure == 0
            if emit:
                run_until(EMIT, EMIT_CALL, ((x86.UC_X86_REG_RSI, owner_node), (x86.UC_X86_REG_R12, shared - 0x28)))
                assert get(x86.UC_X86_REG_RAX) == emit
                assert (get(x86.UC_X86_REG_RDX), get(x86.UC_X86_REG_R8), get(x86.UC_X86_REG_R9)) == (0x2300, OWNER, shared)
                assert self.read(SP + 0x18, "2Q") == (FRAME + 0x2A0, FRAME + 0x230)
        assert self.allocations.keys() == initial
        return (bound, states, emit), marked, kind


def compare(image):
    probe, totals, witnesses, digest = ExceptionDispatchProbe(image), Counter(), [], hashlib.sha256()
    for tag, present, enable, static, buckets in product((*range(9), 0xFFFFFFFF), (False, True), (0, 1), (0, 1), (8, 32)):
        methods, marked, kind = probe.select(tag, present, enable=enable, static=static, buckets=buckets)
        totals.update(replays=1, bind_calls=int(bool(methods[0])), state_calls=int(bool(methods[1])),
                      emit_calls=int(bool(methods[2])), marked_functions=marked)
        witness = dict(tag=tag, has_source_record=present, exception_option=enable, static_bt=static, buckets=buckets,
                       methods=methods, marks_exception=marked, scope_kind=kind)
        digest.update(repr(witness).encode("ascii"))
        if present and static and buckets == 8 and (enable or tag in (0, 1, 4)):
            witnesses.append(witness)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["exception-writer-registry.json"],
                  fixtures=["native registered writers and supplied exact source metadata entries",
                            "original binding, state and emission dispatch slices stopped at the selected method call"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
