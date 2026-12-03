"""Compare the original loop-access check with the portable collector for batches of dependence kinds."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ibot.reference.vector_memory_dependencies import DependenceScan, scan_dependences
from .audit_intel_indexed_vectorizer_lowering import COMPARED, INITIALIZER, LIMIT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


NEXT_PAIR, EARLY, FINISH, VERDICT = 0xB5B330, 0xB5B3AF, 0xB5B3BB, 0xB5B3C5
TABLE = 0xB5B3FC
RANGES = {
    "select_severity_and_record_details": (COMPARED, NEXT_PAIR),
    "early_and_final_return": (EARLY, VERDICT),
    "dependence_limit_initializer": (INITIALIZER, INITIALIZER + 10),
}
# A checker, its record vector, and a stack for this isolated decision.
CHECKER, RECORDS, STACK = 0x6000000, 0x6001000, 0x6007100


def observe(path, image):
    rows, spans = observe_instruction_ranges(path, image, RANGES)
    entries = unpack("<8I", read_rva(image, TABLE, 32))
    assert entries == (0xB5B25E, 0xB5B262, 0xB5B269, 0xB5B25E, 0xB5B269, 0xB5B269, 0xB5B25E, 0xB5B269)
    assert rows[0xB5B251].operands[1].mem.disp == TABLE
    assert rip_target(rows[INITIALIZER], 0) == rip_target(rows[0xB5B2FE], 1) == LIMIT
    assert rows[INITIALIZER].operands[1].imm == 100
    for address, operation, operands in (
        (0xB5B273, "cmp", "dword ptr [r11 + 0xe4], ecx"),
        (0xB5B2EE, "mov", "dword ptr [rax + rcx*4 + 8], edx"),
        (0xB5B304, "cmp", "dword ptr [r11 + 0xf8], eax"),
        (0xB5B30D, "mov", "byte ptr [r11 + 0xe8], 0"),
        (0xB5B315, "mov", "dword ptr [r11 + 0xf8], 0"),
        (0xB5B3C2, "sete", "bl"),
    ):
        assert (rows[address].mnemonic, rows[address].op_str) == (operation, operands)
    return dict(ranges=spans, native_jump_targets=entries, default_detail_limit=100)


class OriginalCollector:
    def __init__(self, image):
        machine = self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(machine, image, (*RANGES.values(), (TABLE, TABLE + 32)), UC_PROT_READ | UC_PROT_EXEC)
        machine.mem_map(CHECKER, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        machine.mem_map(LIMIT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        machine.reg_write(reg.UC_X86_REG_RSP, STACK)
        machine.reg_write(reg.UC_X86_REG_RBP, STACK + 0x180)
        machine.mem_write(STACK + 0x30, pack("<Q", CHECKER))
        machine.emu_start(INITIALIZER, INITIALIZER + 10, count=1)
        self.default, = unpack("<I", machine.mem_read(LIMIT, 4))
        machine.hook_add(UC_HOOK_CODE, self.stop_at_verdict, begin=VERDICT, end=VERDICT)

    def stop_at_verdict(self, machine, ip, size, data):
        machine.emu_stop()

    def run(self, inputs, limit, collect):
        machine = self.machine
        machine.mem_write(LIMIT, pack("<I", limit))
        machine.mem_write(CHECKER + 0xE4, pack("<IB7xQII", 0, collect, RECORDS, 0, len(inputs)))
        assert 12 * len(inputs) <= STACK - RECORDS
        examined = 0
        stop = NEXT_PAIR
        for source, destination, kind in inputs:
            machine.reg_write(reg.UC_X86_REG_EAX, kind)
            machine.reg_write(reg.UC_X86_REG_R12D, source)
            machine.reg_write(reg.UC_X86_REG_R13D, destination)
            machine.emu_start(COMPARED, NEXT_PAIR, count=100)
            stop = machine.reg_read(reg.UC_X86_REG_RIP)
            assert stop in (NEXT_PAIR, VERDICT)
            examined += 1
            if stop == VERDICT:
                break
        if stop == NEXT_PAIR:
            machine.reg_write(reg.UC_X86_REG_RDI, CHECKER)
            machine.emu_start(FINISH, VERDICT, count=10)
        assert machine.reg_read(reg.UC_X86_REG_RIP) == VERDICT
        safe = bool(machine.reg_read(reg.UC_X86_REG_BL))
        severity, active, storage, used, _ = unpack("<IB7xQII", machine.mem_read(CHECKER + 0xE4, 28))
        assert storage == RECORDS and used <= examined and (active or used == 0)
        details = tuple(iter_unpack("<III", machine.mem_read(RECORDS, 12 * used))) if active else None
        scan = DependenceScan(severity, examined, details)
        assert scan.safe == safe
        return scan


def cases(default):
    for length in range(4):
        for sequence in product(range(8), repeat=length):
            for limit, active in product((0, 1, 2, 3, default), (False, True)):
                yield sequence, limit, active
    for limit in (4, default - 1, default, default + 1):
        for length in (limit - 1, limit, limit + 1, 2 * limit + 1):
            for cycle in ((0,), (3, 6), (1, 7, 3), (3, 0, 6, 0)):
                sequence = tuple(cycle[i % len(cycle)] for i in range(length))
                yield sequence, limit, True
                yield (*sequence, 1, 5, 0), limit, True


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    evidence, original = observe(path, image), OriginalCollector(image)
    assert original.default == evidence["default_detail_limit"]
    totals, signature, single, boundaries = Counter(), hashlib.sha256(), {}, []
    for sequence, limit, active in cases(original.default):
        inputs = [(i // 2, i + 1, kind) for i, kind in enumerate(sequence)]
        observed = original.run(inputs, limit, active)
        assert observed == scan_dependences(inputs, detail_limit=limit, collect_details=active)
        totals.update(batches=1, outcomes_examined=observed.examined, safe=int(observed.safe),
                      early_stops=int(observed.examined < len(inputs)))
        summary = [limit, active, sequence, observed]
        signature.update(json.dumps(summary, separators=(",", ":")).encode() + b"\n")
        if len(inputs) == 1 and limit == original.default and active:
            single[sequence[0]] = observed.severity
        if limit == original.default and active and len(inputs) in (99, 100, 101, 103) and sequence[:3] == (3, 6, 3):
            boundaries.append(dict(offered=len(inputs), examined=observed.examined, last_kinds=sequence[-3:],
                                   severity=observed.severity, safe=observed.safe,
                                   retained_details=None if observed.details is None else len(observed.details)))
    return dict(sha256=REFERENCE_SHA256, **evidence, caller_supplied="per-pair dependence kind and two instruction indexes",
                totals=dict(totals), severity_by_kind=single, default_limit_witnesses=boundaries,
                ordered_comparison_sha256=signature.hexdigest())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
