"""Compare decoded helper screening, the caller's candidate list and all reachable loop filters with Intel."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_callee_selection import CALL, MAY_LOAD, MAY_STORE, RETURN
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vectorization import CandidateInstruction, select_loop_candidates
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_vector_carried_filter import predict_selected_loop
from .audit_intel_vector_result_consumers import ConsumerProbe, GateComparison, model_pair, variant_sources
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_candidates import CHECK_CALLEE, INITIAL_CHECK, SECOND_CHECK
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import DESCRIPTORS, OPCODE_COUNT
from .llvm19_mc import build_encoder, instruction_flags


class CalleeTrace:
    def __init__(self, probe, helper, flags):
        self.p, self.helper, self.flags = probe, helper, flags
        self.rows = [row for block in helper.blocks for row in block]
        self.scans, self.scanned_rows = [], 0
        for pc in (CHECK_CALLEE, 0x33F4B3, 0x33F4CA, 0x33F5F0, 0x33F611, 0x33F637, INITIAL_CHECK, SECOND_CHECK):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p = self.p
        if pc == CHECK_CALLEE:
            assert machine.reg_read(reg.UC_X86_REG_RDX) == p.helper
            self.state = machine.reg_read(reg.UC_X86_REG_RCX)
            self.prior = p.read_vector(CONSTANTS)
            self.visited, self.stopped = [], None
        elif pc in (INITIAL_CHECK, SECOND_CHECK):
            self.check(machine.reg_read(reg.UC_X86_REG_AL))
            self.scans.append(pc == SECOND_CHECK)
        elif pc == 0x33F5F0:
            self.visited.append(p.instruction(machine.reg_read(reg.UC_X86_REG_RBX))[2])
        elif ((pc in (0x33F4B3, 0x33F4CA) and machine.reg_read(reg.UC_X86_REG_AL))
              or (pc == 0x33F611 and machine.reg_read(reg.UC_X86_REG_EFLAGS) & 1)
              or (pc == 0x33F637 and not machine.reg_read(reg.UC_X86_REG_AL))):
            self.stopped = p.instruction(machine.reg_read(reg.UC_X86_REG_RBX))[2]

    def check(self, verdict):
        scan = self.helper.screen_callee(self.flags, previous=self.prior)
        assert (verdict, self.p.read_vector(CONSTANTS), self.stopped) == (scan.admitted, scan.constants, scan.stopped_at)
        expected = []
        if scan.reason not in ("call", "cycle"):
            for source in self.rows:
                expected.append(source.address)
                if source.address == scan.stopped_at:
                    break
        assert self.visited == expected
        self.scanned_rows += len(self.visited)
        return scan

    def with_previous_constants(self):
        # A distinct previous list makes the early-call return distinguishable from a cleared list.
        previous = (0x1010, 0x2020, 0x3030)
        storage = self.p.reserve(24)
        self.p.put(storage, "3Q", *previous)
        self.p.put(CONSTANTS, "3Q", storage, storage + 24, storage + 24)
        verdict = self.p.call(CHECK_CALLEE, ((reg.UC_X86_REG_RCX, self.state), (reg.UC_X86_REG_RDX, self.p.helper)),
                              count=800_000)
        assert self.prior == previous
        return self.check(verdict & 255)


def fixture(directory, loads, position, statement, escape):
    asm, c = variant_sources(directory, "", False, "outside_xmm0" if escape else "")
    code = c.read_text()
    loop = "#pragma GCC unroll 32\n    for (unsigned j = 0; j < HELPER_LOADS; ++j)\n        value += table[j];"
    assert code.count(loop) == 1
    if statement:
        first = f"#pragma GCC unroll 32\n    for (unsigned j = 0; j < {position}; ++j)\n        value += table[j];"
        rest = f"#pragma GCC unroll 32\n    for (unsigned j = {position}; j < HELPER_LOADS; ++j)\n        value += table[j];"
        code = code.replace(loop, "\n".join((first, statement, rest)))
    if "numerical_bias(value)" in statement:
        marker = "static KERNEL float twice(float value)"
        code = code.replace(marker, "static KERNEL float numerical_bias(float x) { return x + x; }\n\n" + marker)
    c.write_text(code)
    return link(directory, source=asm, kernel_source=c, loads=loads, modes=("indexed_base",))


def assembly(instructions):
    return f'    __asm__ volatile ("{instructions}" ::: "memory", "r11", "cc");'


def verify_flags(vendor, flags, native_opcodes):
    mask = RETURN | CALL | MAY_LOAD | MAY_STORE
    raw = read_rva(vendor, DESCRIPTORS - (OPCODE_COUNT - 1) * 32, OPCODE_COUNT * 32)
    assert flags.keys() == native_opcodes.keys() and len(flags) == OPCODE_COUNT
    for i, (name, bits) in enumerate(flags.items()):
        assert i == native_opcodes[name]
        value, = struct.unpack_from("<Q", raw, (OPCODE_COUNT - i - 1) * 32 + 16)
        assert (bits ^ value) & mask == 0, name
    return len(flags)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    decoder, tables, flags = NativeX86Decoder(vendor), llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    regs = {name: tables[0][int(number)] for number, name in (line.split() for line in names)}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    read = assembly("movl (%%rbx,%%r12,4), %%r11d")
    store = assembly("movb $0, (%%rdi)")
    extra_rip = assembly("movl offsets(%%rip), %%r11d")
    branch = '    __asm__ volatile ("testq %%rsi, %%rsi\\n\\tje 1f\\n\\tvaddss %0, %0, %0\\n1:" : "+x" (value) :: "cc", "memory");'
    cases = (
        ("original", 16, 0, "", False, "accepted", 16),
        ("fifteen", 15, 0, "", False, "constant_count", 15),
        ("seventeen", 17, 0, "", False, "constant_count", 17),
        ("first_pointer_load", 16, 0, read, False, "non_rip_load", 0),
        ("middle_pointer_load", 16, 8, read, False, "non_rip_load", 8),
        ("last_pointer_load", 16, 16, read, False, "non_rip_load", 16),
        ("pointer_store", 16, 8, store, False, "store", 8),
        ("read_modify_write", 16, 8, assembly("orb $0, (%%rdi)"), False, "store", 8),
        ("stack_push", 16, 8, assembly("pushq %%r11\\n\\tpopq %%r11"), False, "store", 8),
        ("register_lea", 16, 8, assembly("leaq 4(%%rbx), %%r11"), False, "accepted", 16),
        ("rip_lea", 16, 8, assembly("leaq offsets+4(%%rip), %%r11"), False, "accepted", 16),
        ("duplicate_integer_load", 15, 15, extra_rip, False, "accepted", 16),
        ("extra_integer_load", 16, 16, extra_rip, False, "constant_count", 17),
        ("branched_helper", 16, 8, branch, False, "accepted", 16),
        ("cyclic_helper", 16, 8, assembly("movl $2, %%r11d\\n1:\\n\\tdecl %%r11d\\n\\tjne 1b"), False, "cycle", 0),
        ("nested_helper", 16, 8, "    value = numerical_bias(value);", False, "call", 0),
        ("escaping_result", 16, 0, "", True, "accepted", 16),
    )
    results, totals = {}, Counter()
    for name, count, position, statement, escape, reason, prefix_length in cases:
        work = directory / name
        work.mkdir()
        raw, image, rvas, sizes = fixture(work, count, position, statement, escape)
        hp, fp, h, f, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
        scan = hp.screen_callee(flags)
        assert (scan.reason, len(scan.constants)) == (reason, prefix_length), (name, scan)
        bodies = tuple(tuple(CandidateInstruction(opcodes[row.instruction.opcode], bool(flags[row.instruction.opcode] & CALL),
                                                  row.direct_target() if flags[row.instruction.opcode] & CALL else None)
                             for row in body) for body in fp.blocks)
        eligible = {h.rva} if scan.admitted else set()
        selected = select_loop_candidates(bodies, fp.predecessors, range(len(bodies)), eligible, eligible)
        p = ConsumerProbe(vendor)
        if not results:
            totals["opcodes_checked"] = verify_flags(vendor, flags, p.opcodes)
        history = CalleeTrace(p, hp, flags)
        comparison = None
        if selected.blocks:
            _, _, _, decision = predict_selected_loop(hp, fp, h, f, graph, image, cs, regs, opcodes, flags)
            comparison = GateComparison(p, f, h, graph)
        native = p.inspect(fp, hp, rvas)
        assert native["selected"] == bool(selected.blocks) and native["lifted_functions"] == 2 * bool(selected.blocks)
        assert tuple((recheck, h.rva) for recheck in history.scans) == selected.callee_checks
        if selected.blocks:
            comparison.lifts.finish()
            assert len(selected.blocks) == 1 and fp.blocks[selected.blocks[0]][0].address == native["loop_rva"]
            assert list(decision.returns) == p.results
            expected_exit = "surviving_loops" if decision.survives else "no_remaining_loops"
        else:
            assert not p.results
            expected_exit = "module_visit_done"
        assert native["filter_exit"] == expected_exit
        isolated = history.with_previous_constants()
        results[name] = dict(pe_sha256=digest(raw), helper_blocks=len(hp.blocks), callee=scan._asdict(),
                             repeated_with_previous_constants=isolated.constants, initial_scans=history.scans.count(False),
                             rechecks=history.scans.count(True), lifted=native["lifted_functions"],
                             filter_returns=p.results, exit=expected_exit, visited_rows=history.scanned_rows)
        totals.update(images=1, callee_driver_scans=len(history.scans), isolated_scans=1, scanned_rows=history.scanned_rows,
                      selected=int(bool(selected.blocks)), stopped_before_lift=int(not selected.blocks),
                      gate_returns=len(p.results), reached_lowering=int(expected_exit == "surviving_loops"))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
