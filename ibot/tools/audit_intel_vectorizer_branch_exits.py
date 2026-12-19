"""Compare the exit value for EFLAGS with admission and operand selection on standalone CMP branches."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_call_outputs import Consumer, check_call_outputs
from ibot.reference.vector_exit_values import ExitPhi, function_exit_values
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_float_execution import SCALAR, source_bytes
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED, HelperPlanProbe
from .audit_intel_vectorizer_loop_outputs import CHECK
from .audit_intel_vectorizer_mask_operand import MATERIALIZE, value_table
from .audit_intel_vectorizer_plan_emission import MASK_INPUT
from .audit_intel_vectorizer_relocated_calls import row_symbol
from .audit_intel_vectorizer_terminal_consumers import COLLECT, LiftedUseGraph, pointer_set
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


class BranchExitProbe(HelperPlanProbe):
    def __init__(self, image):
        super().__init__(image)
        initialize_terminal_trap(self, image)
        for ip in (COLLECT, 0x340e39):
            self.machine.hook_add(UC_HOOK_CODE, self.flag_consumers, begin=ip, end=ip)

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        header, *returns = self.pointer_vector(self.helper + 0x3e0)
        rows = self.read_block_code(header)
        inputs = ("ECX", "EDX") if self.bits == 32 else ("RCX", "RDX")
        cmp = self.row(f"CMP{self.bits}rr", rows[-2].location, *inputs)
        self.write_block_code(header, (*rows[:-2], cmp, rows[-1]), 0)
        for i, block in enumerate(returns):
            rows = self.read_block_code(block)
            marker = rows[-2].location
            add = (self.row("VADDSSrr_Int", marker - 4, "XMM0", "XMM0", "XMM0"),) if i == 0 else ()
            final_compare = rows[-2:-1] if self.write_flags & (1 << i) else ()
            self.write_block_code(block, (*rows[:-2], *add, *final_compare, rows[-1]), 0)
        self.source_helper = self.source_graph(self.helper)

    def record_gate(self, vm, ip, size, data):
        super().record_gate(vm, ip, size, data)
        if ip != CHECK or self.nested:
            return
        registry = self.read_tree(self.get(self.module, "Q")[0])
        lifted = registry[self.helper]
        mapping = self.read_tree(self.get(lifted, "Q")[0])
        blocks = self.pointer_vector(self.helper + 0x3e0)
        visit = [blocks[i] for i in self.list_blocks(lifted + 0x18, blocks)]
        successors = {b: self.pointer_vector(b + 0x28) for b in visit}
        snapshots = {b: self.read_vector(mapping[b] + 0x40) for b in visit}
        modeled = function_exit_values(visit, successors, snapshots)
        phis = {self.get(node + 0x110, "I")[0]: node for node in self.read_vector(lifted + 0xe8)}
        resolved = []
        for index, value in enumerate(modeled):
            if isinstance(value, ExitPhi):
                phi = phis[index]
                actual = tuple(zip(self.read_vector(phi + 0x68), (self.get(s, "Q")[0] for s in self.operand_slots(phi)), strict=True))
                assert value.register == index and value.incoming == actual
                assert self.get(phi + 0x28, "Q") == (0,) and self.get(phi + 0x178, "B") == (1,)
                resolved.append(phi)
            else:
                assert index not in phis
                resolved.append(value)
        assert tuple(resolved) == self.read_vector(lifted + 0xb8)
        self.register_count = len(resolved)
        origin = {node: (i, row.opcode) for i, b in enumerate(blocks)
                  for node, row in zip(self.read_vector(mapping[b] + 0x10), self.read_block_code(b), strict=True)}
        flags = self.register_ids["EFLAGS"]
        self.flag_value = resolved[flags]
        self.compare, self.branch = self.read_vector(mapping[blocks[0]] + 0x10)[-2:]
        self.exit_sources = [origin[snapshots[b][flags]] for b in visit if not successors[b]]
        self.is_phi = isinstance(modeled[flags], ExitPhi)
        assert self.is_phi == bool(self.write_flags)
        owners = {abstract: Consumer(fn, block) for fn, obj in registry.items()
                  for block, abstract in self.read_tree(self.get(obj, "Q")[0]).items()}
        defs = {i: n for i, n in enumerate(resolved) if not self.get(n + 0xe8, "B")[0]}
        graph = LiftedUseGraph(self)
        consumers = {v: {owners[self.get(n + 0x28, "Q")[0]] for n in terminal_consumers(v, graph)} for v in defs.values()}
        self.wanted_users = terminal_consumers(self.flag_value, graph)
        assert self.wanted_users == (set() if self.is_phi else {self.branch})
        caller_blocks = self.pointer_vector(self.function + 0x3e0)
        self.decision = check_call_outputs([self.helper] * 3, {self.helper: defs}, consumers,
                                           caller=self.function, loop_blocks={caller_blocks[2]})

    def flag_consumers(self, vm, ip, size, data):
        if ip == COLLECT:
            stack = vm.reg_read(x86.UC_X86_REG_RSP)
            if self.get(stack, "Q") == (0x340e39,) and vm.reg_read(x86.UC_X86_REG_R8) == self.flag_value:
                self.pending = vm.reg_read(x86.UC_X86_REG_RDX)
        elif self.pending is not None:
            assert pointer_set(self, self.pending) == self.wanted_users
            self.native_queries += 1
            self.pending = None

    def inspect(self, encoder, decoder, bits, condition, writes, taken_exit):
        self.bits, self.write_flags = bits, writes
        self.flag_value, self.pending, self.native_queries = 0, None, 0
        result = self.run("head_6", "branch_and_returns", condition, taken_exit)
        reached = result["outcome"] == "count_accepted"
        assert (reached, tuple(result["used_call_outputs"])) == self.decision
        assert reached == bool(writes) and self.native_queries == (3 if reached else 1)
        assert self.pending is None
        if reached:
            self.continuing = True
            try:
                self.machine.ctl_flush_tb()
                self.machine.emu_start(COUNT_ACCEPTED, MASK_INPUT, count=9_000_000)
            finally:
                self.continuing = False
            reg = self.machine.reg_read
            assert reg(x86.UC_X86_REG_RIP) == MASK_INPUT
            state, key = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
            assert self.get(state, "IB3xI") == (8, 0, 1)
            underlying, defining = self.get(key + 0x28, "2Q")
            header = self.pointer_vector(self.clone + 0x3e0)[1]
            lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
            cloned = self.read_tree(self.get(lifted, "Q")[0])[header]
            assert self.read_vector(cloned + 0x10)[-2] == underlying and defining == 0
            assert key not in value_table(self, state, 0x20, 40) and key not in value_table(self, state, 0x38, 120)
            self.machine.emu_start(MASK_INPUT, MATERIALIZE, count=10_000)
            assert reg(x86.UC_X86_REG_RIP) == MATERIALIZE and reg(x86.UC_X86_REG_RDX) == underlying
            assert self.get(self.body_slot, "Q") == (self.output_before,) and not self.publications
        else:
            assert result["outcome"] == "caller_declined" and result["clone_requests"] == 0
        literal, = {row_symbol(self, row) for _, rows, _ in self.source_helper for row in rows if row.opcode == "VMOVSSrm"}
        scalar, _, jump = source_bytes(self, encoder, decoder, {literal: ("float", 0)})
        code = bytes.fromhex(scalar)
        previous = [i for i in decoder.disasm(code[:jump], SCALAR)][-1]
        assert previous.mnemonic == "cmp" and previous.op_str == ("ecx, edx" if bits == 32 else "rcx, rdx")
        assert code[jump] == 0x70 + condition
        return dict(bits=bits, condition=condition, redefines_flags=writes, caller_taken_exit=taken_exit,
                    flags_exit_sources=self.exit_sources, flags_exit_phi=self.is_phi, flags_terminal_users=len(self.wanted_users),
                    native_flag_queries=self.native_queries, register_summaries=self.register_count, gates=result["gates"],
                    counted_outputs=self.decision.counts, clone_requests=result["clone_requests"],
                    outcome="external_cmp_at_eight_lane_mask" if reached else "caller_returned_scalar", source=scalar)


def execute(cases):
    inputs = (0, 1, 0xffffffff, 0x100000000, 0x100000001, 0xffffffffffffffff)
    lines = [".text"]
    for i, case in enumerate(cases):
        label = f"source_{i}"
        lines.extend((f".globl {label}", f"{label}:", "mov %rdi,%rcx", "mov %rsi,%rdx", f"jmp cell_{i}+{SCALAR}",
                      f"cell_{i}:", ".float 1.5", f".org cell_{i}+{SCALAR}", byte_directive(bytes.fromhex(case["source"]))))
    lines.append('.section .note.GNU-stack,"",@progbits')
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "source.S").write_text("\n".join(lines) + "\n")
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "source.S", "-o", "source.so"], cwd=path, check=True)
        library = ctypes.CDLL(str(path / "source.so"))
        for i, case in enumerate(cases):
            fn = getattr(library, f"source_{i}")
            fn.argtypes, fn.restype = (ctypes.c_uint64, ctypes.c_uint64), ctypes.c_float
            mask = (1 << case["bits"]) - 1
            for left, right in product(inputs, repeat=2):
                equal = (left & mask) == (right & mask)
                taken = equal if case["condition"] == 4 else not equal
                assert fn(left, right) == (3.0 if taken else 1.5)
    return len(cases) * len(inputs) ** 2


def audit(dll):
    require_avx_host()
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    probe, encoder = BranchExitProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases = [probe.inspect(encoder, decoder, *args) for args in product((32, 64), (4, 5), range(4), (False, True))]
    return dict(sha256=REFERENCE_SHA256, outcomes=Counter(c["outcome"] for c in cases),
                checked_register_summaries=sum(c["register_summaries"] for c in cases),
                native_flags_queries=sum(c["native_flag_queries"] for c in cases), scalar_executions=execute(cases), cases=cases,
                scope=["decoded three-call loop and two-return helper supplied to the Intel module driver",
                       "real automatic loop admission and selected eight-lane machine plan",
                       "scalar branch and both return values checked on x86-64"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
