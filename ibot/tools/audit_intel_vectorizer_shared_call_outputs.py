"""Trace shared callee result definitions through the vectorizer's two-register limit."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

import pefile

from ibot.reference.vector_call_outputs import Consumer, RETURN_REGISTERS, check_call_outputs
from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_loop_outputs import EDGES, INCOMING, RETURNS, VectorizerLoopOutputProbe
from .audit_intel_vectorizer_relocated_calls import row_symbol
from .audit_intel_vectorizer_selected_outputs import SelectedOutputProbe
from .audit_intel_x86_shortening import RETURN


ALIASES = {"EAX": "RAX", "ECX": "RCX", "EDX": "RDX", "XMM0": "ZMM0", "YMM0": "ZMM0", "XMM1": "ZMM1"}


def read_register(probe, register, location):
    if register.startswith(("XMM", "YMM", "ZMM")):
        prefix = register[:3]
        opcode = {"XMM": "VMOVAPSrr", "YMM": "VMOVAPSYrr", "ZMM": "VMOVAPSZrr"}[prefix]
        return probe.row(opcode, location, prefix + "12", register)
    narrow = register.startswith("E")
    return probe.row("MOV32rr" if narrow else "MOV64rr", location, "R11D" if narrow else "R11", register)


class SharedCallsProbe(VectorizerLoopOutputProbe):
    heap_base = 0x8000000
    heap_size = 0x800000

    def consumers(self, registers, start):
        return tuple(read_register(self, reg, start + i) for i, reg in enumerate(registers))

    def run(self, schedule, sites, outside, internal, peer_reads, distinct_symbols):
        caller, blocks, module, self.context, _ = self.prepare_decoded_blocks(EDGES, INCOMING, ((),) * 3)
        self.states_after_call.clear()
        self.resolved = 0
        assert {self.register_ids[name] for name in RETURNS} == RETURN_REGISTERS
        functions, lifted, definitions = [], [], {}
        uses = defaultdict(list)

        def attach(callee, registers, function, block):
            for register in registers:
                root = self.register_ids[ALIASES.get(register, register)]
                uses[definitions[callee][root]].append(Consumer(function, block))

        for index in range(max(schedule) + 1):
            function, (body,) = self.prepare_graph(((),), ((),), (0,), ())
            self.put(function + 0xA0, "Q", self.context)
            names = (*RETURNS, "RBX")
            rows = tuple(self.row(*self.move_args(reg, 0x200 + i)) for i, reg in enumerate(names))
            local_reads = internal if index == 0 else ()
            self.write_block_code(body, (*rows, *self.consumers(local_reads, 0x220)), 0)
            result = self.run_native_lift(function, module, self.context, end=RETURN)
            functions.append(function)
            lifted.append((function, result))
            values = self.read_vector(result + 0xB8)
            definitions[function] = {self.register_ids[reg]: values[self.register_ids[reg]] for reg in names}
            assert all(self.get(value + 0xE8, "B") == (0,) for value in definitions[function].values())
            attach(function, local_reads, function, body)
        self.publish_functions(module, lifted)
        if distinct_symbols:
            symbols = write_profile_call_symbols(self, self.context, functions, schedule)
        else:
            by_function = write_profile_call_symbols(self, self.context, functions, range(len(functions)))
            symbols = [by_function[n] for n in schedule]
        calls = [functions[n] for n in schedule]
        body_rows = []
        for i, (callee, sym, registers) in enumerate(zip(calls, symbols, sites, strict=True)):
            pc = 0x100 + i * 0x20
            body_rows.append(Row("CALL64pcrel32", pc, ((SYMBOL, self.symbolic_reference(sym, 0)),)))
            body_rows.extend(self.consumers(registers, pc + 5))
            attach(callee, registers, caller, blocks[1])
        self.write_block_code(blocks[1], body_rows, 0)
        self.write_block_code(blocks[2], self.consumers(outside, 0x180), 0)
        attach(calls[-1], outside, caller, blocks[2])
        lifted.append((caller, self.run_native_lift(caller, module, self.context, end=RETURN)))
        self.publish_functions(module, lifted)
        for state, callee in zip(self.states_after_call, calls, strict=True):
            assert all(state[reg] == definitions[callee][reg] for reg in RETURN_REGISTERS)

        if peer_reads:
            peer, (body,) = self.prepare_graph(((),), ((),), (0,), ())
            self.put(peer + 0xA0, "Q", self.context)
            call = Row("CALL64pcrel32", 0x300, ((SYMBOL, self.symbolic_reference(symbols[0], 0)),))
            self.write_block_code(body, (call, *self.consumers(peer_reads, 0x310)), 0)
            lifted.append((peer, self.run_native_lift(peer, module, self.context, end=RETURN)))
            self.publish_functions(module, lifted)
            attach(calls[0], peer_reads, peer, body)
        predicted = check_call_outputs(calls, definitions, uses, caller=caller, loop_blocks={blocks[1]})
        loop = self.discover_loop(caller, blocks, EDGES, 1, 1)
        admitted = self.run_output_check(loop, module, self.empty_set())
        assert (bool(admitted), tuple(self.used_outputs)) == predicted, (schedule, sites, outside, internal, peer_reads,
                                                                        predicted, admitted, self.used_outputs)
        return dict(callees=schedule, different_symbol_per_site=distinct_symbols, site_reads=sites,
                    same_caller_exit_reads=outside, first_helper_internal_reads=internal, other_caller_reads=peer_reads,
                    admitted=bool(admitted), counts=self.used_outputs.copy())


class SelectedCallsProbe(SelectedOutputProbe):
    def calls(self, rows):
        symbols = [row_symbol(self, row) for row in rows if row.opcode == "CALL64pcrel32"]
        assert len(symbols) == 3 and len(set(symbols)) == 1
        return symbols[0]

    def signature_rows(self, callee, mode):
        source = super().signature_rows(callee, mode)
        calls = []
        for i, (call, register) in enumerate(zip(source[:3], self.site_reads, strict=True)):
            location = 0x110 + 12 * i
            calls.append(call._replace(location=location))
            if register:
                calls.append(read_register(self, register, location + 5))
        return (*calls, *source[3:])

    def prepare_signature(self, mode, taken_exit):
        function, blocks = super().prepare_signature(mode, taken_exit)
        body, = self.pointer_vector(self.helper + 0x3E0)
        rows = self.read_block_code(body)
        mixed = []
        for i, row in enumerate(rows[:-1]):
            reg = ("RCX", "RDX", "XMM0")[i % 3]
            operands = ((REGISTER, self.register_ids[reg]), *row.operands[1:])
            mixed.append(row._replace(opcode="VMOVSSrm" if reg == "XMM0" else "MOV64rm", operands=operands))
        self.write_block_code(body, (*mixed, rows[-1]), 0)
        return function, blocks

    def inspect(self, site_reads, taken_exit):
        self.site_reads = site_reads
        self.used_outputs.clear()
        row = self.run_driver("iteration_count", taken_exit, "VMOVSSrm")
        values = {self.register_ids[reg]: value for value, reg in enumerate(("RCX", "RDX", "ZMM0"), 1)}
        uses = {values[self.register_ids[ALIASES.get(reg, reg)]]: [Consumer(0, 2)] for reg in site_reads if reg}
        prediction = check_call_outputs((1, 1, 1), {1: values}, uses, caller=0, loop_blocks={2})
        assert (row["reached_lowering_setup"], tuple(self.used_outputs)) == prediction
        return dict(site_reads=site_reads, taken_exit=taken_exit, automatically_selected=row["automatic_selection"],
                    checks=row["checks"], counts=self.used_outputs.copy(), scalar_return=row["driver_returned"],
                    passed_output_gate=row["reached_lowering_setup"])


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = SharedCallsProbe(image)
    first, second, third = ("RAX",), ("RCX",), ("XMM1",)
    scenarios = (
        (((), (), ()), (), (), ()),
        ((first, ("EAX",), first), (), (), ()),
        ((first, second, first), (), (), ()),
        ((first, second, third), (), (), ()),
        ((("XMM0", "YMM0"), ("ZMM0",), ("ZMM1",)), (), (), ()),
        ((("RAX", "RCX", "RDX"), first, ()), (), (), ()),
        ((first, second, ()), (), ("ZMM1",), ()),
        ((first, (), ()), (), ("RBX",), ()),
        ((first, (), ()), ("ZMM1",), (), ()),
        ((first, second, ()), (), (), ("ZMM1",)),
        ((first, first, first), (), (), ("EAX",)),
    )
    cases, totals = [], Counter()
    for schedule in ((0, 0, 0), (0, 1, 0), (0, 1, 2)):
        for sites, outside, internal, peer in scenarios:
            for distinct in (False, True):
                row = probe.run(schedule, sites, outside, internal, peer, distinct)
                cases.append(row)
                totals.update(gate_runs=1, gate_admissions=int(row["admitted"]))
    selected = SelectedCallsProbe(image)
    initialize_terminal_trap(selected, image)
    automatic = []
    for taken_exit in (False, True):
        for reads in (("", "", ""), ("RCX", "ECX", "RCX"), ("RCX", "RDX", "RCX"),
                      ("XMM0", "YMM0", "RDX"), ("RCX", "RDX", "XMM0")):
            row = selected.inspect(reads, taken_exit)
            automatic.append(row)
            totals.update(automatically_selected=1, passed_to_lowering=int(row["passed_output_gate"]),
                          normal_scalar_returns=int(row["scalar_return"]))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), gate_cases=cases, selected_callers=automatic)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
