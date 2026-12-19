"""Observe what the vectorizer publishes and registers when nested lowering returns."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_MEM_WRITE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_default_pipeline import DefaultPipelineProbe
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN


FINAL_REGISTERED = 0x3446FC


class RegistrationProbe(DefaultPipelineProbe):
    def record_nested_call(self, machine, address, size, data):
        super().record_nested_call(machine, address, size, data)
        if self.nested:
            self.output_before, = self.get(self.body_slot, "Q")
            self.output_hook = machine.hook_add(UC_HOOK_MEM_WRITE, self.body_write,
                                                begin=self.body_slot, end=self.body_slot + 7)

    def body_write(self, machine, access, address, size, value, user_data):
        assert address == self.body_slot and size == 8
        self.publications.append(value)

    def record_body(self, machine, address, size, data):
        # The older success replay reads the packed block here. Both outcomes are observed here.
        self.nested_results.append(machine.reg_read(x86.UC_X86_REG_AL))

    def source_graph(self, owner):
        blocks = self.pointer_vector(owner + 0x3E0)
        return tuple((b, self.read_block_code(b), self.pointer_vector(b + 0x28)) for b in blocks)

    def prepare_signature(self, mode, taken_exit):
        owner, blocks = super().prepare_signature(mode, taken_exit)
        self.source_caller = self.source_graph(owner)
        self.source_helper = self.source_graph(self.helper)
        return owner, blocks

    def inspect(self, taken_exit, load, relink):
        self.helper_load = load
        self.visited, self.selected = [], []
        self.body_rows, self.final_helper, self.cache_hits = (), 0, 0
        self.publications, self.nested_results = [], []
        self.fixture_relinks = 0
        result = self.check_nested(taken_exit, "relinked_default" if relink else "original")
        machine = self.machine
        if relink:
            self.preheader = self.pointer_vector(self.clone + 0x3E0)[0]
            self.preheader_predecessors, self.stack_ops = [], []
            machine.ctl_flush_tb()
            machine.emu_start(SCAFFOLD_RETURN, NESTED_RETURN, count=12_000_000)
        assert machine.reg_read(x86.UC_X86_REG_RIP) == NESTED_RETURN
        machine.hook_del(self.output_hook)
        blocks = self.pointer_vector(self.clone + 0x3E0)
        body, = self.get(self.body_slot, "Q")
        if relink:
            assert self.publications == [body] and body == blocks[-1] and len(blocks) == 9
        else:
            assert self.publications == [] and body == self.output_before and body not in blocks and len(blocks) == 4
        assert self.fixture_relinks == int(relink)
        head, count = self.get(self.context + 0xB0, "2Q")
        before = sorted(self.read_tree(head))
        assert count == 2 and before == [0x500, 0x601]
        machine.ctl_flush_tb()
        machine.emu_start(NESTED_RETURN, FINAL_REGISTERED, count=2_000_000)
        assert machine.reg_read(x86.UC_X86_REG_RIP) == FINAL_REGISTERED
        assert self.nested_results == [int(relink)]
        owner = machine.reg_read(x86.UC_X86_REG_RAX)
        _, name = self.registered_symbol(owner)
        after = sorted(self.read_tree(head))
        assert name == "FinalVectorFUNCat0x602" and after == [*before, 0x602]
        assert self.get(self.context + 0xB0, "2Q") == (head, 3)
        assert self.get(owner + 0x60, "Q") == (0x602,) and self.pointer_vector(owner + 0x3E0) == ()
        assert self.source_graph(self.function) == self.source_caller and self.source_graph(self.helper) == self.source_helper
        calls = [row for _, rows, _ in self.source_caller for row in rows if row.opcode == "CALL64pcrel32"]
        assert len(calls) == 3 and self.calls(calls) and self.get(self.state + 0x38, "Q") == (0,)
        assert self.visited == self.selected == [0x500] and self.requests == 1 and not self.locked
        return dict(source_helper_load=load, taken_exit=taken_exit, supplied_latch_relinks=self.fixture_relinks,
                    selected=self.selected, backedge_count=result["backedge_count"], nested_result=self.nested_results[0],
                    body_output_writes=len(self.publications), published_block=len(blocks) - 1 if self.publications else None,
                    working_blocks=len(blocks), functions_before=before, functions_after=after,
                    registered_name=name, registered_blocks=0, caller_blocks=len(self.source_caller),
                    caller_graph_unchanged=True, scalar_calls=len(calls), generated_helper_cache_entries=0)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = RegistrationProbe(image)
    initialize_terminal_trap(probe, image)
    cases, totals = [], Counter()
    for taken_exit in (False, True):
        for load in LOADS:
            for relink in (False, True):
                row = probe.inspect(taken_exit, load, relink)
                cases.append(row)
                totals.update(registrations=1, unmodified_sources=int(not relink), relink_controls=int(relink),
                              packed_bodies_published=row["body_output_writes"], original_calls_at_registration=row["scalar_calls"])
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
