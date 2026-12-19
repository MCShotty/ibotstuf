"""Compare register producers across call resolution and deferred joins in the original vectorizer."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RIP

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, resolved_call, unresolved_call
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_call_snapshots import NativeFunction, check_lift_phase, predict_rows
from .audit_intel_vector_function_outputs import check_outputs, finish_outputs
from .audit_intel_vector_lift_values import ValueProbe, check_register_state
from .audit_intel_vectorizer_deferred_joins import FIRST_SWEEP_END, SETTLED, SWEEP
from .audit_intel_vectorizer_lift_calls import CALL_MODES, VectorizerLiftCallProbe
from .llvm19_mc import build_encoder


class RecoveryProbe(VectorizerLiftCallProbe, ValueProbe):
    def registered_helper(self, module, exports, tables):
        outputs, references = self.write_registered_callee(module, self.context, exports)
        (owner, abstract), = self.read_tree(self.get(module, "Q")[0]).items()
        lifted = self.read_tree(self.get(abstract, "Q")[0])
        start, count = self.get(owner + 0x3E0, "QI")
        assert count == 1
        blocks = self.get(start, "Q")
        rows = [tuple(self.row(*self.move_args(name, 0x200 + i)) for i, name in enumerate((*exports, "RBX")))]
        helper = predict_rows(0x200, ((),), ((),), rows, tables, {})
        _, ids, _ = check_register_state(self, blocks, helper.parents, rows, helper.decoded, helper.settled,
                                         {0: lifted[blocks[0]]}, first=helper.first, passes=helper.passes)
        summary = check_outputs(self, abstract, blocks, helper.edges, helper.settled, ids)
        assert set(summary["exports"]) == set(exports)
        effect = resolved_call(helper.rva, helper.outputs, helper.first[0].entry)
        return references, effect, {outputs[r]: v for r, v in effect.outputs.items()}

    def call_row(self, mode, location, references):
        if mode == "indirect":
            return self.row("CALL64r", location, "R11")
        return Row("CALL64pcrel32", location, ((SYMBOL, references[mode]),))

    def identify_calls(self, state, compiler):
        model, blocks = state.model, state.blocks
        owners = self.read_tree(self.get(state.abstract, "Q")[0])
        ordered = [(b, i) for b in model.first for i, _ in model.decoded[b] if (b, i) in model.calls]
        nodes = {}
        for b, block in enumerate(blocks):
            native_block = owners[block]
            writes = set()
            for i, operands in model.decoded[b]:
                writes.update(operands.additional)
                if operands.primary:
                    writes.add(operands.primary)
                call = model.calls.get((b, i))
                if call is not None and call.defines_locally:
                    writes.update(call.outputs)
            mask, = self.get(native_block + 0x98, "Q")
            assert self.get(mask, f"{WORD_COUNT}Q") == words(writes)
            start, = self.get(block, "Q")
            for node, snapshot in self.read_tree(self.get(native_block + 0x78, "Q")[0]).items():
                mc, = self.get(node + 0x38, "Q")
                i, offset = divmod(mc - start, 32)
                assert offset == 0 and model.rows[b][i].opcode == self.instruction(mc)[0]
                nodes[b, i] = node, snapshot
        assert nodes.keys() == set(ordered)
        fresh = set()
        for site, post in zip(ordered, self.states_after_call, strict=True):
            node, snapshot = nodes[site]
            state.post_calls[node] = post
            effect = model.calls[site]
            if effect.defines_locally:
                before = {self.get(slot, "Q")[0] for slot in self.operand_slots(snapshot)}
                for r, value in effect.outputs.items():
                    ptr = post[r]
                    assert ptr not in before and ptr not in state.external_ids
                    assert self.get(ptr + 0x110, "2I") == (r, 0)
                    assert self.get(ptr + 8, "Q") == (compiler + 0x6E0,)
                    assert self.get(ptr + 0x28, "Q") == (owners[blocks[site[0]]],)
                    assert self.get(ptr + 0x60, "B") == self.get(ptr + 0xE8, "B") == (0,)
                    assert self.read_string(ptr + 0x40) == "NewDef_" + self.names[r]
                    fresh.add(ptr)
                    state.external_ids[ptr] = value
        return len(fresh)

    def compare_caller(self, function, blocks, module, compiler, model, external):
        for block, rows in zip(blocks, model.rows, strict=True):
            self.write_block_code(block, rows, 0)
        # The previous lift ran through the return. Stop this one at the earlier observation point.
        self.machine.ctl_flush_tb()
        abstract = self.run_native_lift(function, module, self.context)
        assert self.machine.reg_read(UC_X86_REG_RIP) == FIRST_SWEEP_END
        assert not self.locked and self.resolved == len(model.calls)
        state = NativeFunction(model, abstract, blocks, external)
        fresh = self.identify_calls(state, compiler)
        check_lift_phase(self, state, FIRST_SWEEP_END)
        hook = self.machine.hook_add(UC_HOOK_CODE, lambda m, pc, size, data: check_lift_phase(self, state, pc),
                                     begin=SWEEP, end=SWEEP)
        try:
            self.machine.emu_start(FIRST_SWEEP_END, SETTLED, count=5_000_000)
        finally:
            self.machine.hook_del(hook)
        assert self.machine.reg_read(UC_X86_REG_RIP) == SETTLED
        check_lift_phase(self, state, SETTLED)
        summary = finish_outputs(self, abstract, blocks, model.edges, model.settled, state.ids)
        report = state.report["settled"]
        counts = report["counts"]
        return dict(calls=len(model.calls), fresh_definitions=fresh, snapshot_slots=report["snapshot_slots"],
                    post_call_registers=sum(map(len, state.post_calls.values())), block_masks=len(blocks),
                    register_slots_per_phase=counts["register_state_entries"], caller_exit_slots=summary["registers"],
                    settled_read_links=counts["operand_links"], changed_reads=counts["redirected_reads"],
                    merges=counts["merges"], sweeps=report["changed_outputs_per_sweep"],
                    first_sha256=state.report["first"]["state_sha256"], settled_sha256=report["state_sha256"])


def compare(vendor, tables, modes, exports, *, diamond=False, overwrite=False):
    p = RecoveryProbe(vendor)
    if diamond:
        edges, parents = ((2, 1), (3,), (3,), (4,), ()), ((), (0,), (0,), (1, 2), (3,))
    else:
        edges, parents = ((1,), ()), ((), (0,))
    function, blocks, module, p.context, compiler = p.prepare_decoded_blocks(edges, parents, ((),) * len(edges))
    references, effect, external = p.registered_helper(module, exports, tables)
    rax = p.register_ids["RAX"]
    if diamond:
        join = [p.call_row(modes[0], 30, references), p.row("MOV64rr", 35, "R13", "RAX")]
        if overwrite:
            join.append(p.row("MOV64rr", 38, "RAX", "RDI"))
        rows = [(), (p.row("MOV64rr", 10, "RAX", "RDX"),), (p.row("MOV64rr", 20, "RAX", "RCX"),),
                join, (p.row("MOV64rr", 40, "R10", "RAX"),)]
        sites = [(3, 0)]
    else:
        rows = [(p.row("MOV64rr", 10, "RAX", "R8"), p.call_row(modes[0], 15, references),
                 p.row("MOV64rr", 20, "R12", "RAX")),
                (p.call_row(modes[1], 30, references), p.row("MOV64rr", 35, "R13", "RAX"))]
        sites = [(0, 1), (1, 0)]
    effects = {site: effect if mode == "registered" else unresolved_call(*site)
               for site, mode in zip(sites, modes, strict=True)}
    model = predict_rows(0x100, edges, parents, rows, tables, effects)
    report = p.compare_caller(function, blocks, module, compiler, model, external)
    if diamond:
        first, settled = model.first, model.settled
        local, = settled[3].reads[1]
        after, = settled[4].reads[0]
        merged = Value("merge", 3, rax)
        post = effects[3, 0].outputs.get(rax)
        assert first[3].deferred and settled[3].entry[rax] == merged
        assert local == (post if post is not None else merged)
        assert after == settled[3].exit[rax]
        expected_exit = post if effects[3, 0].defines_locally else merged
        if overwrite:
            expected_exit = Value("instruction", 3, 2)
        assert after == expected_exit
        report.update(first_local=first[3].reads[1][0], first_downstream=first[4].reads[0][0],
                      local=local, downstream=after, overwrite=overwrite)
    else:
        reads = model.settled[0].reads[2][0], model.settled[1].reads[1][0]
        if modes == ("registered", "registered"):
            assert reads[0] == reads[1]
        if all(mode != "registered" for mode in modes):
            assert reads[0] != reads[1]
        report["reads"] = reads
    return dict(targets=modes, exports=exports, **report)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor, tables = pefile.PE(data=data, fast_load=True), llvm_lift_tables(tool)
    exports = ("RAX", "ZMM1")
    diamonds = [compare(vendor, tables, (mode,), exports, diamond=True, overwrite=overwrite)
                for mode in CALL_MODES for overwrite in (False, True)]
    diamonds.append(compare(vendor, tables, ("registered",), (), diamond=True))
    mixed = (("registered", "registered"), ("unregistered", "unregistered"), ("unmapped", "indirect"),
             ("indirect", "registered"), ("registered", "unregistered"))
    linear = [compare(vendor, tables, pair, group)
              for group in ((), exports, ("RAX", "RCX", "RDX", "ZMM0", "ZMM1")) for pair in mixed]
    totals = Counter(diamonds=len(diamonds), linear=len(linear))
    for case in diamonds + linear:
        totals.update({k: v for k, v in case.items() if type(v) is int})
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), diamonds=diamonds, linear=linear)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
