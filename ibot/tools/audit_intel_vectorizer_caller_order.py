"""Check whether an earlier caller changes vectorizer admission for an identical later function."""

import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.vector_call_outputs import Consumer, check_call_outputs
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_selected_outputs import CONSTANTS, EMPTY, GATES, MASK64, PLACEMENTS, RETURN, SURVIVORS, VISIT, encode_placements
from .audit_intel_vectorizer_shared_call_outputs import ALIASES, SelectedCallsProbe
from .audit_intel_x86_emission import EmissionProbe


MAIN_READS = ("RCX", "RDX", "RCX")
RESULTS = ("RCX", "RDX", "ZMM0")


class CallerOrderProbe(SelectedCallsProbe):
    def record_visit(self, machine, pc, size, data):
        super().record_visit(machine, pc, size, data)
        self.current = self.visit_roles[self.visited[-1]]

    def record_return_count(self, machine, pc, size, data):
        super().record_return_count(machine, pc, size, data)
        self.visit_counts[self.current].append(self.used_outputs[-1])

    def record_gate(self, machine, pc, size, data):
        super().record_gate(machine, pc, size, data)
        self.visit_gates[self.current].append(GATES[pc])
        if GATES[pc] == "loop_outputs":
            registry = self.read_tree(self.get(self.module, "Q")[0])
            lifted = registry[self.helpers[self.current]]
            values = self.read_vector(lifted + 0xB8)
            self.helper_states[self.current] = (lifted, tuple(values[self.register_ids[r]] for r in RESULTS))

    def second_helper(self):
        other, (block,) = self.prepare_graph(((),), ((),), (0,), ())
        source, = self.pointer_vector(self.helper + 0x3E0)
        self.write_block_code(block, self.read_block_code(source), 0)
        self.put(other + 0xA0, "Q", self.context)
        self.put(other + 0x410, "QII", *self.get(other + 0x3E0, "QII"))
        self.put(other + 0x60, "Q", 0xB00)
        return other

    def setup(self, first, share_helper, peer_read, taken_exit):
        self.site_reads = MAIN_READS
        self.load, self.helper_load = "VMOVSSrm", "VMOVSSrm"
        self.seed_arithmetic_defaults()
        main_seed, main_blocks = self.prepare_signature("exact", taken_exit)
        outgoing = ((1,), (2,), (3, 2) if taken_exit else (2, 3), ())
        incoming = ((), (0,), (1, 2), (2,))
        peer_seed, peer_blocks = self.prepare_graph(outgoing, incoming, range(4), ())
        self.put(peer_seed + 0xA0, "Q", self.context)
        self.put(self.helper + 0x60, "Q", 0x900)
        self.helpers = {"main": self.helper, "peer": self.helper if share_helper else self.second_helper()}

        other = "peer" if first == "main" else "main"
        self.visit_roles = {0x500: first, 0x700: other}
        tree = self.reserve(3 * 0x530)
        cells = put_address_tree(self, tree, ((key, 0) for key in self.visit_roles), stride=0x530)
        self.put(self.context + 0xB0, "2Q", tree, 2)
        self.owners = {role: cells[key] for key, role in self.visit_roles.items()}
        self.blocks = {"main": main_blocks, "peer": peer_blocks}
        targets = tuple(dict.fromkeys(self.helpers.values()))
        symbols = write_profile_call_symbols(self, self.context, targets, range(len(targets)))
        symbol_by_target = dict(zip(targets, symbols, strict=True))
        for role, seed in (("main", main_seed), ("peer", peer_seed)):
            owner, blocks = self.owners[role], self.blocks[role]
            self.machine.mem_write(owner, bytes(self.machine.mem_read(seed, 0x500)))
            self.put(owner + 0x60, "Q", self.get(owner - 8, "Q")[0])
            for block in blocks:
                self.put(block + 0x68, "Q", owner)
            self.site_reads = MAIN_READS if role == "main" else (peer_read,) * 3
            self.write_signature(owner, blocks, symbol_by_target[self.helpers[role]], "exact", taken_exit, outgoing)
            self.write_exit(blocks[-1], "iteration_count" if role == "main" else "last_integer")
        self.function = self.owners["main"]

    def graphs(self):
        return {role: self.describe_graph(blocks, (self.calls(self.read_block_code(blocks[2])),))
                for role, blocks in self.blocks.items()}

    def inspect(self, first, share_helper, peer_read, taken_exit):
        self.filter_results, self.visited, self.selected, self.lift_order = [], [], [], []
        self.results, self.invalidations, self.differences, self.clone, self.requests = [], [], [], 0, 0
        self.visit_counts, self.visit_gates, self.helper_states = defaultdict(list), defaultdict(list), {}
        self.gates.clear()
        self.used_outputs.clear()
        self.setup(first, share_helper, peer_read, taken_exit)
        originals = self.graphs()
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, result = self.create_pass_state(), self.reserve(8)
        self.put(result, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, compiler, self.main = self.setup_native_module(self.context, self.stack_pointer,
                                                                   state=self.state, output=result)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=12_000_000)
        assert not self.locked and not self.results and not self.requests and not self.invalidations
        assert self.graphs() == originals and self.visited == self.selected
        order = [self.visit_roles[key] for key in self.visited]
        observed_return = self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
        assert order == (["peer", "main"] if first == "peer" else ["main"])
        assert all(role in self.helper_states for role in order)

        definitions, uses, lifted_order, visits = {}, defaultdict(list), [], []
        for i, role in enumerate(order):
            helper, caller = self.helpers[role], self.owners[role]
            body = self.blocks[role][2]
            state, ids = self.helper_states[role]
            mapping = dict(zip((self.register_ids[r] for r in RESULTS), ids, strict=True))
            already_lifted = helper in definitions
            if already_lifted:
                assert definitions[helper] == mapping
                assert state == self.helper_states[order[i - 1]][0]
            else:
                assert not any(set(ids).intersection(other.values()) for other in definitions.values())
                definitions[helper] = mapping
                lifted_order.append(helper)
            lifted_order.append(caller)
            reads = MAIN_READS if role == "main" else (peer_read,) * 3
            for r in reads:
                uses[mapping[self.register_ids[ALIASES.get(r, r)]]].append(Consumer(caller, body))
            expected = check_call_outputs((helper,) * 3, definitions, uses, caller=caller, loop_blocks={body})
            assert self.visit_counts[role] == list(expected.counts)
            reaches_lowering = role == "main" and expected.admitted
            assert self.visit_gates[role] == list(GATES.values())[:4 if reaches_lowering else 3]
            assert self.filter_results[i] == (SURVIVORS if reaches_lowering else EMPTY)
            visits.append(dict(caller=role, reads=reads, counts=self.visit_counts[role], gates=self.visit_gates[role],
                               helper_already_lifted=already_lifted, reached_lowering_setup=reaches_lowering))
        assert self.lift_order == lifted_order
        if observed_return:
            assert self.machine.reg_read(x86.UC_X86_REG_RSP) == self.stack_pointer + 8
            assert self.machine.reg_read(x86.UC_X86_REG_RAX) == result and self.get(result, "Q") == (0,)
            assert self.module not in self.allocations and compiler not in self.allocations
        else:
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == SURVIVORS and self.get(result, "Q") == (MASK64,)
        assert observed_return == (first == "peer" and share_helper and peer_read == "XMM0")
        return dict(first=first, shared_helper=share_helper, peer_read=peer_read, taken_exit=taken_exit,
                    visits=visits, helper_lifts=len(definitions), caller_lifts=len(order), driver_returned=observed_return,
                    output="iteration_count", source_helper_load="mixed integer and scalar float")


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    baseline, probe = SelectedCallsProbe(image), CallerOrderProbe(image)
    initialize_terminal_trap(probe, image)
    encoder, writer = EmissionProbe(image), BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, totals = [], Counter()
    for taken_exit in (False, True):
        baseline.site_reads = MAIN_READS
        baseline.build("iteration_count", taken_exit, "VMOVSSrm")
        source = encode_placements(baseline, encoder, writer, decoder, taken_exit, ("forward",))["forward"]
        for first, shared, peer_read in product(("main", "peer"), (False, True), ("ECX", "XMM0")):
            row = probe.inspect(first, shared, peer_read, taken_exit)
            returned = row["driver_returned"]
            versions = encode_placements(probe, encoder, writer, decoder, taken_exit, PLACEMENTS if returned else ("forward",))
            assert versions["forward"] == source
            row["main_caller_sha256"] = hashlib.sha256(bytes.fromhex(source["caller"])).hexdigest()
            if returned:
                row.update(source=source, returned=versions["backward"])
            cases.append(row)
            totals.update(modules=1, selected_callers=len(row["visits"]), normal_returns=int(returned),
                          reached_main_lowering=int(not returned), identical_main_encodings=1)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
