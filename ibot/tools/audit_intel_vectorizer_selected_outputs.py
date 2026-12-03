"""Follow automatically selected loops with observable exit stores through Intel's vectorizer and encoder."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_vectorizer_loop_filter import EMPTY, GATES, SURVIVORS
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_relocated_calls import emit_rows, row_symbol
from .audit_intel_vectorizer_caller_layout import LOCAL_BRANCHES
from .audit_intel_vectorizer_translation_metadata import place_caller
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import MASK64, RETURN


EXIT_STORES = {
    "last_integer": ("MOV32mr", 32, "R11D"),
    "last_float": ("VMOVSSmr", 32, "XMM5"),
    "iteration_count": ("MOV64mr", 64, "RAX"),
}
# Locations in a private executable section. Put both the helper and its literal on opposite sides in the second layout.
PLACEMENTS = {"forward": (0x100, 0x300, 0x500), "backward": (0x700, 0x280, 0x100)}


class SelectedOutputProbe(VectorizerDriverReturnProbe):
    def stop_empty(self, machine, address, size, data):
        self.filter_results.append(address)
        if address == SURVIVORS:
            machine.emu_stop()

    def build(self, output, taken_exit, load):
        self.load, self.helper_load = "VMOVSSrm", load
        self.seed_arithmetic_defaults()
        self.function, blocks = self.prepare_signature("exact", taken_exit)
        self.write_exit(blocks[-1], output)
        return blocks

    def write_exit(self, block, output):
        opcode, width, register = EXIT_STORES[output]
        store = self.encode(Address("R9"), True, width, 0x17C, {})
        store = store._replace(opcode=opcode, operands=(*store.operands[:-1], (REGISTER, self.register_ids[register])))
        ret, = self.read_block_code(block)
        self.write_block_code(block, (store, ret), 0)

    def run_driver(self, output, taken_exit, load):
        self.filter_results, self.visited, self.selected, self.lift_order = [], [], [], []
        self.results, self.invalidations, self.differences = [], [], []
        self.clone, self.requests = 0, 0
        self.gates.clear()
        blocks = self.build(output, taken_exit, load)
        source_helper = self.calls(self.read_block_code(blocks[2]))
        graph = self.describe_graph(blocks, (source_helper,))
        helper, = self.pointer_vector(self.helper + 0x3E0)
        helper_rows = self.read_block_code(helper)
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, result = self.create_pass_state(), self.reserve(8)
        self.put(result, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, compiler, self.main = self.setup_native_module(self.context, self.stack_pointer,
                                                                   state=self.state, output=result)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=8_000_000)
        assert self.selected == self.visited == [0x500] and self.lift_order == [self.helper, self.function]
        assert not self.requests and not self.results and not self.invalidations and not self.locked
        assert self.pointer_vector(self.function + 0x3E0) == blocks
        assert self.describe_graph(blocks, (source_helper,)) == graph
        assert self.read_block_code(helper) == helper_rows
        assert self.calls(self.read_block_code(blocks[2])) == source_helper
        head, count = self.get(self.context + 0xB0, "2Q")
        assert count == 1 and list(self.read_tree(head)) == [0x500]
        checks = [name for _, name in self.gates]
        assert len({loop for loop, _ in self.gates}) == 1
        returned = self.filter_results == [EMPTY]
        if returned:
            assert self.filter_results == [EMPTY] and checks == list(GATES.values())[:3]
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
            assert self.machine.reg_read(x86.UC_X86_REG_RSP) == self.stack_pointer + 8
            assert self.machine.reg_read(x86.UC_X86_REG_RAX) == result and self.get(result, "Q") == (0,)
            assert self.module not in self.allocations and compiler not in self.allocations
        else:
            assert self.filter_results == [SURVIVORS] and checks == list(GATES.values())
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == SURVIVORS and self.get(result, "Q") == (MASK64,)
        return dict(output=output, source_helper_load=load, taken_exit=taken_exit, automatic_selection=self.selected,
                    checks=checks, reached_lowering_setup=not returned, driver_returned=returned,
                    source_blocks=len(blocks), original_calls=3, original_helper_instructions=len(helper_rows))


def encode_placements(probe, encoder, writer, decoder, taken_exit, placements):
    # The native branch-repair worker runs on a distinct source graph and on the graph returned by the driver.
    measured = measure_blocks(probe, encoder)
    layout = check_layout(writer, decoder, measured, taken_exit, 1, True)
    blocks = probe.pointer_vector(probe.function + 0x410)
    rows = [tuple(r for r in probe.read_block_code(b) if r.opcode not in LOCAL_BRANCHES) for b in blocks]
    helper, = probe.pointer_vector(probe.helper + 0x3E0)
    helper_rows = probe.read_block_code(helper)
    call = probe.calls(rows[2])
    literal, = {row_symbol(probe, row) for row in helper_rows[:-1]}
    images = {}
    for name in placements:
        entry, leaf, constant = PLACEMENTS[name]
        targets = {call: ("source_helper", leaf), literal: ("literal", constant)}
        parts = []
        for code, offset in zip(rows, layout["offsets"], strict=True):
            part = emit_rows(probe, encoder, decoder, code, entry + offset, targets)
            parts.append(dict(part, address=offset))
        caller = place_caller(parts, layout)
        helper_part = emit_rows(probe, encoder, decoder, helper_rows, leaf, targets)
        refs = [r for part in parts for r in part["references"]]
        assert len(refs) == 3 and all(r["target"] == "source_helper" for r in refs)
        literal_refs = helper_part["references"]
        assert len(literal_refs) == 16 and all(r["target"] == "literal" for r in literal_refs)
        assert all((r["displacement"] > 0) == (name == "forward") for r in (*refs, *literal_refs))
        images[name] = dict(entry=entry, caller=caller.hex(), helper_address=leaf, helper=helper_part["code"],
                            literal_address=constant, block_offsets=layout["offsets"], branches=layout["fixups"],
                            original_calls=len(refs), literal_loads=len(literal_refs))
    return images


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = SelectedOutputProbe(image)
    initialize_terminal_trap(probe, image)
    encoder, writer = EmissionProbe(image), BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, totals = [], Counter()
    for load in LOADS:
        for taken_exit in (False, True):
            for output in EXIT_STORES:
                if output != "iteration_count":
                    probe.build(output, taken_exit, load)
                    source = encode_placements(probe, encoder, writer, decoder, taken_exit, ("forward",))["forward"]
                row = probe.run_driver(output, taken_exit, load)
                assert row["driver_returned"] == (output != "iteration_count")
                if row["driver_returned"]:
                    images = encode_placements(probe, encoder, writer, decoder, taken_exit, PLACEMENTS)
                    assert source == images["forward"] and source["caller"] != images["backward"]["caller"]
                    row.update(source=source, returned=images["backward"], same_placement_identical=True)
                totals.update(selected=1, scalar_returns=int(row["driver_returned"]),
                              count_controls_admitted=int(row["reached_lowering_setup"]))
                cases.append(row)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
