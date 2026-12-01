"""Observe the generated helper's virtual counter during construction and after lifting."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee_recurrence import RELINK, VectorizerCalleeRecurrenceProbe
from .audit_intel_vectorizer_driver_lowering import CONTEXT_STACK
from .audit_intel_x86_shortening import RETURN


CALL = 0x82E94D
OLD_STORE, REGISTER_VISIT, REGISTER_STORE = 0x827A66, 0x827B20, 0x827B8B
END_OF_BLOCK, REGISTER_DEFINITION, RELINK_RETURN = 0x827C0F, 0x827BCA, 0x827C60
RANGES = {
    "phi_constructor_arguments_and_call": (0x82E944, CALL + 5),
    "select_prior_value_or_register": (0x827853, 0x827879),
    "replace_a_use_of_the_prior_value": (OLD_STORE, OLD_STORE + 3),
    "visit_the_block_and_match_a_register": (0x827B07, 0x827B40),
    "replace_the_matching_register_operand": (0x827B60, 0x827BD3),
    "advance_or_finish_the_block": (0x827BF7, 0x827C12),
}
EXPECTED = {
    CALL: ("call", "0x827830"),
    0x827870: ("test", "rsi, rsi"),
    0x827873: ("je", "0x827b07"),
    0x827B3A: ("cmp", "qword ptr [rax + r9*8], rbp"),
    REGISTER_STORE: ("mov", "qword ptr [rdx], r13"),
    OLD_STORE: ("mov", "qword ptr [rdx], r13"),
    REGISTER_DEFINITION: ("je", "0x827c49"),
}


class VirtualCounterProbe(VectorizerCalleeRecurrenceProbe):
    def __init__(self, image):
        super().__init__(image)
        self.counter_calls = []
        self.active_call = None
        for site in (RELINK, OLD_STORE, REGISTER_VISIT, REGISTER_STORE, END_OF_BLOCK,
                     REGISTER_DEFINITION, RELINK_RETURN):
            self.machine.hook_add(UC_HOOK_CODE, self.record_counter_call, begin=site, end=site)

    def record_counter_call(self, machine, address, size, user_data):
        read = machine.reg_read
        if address == RELINK:
            assert self.active_call is None
            if read(x86.UC_X86_REG_R9D) == 400:
                block = read(x86.UC_X86_REG_RCX)
                previous = read(x86.UC_X86_REG_RDX)
                replacement = read(x86.UC_X86_REG_R8)
                nodes = self.read_vector(block + 0x10)
                self.active_call = dict(block=block, previous=previous, replacement=replacement,
                                        return_address=self.get(read(x86.UC_X86_REG_RSP), "Q")[0],
                                        block_nodes=len(nodes), phi_present=replacement in nodes,
                                        visits=0, stop=None, stores=[])
                self.counter_calls.append(self.active_call)
            return
        call = self.active_call
        if call is None:
            return
        if address == REGISTER_VISIT:
            call["visits"] += 1
        elif address in (REGISTER_STORE, OLD_STORE):
            call["stores"].append((address, read(x86.UC_X86_REG_RDX)))
        elif address == END_OF_BLOCK:
            call["stop"] = "end of block"
        elif address == REGISTER_DEFINITION and read(x86.UC_X86_REG_EFLAGS) & 0x40:
            call["stop"] = "register definition"
        elif address == RELINK_RETURN:
            self.active_call = None

    def check_counter(self, taken_exit, control_block, supply_previous):
        result = self.check_nested(taken_exit, "original")
        blocks = self.pointer_vector(self.clone + 0x3E0)
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        by_block = self.read_tree(self.get(lifted, "Q")[0])
        header, latch = (by_block[block] for block in blocks[1:3])
        phi = self.counter_phi
        incoming = self.operand_slots(phi)
        entry, step = (self.get(slot, "Q")[0] for slot in incoming)
        counter_input = self.operand_slots(step)[0]
        labels = {incoming[0]: "phi entry", incoming[1]: "phi backedge", counter_input: "latch ADD"}
        before = {value: self.uses(value) for value in (entry, step, phi)}
        assert self.get(counter_input, "Q") == (entry,)
        assert len(before[entry]) == 3 and counter_input in before[entry] and not before[phi]
        native, = self.counter_calls
        assert (native["block"], native["previous"], native["replacement"]) == (header, 0, phi)
        assert native["return_address"] == CALL + 5 and self.active_call is None
        assert (native["block_nodes"], native["phi_present"], native["visits"], native["stop"],
                native["stores"]) == (17, False, 17, "end of block", [])

        block = header if control_block == "header" else latch
        previous = entry if supply_previous else 0
        self.stack_pointer = CONTEXT_STACK + 0xE008
        self.call(RELINK, ((x86.UC_X86_REG_RCX, block), (x86.UC_X86_REG_RDX, previous),
                           (x86.UC_X86_REG_R8, phi), (x86.UC_X86_REG_R9, 400)), count=70_000)
        natural, control = self.counter_calls
        assert natural is native and self.active_call is None
        assert (control["return_address"], control["block"], control["previous"],
                control["replacement"]) == (RETURN, block, previous, phi)
        assert (control["block_nodes"], control["phi_present"]) == ((18, True) if block == header else (3, False))
        expected_slots = (counter_input,)
        if block == header:
            expected_slots = incoming[:1] if supply_previous else incoming
        store = OLD_STORE if supply_previous else REGISTER_STORE
        assert control["stores"] == [(store, slot) for slot in expected_slots]
        assert (control["visits"], control["stop"]) == ((0, None) if supply_previous else (1, "register definition"))
        moved = set(expected_slots)
        for value in (entry, step):
            assert self.uses(value) == before[value] - moved
        assert self.uses(phi) == moved
        assert self.get(counter_input, "Q") == ((phi if block == latch else entry),)
        return dict(caller_taken_exit=taken_exit,
                    constructor=dict(counter=400, block="header", previous=None, replacement="counter phi",
                                     return_rva=native["return_address"], header_nodes=native["block_nodes"],
                                     phi_in_header=native["phi_present"], register_scan_visits=native["visits"],
                                     stop=native["stop"], stores=[], latch_input="preheader XOR",
                                     xor_uses=len(before[entry]), phi_uses=len(before[phi])),
                    nested=dict(blocks=result["blocks"], latch_matches=result["latch_matches"],
                                recurrence_registers=result["recurrence_registers"], backedge_count=result["backedge_count"]),
                    control=dict(block=control_block, previous="preheader XOR" if supply_previous else None,
                                 block_nodes=control["block_nodes"], phi_in_block=control["phi_present"],
                                 register_scan_visits=control["visits"], register_scan_stop=control["stop"],
                                 store_rva=store, rewritten_operands=[labels[slot] for slot in expected_slots],
                                 latch_input="counter phi" if block == latch else "preheader XOR"))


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
    instructions, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, expected in EXPECTED.items():
        assert (instructions[site].mnemonic, instructions[site].op_str) == expected, hex(site)
    witnesses = []
    for taken_exit, block, supply_previous in product((False, True), ("header", "latch"), (False, True)):
        probe = VirtualCounterProbe(image)
        witnesses.append(probe.check_counter(taken_exit, block, supply_previous))
    result = dict(sha256=digest, ranges=ranges, native_constructions=len(witnesses),
                  caller_branch_polarities=2, controls=len(witnesses),
                  fixtures=["generated four-block callee from the original callee clone replay",
                            "unmodified normal return from nested count admission",
                            "one separate component call on each completed lifted graph"],
                  witnesses=witnesses)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
