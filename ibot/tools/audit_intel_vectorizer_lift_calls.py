"""Replay call snapshots and return register values in the native lift."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_RCX

from .audit_intel_icp_callee_liveness import FIND_SYMBOL, RANGES as SYMBOL_RANGES, TARGET_SLOT
from .audit_intel_icp_index_fetch import LOCK, UNLOCK
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_vectorizer_lift_exits import REGISTER_MOVES, RETURN_REGISTERS
from .audit_intel_vectorizer_lift_memory import VectorizerLiftMemoryProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import RETURN, VTABLE, map_ranges


HANDLE_CALL, CALL_APPLIED = 0x828780, 0x8277CB
RANGES = {
    "lift_call_state_and_select_outputs": (HANDLE_CALL, 0x828ED0),
    **{name: SYMBOL_RANGES[name] for name in ("read_plain_symbol_reference", "find_function_for_symbol")},
}
SUPPORT = ((0x360F0, 0x361B3), (0x3F780, 0x3F8BC), (LOCK, UNLOCK + 1))
CALL_MODES = ("registered", "unregistered", "unmapped", "indirect")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x8287C2, "call", "qword ptr [rax + 0x5d8]"), (0x8287DA, "call", "0x2ffc00"),
        (0x82884F, "call", "0x291360"), (0x8288E2, "mov", "qword ptr [rcx + rdx*8], rax"),
        (0x82894E, "call", "qword ptr [rax + 0x630]"), (0x828D43, "bts", "rax, rcx"),
        (0x828D57, "mov", "qword ptr [rax + rcx*8], r13"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded caller and callee bodies",
                                         "symbol registry and abstract-module storage",
                                         "runtime locks, allocation, copy, fill, and string length",
                                         "full native lift of both callee and caller"])


class VectorizerLiftCallProbe(VectorizerLiftMemoryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1F68580, 0x1F68597),), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + TARGET_SLOT, "Q", FIND_SYMBOL)
        for address, callback in ((LOCK, self.lock), (UNLOCK, self.unlock)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.record_call, begin=CALL_APPLIED, end=CALL_APPLIED)
        self.context, self.locked, self.resolved, self.states_after_call = 0, False, 0, []

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328 and not self.locked
        self.locked = True
        self.resolved += 1

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328 and self.locked
        self.locked = False

    def record_call(self, uc, address, size, data):
        block = uc.reg_read(UC_X86_REG_R12)
        self.states_after_call.append(self.read_vector(block + 0x40))

    def write_registered_callee(self, module, context, exports):
        callee, blocks = self.prepare_graph(((),), ((),), (0,), ())
        unregistered = self.reserve(0x500)
        self.put(callee + 0xA0, "Q", context)
        names = (*exports, "RBX")
        rows = tuple(self.row(*self.move_args(name, 0x200 + i)) for i, name in enumerate(names))
        self.write_block_code(blocks[0], rows, 0)
        lifted = self.run_native_lift(callee, module, context, end=RETURN)
        registry = self.reserve(0x60)
        put_address_tree(self, registry, ((callee, lifted),), stride=0x30)
        self.put(module, "2Q", registry, 1)
        symbols = write_profile_call_symbols(self, context, (callee, unregistered), (0, 1, None))
        references = {mode: self.symbolic_reference(symbol, 0)
                      for mode, symbol in zip(CALL_MODES[:-1], symbols, strict=True)}
        return self.read_vector(lifted + 0xB8), references

    def move_args(self, name, location):
        opcode, destination, source = REGISTER_MOVES[name][1]
        return opcode, location, destination, source

    def check_calls(self, exports, modes, split):
        function, blocks, module, self.context, compiler_state = self.prepare_instructions(((), ()) if split else ((),))
        self.locked, self.resolved = False, 0
        self.states_after_call.clear()
        callee_outputs, references = self.write_registered_callee(module, self.context, exports)
        start = self.row("MOV64rr", 0x100, "RAX", "R8")
        rows = [start]
        for i, mode in enumerate(modes):
            location = 0x110 + i * 0x20
            row = (Row("CALL64pcrel32", location, ((SYMBOL, references[mode]),)) if mode in references
                   else self.row("CALL64r", location, "R10"))
            rows.extend((row, self.row("MOV64rr", location + 0x10, f"R{12 + i}", "RAX")))
        bodies = (rows[:3], rows[3:]) if split else (rows,)
        for block, body in zip(blocks, bodies, strict=True):
            self.write_block_code(block, body, 0)
        abstract = self.run_native_lift(function, module, self.context, end=RETURN)
        assert not self.locked and self.resolved == len(modes)
        assert len(self.states_after_call) == len(modes)
        lifted = self.read_tree(self.get(abstract, "Q")[0])
        nodes = tuple(node for block in blocks for node in self.read_vector(lifted[block] + 0x10))
        assert len(nodes) == len(rows)
        state_nodes = {}
        for block in blocks:
            state_nodes.update(self.read_tree(self.get(lifted[block] + 0x78, "Q")[0]))
        assert set(state_nodes) == set(nodes[1::2])
        current = list(self.read_vector(lifted[blocks[0]] + 0x28))
        assert len(current) == REGISTER_COUNT
        rax = self.register_ids["RAX"]
        current[rax] = nodes[0]
        writes = {blocks[0]: {rax}}
        totals = Counter(cases=1, calls=len(modes), snapshot_links=REGISTER_COUNT * len(modes))
        witness = []
        for i, (mode, post_call) in enumerate(zip(modes, self.states_after_call, strict=True)):
            call, consumer = nodes[1 + i * 2:3 + i * 2]
            destination = self.register_ids[f"R{12 + i}"]
            snapshot = state_nodes[call]
            assert self.get(call + 0x80, "B") == (1,)
            assert self.get(snapshot + 0x178, "B") == (1,)
            slots = self.operand_slots(snapshot)
            assert tuple(self.get(slot, "Q")[0] for slot in slots) == tuple(current)
            block = blocks[i] if split else blocks[0]
            assigned = writes.setdefault(block, set())
            if mode == "registered":
                registers = tuple(self.register_ids[name] for name in exports)
                for register in registers:
                    current[register] = callee_outputs[register]
                totals.update(registered_calls=1, imported_values=len(registers))
            else:
                registers = RETURN_REGISTERS
                assigned.update(registers)
                for register in registers:
                    value = post_call[register]
                    assert value != current[register]
                    assert self.get(value + 8, "Q") == (compiler_state + 0x6E0,)
                    assert self.get(value + 0x110, "2I") == (register, 0)
                    assert self.read_string(value + 0x40) == "NewDef_" + self.names[register]
                    current[register] = value
                totals.update(fallback_calls=1, fallback_values=len(registers))
            assert tuple(current) == post_call
            assert self.get(self.operand_slots(consumer)[0], "Q") == (current[rax],)
            witness.append(dict(target=mode, post_call_rax=self.read_string(current[rax] + 0x40),
                                replaced_registers=[self.names[i] for i in registers]))
            current[destination] = consumer
            assigned.add(destination)
        assert self.read_vector(abstract + 0xB8) == tuple(current)
        for block, registers in writes.items():
            mask, = self.get(lifted[block] + 0x98, "Q")
            assert self.get(mask, f"{WORD_COUNT}Q") == words(registers)
        return dict(totals), witness


def compare(probe):
    totals, witnesses = Counter(), []
    export_sets = ((), ("RAX",), ("RAX", "RDX", "ZMM1"), ("RAX", "RCX", "RDX", "ZMM0", "ZMM1"))
    for exports, first, second, split in product(export_sets, CALL_MODES, CALL_MODES, (False, True)):
        result, calls = probe.check_calls(exports, (first, second), split)
        totals.update(result)
        if exports == export_sets[2] and first == "registered" and split:
            witnesses.append(dict(callee_exports=exports, calls=calls))
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftCallProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
