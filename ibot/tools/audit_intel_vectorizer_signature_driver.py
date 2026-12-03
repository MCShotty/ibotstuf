"""Replay the original driver on a loop with concrete signature instructions and calls."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_vectorizer_callee import CONSTANTS, TRACE_DATA, VectorizerCalleeProbe
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_driver_lowering import VectorizerDriverLoweringProbe
from .audit_intel_vectorizer_driver_prefix import DONE
from .audit_intel_vectorizer_entry_values import VectorizerEntryValueProbe
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_lift_order import START_LIFT
from .audit_intel_vectorizer_loop_filter import EMPTY, GATES, SURVIVORS
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges


CONSTRUCT, CONSTRUCTED = 0x1764F6, 0x176588
VTABLE_RVA = 0x1EC7B18
RANGES = {
    "construct_the_forward_pass_and_both_callee_caches": (CONSTRUCT, CONSTRUCTED),
    "lift_a_callee_into_the_module": (0x3476A1, 0x3476C2),
    "lift_the_caller": (0x3478D7, 0x3478F1),
    "build_callee_summaries_for_the_selected_loop": (0x34798D, 0x3479A2),
}
CODE = (0x176000, 0x33F000, 0x340000, 0x342000, 0x343000, 0x3A8000, 0x3A9000)
METHODS = {0x1BA50F0: 0x3A8F30, 0x1BA52C8: 0x3A1050, 0x1BA52D0: 0x3A1060,
           0x1BA5380: 0x39A240, 0x1BA54D0: 0x3A2F10}
ZERO_PAGES = (0x2207000, 0x2253000)
MODES = ("exact", "missing_divide", "two_calls", "counter_copy")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x176512], 1) == VTABLE_RVA
    for site, target in ((0x3476AE, START_LIFT), (0x3478EC, START_LIFT), (0x34799D, 0x3429D0)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    for page in ZERO_PAGES:
        section = image.get_section_by_rva(page)
        offset = page - section.VirtualAddress
        assert section.SizeOfRawData <= offset and offset + 0x1000 <= section.Misc_VirtualSize
    return dict(ranges=ranges, builder_methods=METHODS, pass_vtable=VTABLE_RVA,
                support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in CODE},
                fixtures=["one self-loop with decoded floating-point arithmetic and indexed loads and byte stores",
                          "three calls to a resolved helper with 16 RIP-relative loads",
                          "original ABI context, pass construction, function selection, lift, and loop admission",
                          "control changes to one opcode, call count, or counter consumer"])


class VectorizerSignatureDriverProbe(VectorizerDriverLoweringProbe):
    heap_base = 0x8000000
    heap_size = 0x800000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in METHODS.items():
            self.put(slot, "Q", target)
        for page in ZERO_PAGES:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_lift, begin=START_LIFT, end=START_LIFT)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_empty, begin=SURVIVORS, end=SURVIVORS)

    prepare_register_context = VectorizerEntryValueProbe.prepare_register_context

    def record_lift(self, uc, address, size, data):
        self.lift_order.append(uc.reg_read(x86.UC_X86_REG_R8))

    def create_pass_state(self):
        frame = self.stack_pointer - 0x200
        self.machine.reg_write(x86.UC_X86_REG_RSP, self.stack_pointer - 0x608)
        self.machine.reg_write(x86.UC_X86_REG_RBP, frame)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(CONSTRUCT, CONSTRUCTED, count=10_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == CONSTRUCTED
        state, = self.get(frame + 0x28, "Q")
        assert self.get(state, "Q") == (VTABLE_RVA,)
        for offset, size in ((0x10, 0x68), (0x30, 0x30)):
            head, count = self.get(state + offset, "2Q")
            assert count == 0 and self.allocations[head] == size and self.get(head, "3QH") == (head, head, head, 0x101)
        return state

    def signature_rows(self, callee, mode):
        def registers(*names):
            return tuple((REGISTER, self.register_ids[name]) for name in names)

        count = 2 if mode == "two_calls" else 3
        calls = tuple(Row("CALL64pcrel32", 0x130 + i, ((SYMBOL, callee),)) for i in range(count))
        scalar, = self.uses_of_counter("load_index")
        memory = scalar.operands[1:]
        operands = (*registers("RDI"), (IMMEDIATE, 1), *registers("RAX"), (IMMEDIATE, 0), (REGISTER, 0), *registers("R11B"))
        rows = (scalar._replace(location=0x134), Row("VMULSSrm_Int", 0x138, (*registers("XMM1", "XMM0"), *memory)),
                self.row("VMOVAPSrr", 0x13C, "XMM2", "XMM1"),
                Row("VFMADD231SSm_Int", 0x140, (*registers("XMM2", "XMM2", "XMM1"), *memory)),
                self.row("VSUBSSrr_Int", 0x144, "XMM3", "XMM2", "XMM0"),
                self.row("VFMADD213SSr_Int", 0x148, "XMM3", "XMM3", "XMM2", "XMM1"),
                self.row("VMULSSrr_Int", 0x14C, "XMM4", "XMM3", "XMM2"),
                self.row("VADDSSrr_Int", 0x150, "XMM4", "XMM4", "XMM3"))
        result = "XMM4" if mode == "missing_divide" else "XMM5"
        if result == "XMM5":
            rows = (*rows, self.row("VDIVSSrr_Int", 0x154, "XMM5", "XMM4", "XMM1"))
        if mode == "counter_copy":
            rows = (*rows, self.row("MOV64rr", 0x155, "R9", "RAX"))
        return (*calls, *rows, self.row("VCVTTSS2SIrr_Int", 0x158, "R11D", result), Row("MOV8mr", 0x15C, operands))

    def prepare_signature(self, mode, taken_exit):
        final = (3, 2) if taken_exit else (2, 3)
        edges, incoming = ((1,), (2,), final, ()), ((), (0,), (1, 2), (2,))
        owner, blocks, symbol = self.prepare_signature_graph(edges, incoming)
        self.write_signature(owner, blocks, symbol, mode, taken_exit, edges)
        return owner, blocks

    def prepare_caller_and_leaf(self, edges, incoming, entry_rva):
        owner, blocks, symbol, (leaf,) = self.prepare_function_pair(edges, incoming, entry_rva, ((),), ((),))
        return owner, blocks, symbol, leaf

    def prepare_function_pair(self, edges, incoming, entry_rva, helper_edges, helper_incoming):
        function, blocks, _, self.context, _ = self.prepare_decoded_blocks(edges, incoming, ((),) * len(edges))
        registers, = self.get(self.context + 0x3F0, "Q")
        self.put(registers + 0x10, "I", self.register_ids["RIP"])
        tree = self.reserve(0xA60)
        owner = put_address_tree(self, tree, ((entry_rva, 0),), stride=0x530)[entry_rva]
        self.machine.mem_write(owner, bytes(self.machine.mem_read(function, 0x500)))
        self.put(self.context + 0xB0, "2Q", tree, 1)
        for block in blocks:
            self.put(block + 0x68, "Q", owner)

        self.helper, helper_blocks = self.prepare_graph(helper_edges, helper_incoming, range(len(helper_edges)), ())
        self.put(self.helper + 0xA0, "Q", self.context)
        self.put(self.helper + 0x410, "QII", *self.get(self.helper + 0x3E0, "QII"))
        _, symbol = write_profile_call_symbols(self, self.context, (owner, self.helper), (0, 1))
        return owner, blocks, symbol, helper_blocks

    def prepare_signature_graph(self, edges, incoming):
        owner, blocks, symbol, helper_block = self.prepare_caller_and_leaf(edges, incoming, 0x500)
        symbols = VectorizerCalleeProbe.put_data_symbols(self)
        literal = self.symbolic_reference(symbols["a"], 0)
        load = self.encode(Address("RIP", expression="constant"), False, 64, 0x220, {"constant": literal})
        load = load._replace(operands=((REGISTER, self.register_ids["R8"]), *load.operands[1:]))
        helper = (*(load._replace(location=0x220 + i) for i in range(16)), Row("RET64", 0x240))
        self.write_block_code(helper_block, helper, 0)

        return owner, blocks, symbol

    def write_signature(self, owner, blocks, symbol, mode, taken_exit, edges):
        rows = self.signature_blocks(blocks, symbol, mode, taken_exit, edges)
        self.write_profiled_blocks(owner, blocks, rows, edges, {2})

    def signature_blocks(self, blocks, symbol, mode, taken_exit, edges):
        entry, target = (self.get(blocks[i] + 0x70, "Q")[0] for i in (1, edges[2][0]))
        counter = (REGISTER, self.register_ids["RAX"])
        increment = Row("ADD64ri8", 0x170, (counter, counter, (IMMEDIATE, 1)))
        signature = self.signature_rows(self.symbolic_reference(symbol, 0), mode)
        return (
            (Row("JMP_1", 0xFC, ((SYMBOL, self.symbolic_reference(entry, 0)),)),),
            (self.row("XOR64rr", 0x100, "RAX", "RAX", "RAX"), self.row("MOV64rr", 0x104, "RBX", "RCX"),
             self.row("MOV64rr", 0x108, "R10", "RDX"), self.row("MOV64rr", 0x10C, "RDI", "R8")),
            (*signature, increment, self.row("CMP64rr", 0x174, "RAX", "R10"),
             Row("JCC_1", 0x178, ((SYMBOL, self.symbolic_reference(target, 0)), (IMMEDIATE, 4 if taken_exit else 5)))),
            (Row("RET64", 0x180),),
        )

    def write_profiled_blocks(self, owner, blocks, rows, edges, heads):
        self.put(owner + 0x1A8, "Qf", 40_000, 1.0)
        for i, (block, code, successors) in enumerate(zip(blocks, rows, edges, strict=True)):
            self.write_block_code(block, code, 0)
            self.put(block + 0x98, "Q", 120_000 if i in heads else 40_000)
            scores = self.reserve(max(16, 16 * len(successors)))
            self.put(block + 0x38, "QII", scores, len(successors), len(successors))
            for j, successor in enumerate(successors):
                self.put(scores + j * 16, "2Q", 80_000 if i == successor and i in heads else 40_000, 0)
        self.prepare_assembler(owner)

    def check_signature(self, mode, taken_exit):
        self.lift_order = []
        self.gates.clear()
        self.phis.clear()
        self.compares.clear()
        self.moves.clear()
        self.load = "VMOVSSrm"
        self.machine.ctl_flush_tb()
        function, blocks = self.prepare_signature(mode, taken_exit)
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        module, _, _ = self.setup_native_module(self.context, self.stack_pointer, state=state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, DONE, count=3_000_000)
        pc = self.machine.reg_read(x86.UC_X86_REG_RIP)
        selected = mode in ("exact", "counter_copy")
        expected = SURVIVORS if mode == "exact" else EMPTY if selected else DONE
        assert pc == expected and not self.locked, (mode, taken_exit, hex(pc))
        assert self.get(output, "Q") == (MASK64,)
        assert self.get(state + 0x18, "Q") == (int(selected),)
        assert self.lift_order == ([self.helper, function] if selected else [])
        registry = self.read_tree(self.get(module, "Q")[0])
        assert set(registry) == set(self.lift_order)
        addresses = self.read_vector(self.context + 8)
        assert addresses == ((TRACE_DATA["a"],) * 16 if selected else ())
        checks = tuple(name for _, name in self.gates)
        if selected:
            assert checks == tuple(GATES.values())[:2 if mode == "counter_copy" else len(GATES)]
            info, = self.get(function + 0xA8, "Q")
            loop, = self.read_vector(info + 0x18)
            assert self.read_vector(loop + 0x20) == (blocks[2],) and len({item for item, _ in self.gates}) == 1
        else:
            assert not checks
        return dict(mode=mode, taken_exit=taken_exit, selected=selected, admitted=pc == SURVIVORS,
                    lifts=["callee" if fn == self.helper else "caller" for fn in self.lift_order],
                    summary_count=int(selected), published_address_words=len(addresses), gates=checks)


def compare(probe):
    witnesses = [probe.check_signature(*args) for args in product(MODES, (False, True))]
    totals = Counter(cases=len(witnesses))
    for witness in witnesses:
        totals.update(selected=witness["selected"], admitted=witness["admitted"], lifts=len(witness["lifts"]),
                      summaries=witness["summary_count"])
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerSignatureDriverProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
