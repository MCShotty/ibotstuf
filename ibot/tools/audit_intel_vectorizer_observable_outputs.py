"""Compare vectorizer decisions and native code for loops with observable outputs."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_candidates import CHECK_CALLEE, COLLECT, COLLECT_ABSTRACT, RANGES as COLLECTOR
from .audit_intel_vectorizer_driver_lowering import ADVANCE
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_loop_filter import EMPTY, GATES
from .audit_intel_vectorizer_signature import SIGNATURE
from .audit_intel_vectorizer_trip_count import DEFAULT, TripCountProbe
from .audit_intel_x86_shortening import map_ranges


OUTPUTS = ("exit_count", "reload_last_word", "store_loaded_word", "return_loaded_word", "fill_bytes", "fill_dwords")
LIVE_LOADS = ("store_loaded_word", "return_loaded_word")
FILLS = {"fill_bytes": 8, "fill_dwords": 32}
CODE = ((0x53E000, 0x53F000), (0x839000, 0x83A000))
RANGES = {
    "collect_automatic_candidates": COLLECTOR["select_self_loop_candidates"],
    "check_external_uses_before_carried_values": (0x347AD3, 0x347AF1),
    "initialize_memory_analysis_storage": (0x83BEF5, 0x83BF0C),
    "check_selected_store_stream": (0x83DD19, 0x83DD23),
}


class ObservableOutputProbe(TripCountProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*CODE, *COLLECTOR.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.collecting = False
        for site in (COLLECT_ABSTRACT, 0x33F990, SIGNATURE, CHECK_CALLEE):
            self.machine.hook_add(UC_HOOK_CODE, self.record_selection, begin=site, end=site)

    def record_selection(self, machine, address, size, user_data):
        if self.collecting:
            self.selection_sites[address] += 1
            if address == 0x33F990:
                predecessor, = self.get(machine.reg_read(x86.UC_X86_REG_R15), "Q")
                self.predecessors.append((predecessor, machine.reg_read(x86.UC_X86_REG_R13)))

    def check_selection(self, function, blocks):
        self.selection_sites, self.predecessors = Counter(), []
        state, output = self.reserve(0x40), self.reserve(0x18)
        self.put(output, "3Q", 0, 0, 0)
        before = self.describe_graph(blocks, ())
        self.collecting = True
        try:
            verdict = self.call(COLLECT, ((x86.UC_X86_REG_RCX, state), (x86.UC_X86_REG_RDX, function),
                                         (x86.UC_X86_REG_R8, output)), count=500_000)
        finally:
            self.collecting = False
        assert verdict == 0 and self.get(output, "3Q") == (0, 0, 0) and self.describe_graph(blocks, ()) == before
        assert self.predecessors == [(pred, block) for block in blocks for pred in self.pointer_vector(block + 0x18)]
        assert self.selection_sites == {COLLECT_ABSTRACT: 1, 0x33F990: 5} and all(a != b for a, b in self.predecessors)
        return dict(blocks=len(blocks), predecessor_comparisons=len(self.predecessors), self_predecessors=0,
                    signature_checks=0, callee_checks=0, selected_heads=0)

    def memory(self, spec, store, width, register, location):
        row = self.encode(spec, store, width, location, {})
        value = (REGISTER, self.register_ids[register])
        return row._replace(operands=(*row.operands[:-1], value) if store else (value, *row.operands[1:]))

    def prepare_plan_loop(self, *args, entry_rows=(), exit_rows=(), **kwargs):
        if self.output in FILLS:
            value = (REGISTER, self.register_ids["R11D"])
            entry_rows = (*entry_rows, Row("MOV32ri", 0x10C, (value, (IMMEDIATE, 90))))
        elif self.output == "exit_count":
            exit_rows = (self.memory(Address("R9"), True, 64, "RAX", 0x20C),)
        elif self.output == "reload_last_word":
            exit_rows = (self.memory(Address("RCX", "RAX", 4, -4), False, 32, "R11D", 0x20C),
                         self.memory(Address("R9"), True, 32, "R11D", 0x210))
        elif self.output == "store_loaded_word":
            out = self.memory(Address("R9"), True, 32, "XMM0", 0x20C)
            exit_rows = (out._replace(opcode="VMOVSSmr"),)
        elif self.output == "return_loaded_word":
            exit_rows = (self.row("VMOVPDI2DIrr", 0x20C, "EAX", "XMM0"),)
        return super().prepare_plan_loop(*args, entry_rows=entry_rows, exit_rows=(*exit_rows, Row("RET64", 0x220)), **kwargs)

    def uses_of_counter(self, use):
        if self.output in FILLS:
            width = FILLS[self.output]
            source = "R11B" if width == 8 else "R11D"
            return (self.memory(Address("RBX", "RAX", width // 8), True, width, source, 0x110),)
        return super().uses_of_counter(use)

    def emit(self, function, lowered):
        blocks = self.pointer_vector(function + 0x3E0)
        if self.check_source_selection:
            self.automatic_selection = self.check_selection(function, blocks)
            self.check_source_selection = False
        packed_body = self.read_block_code(blocks[-1]) if lowered else ()
        if lowered and self.output in FILLS:
            assert tuple(row.opcode for row in packed_body) == ("PHI", "ADD32ri", "ADD64ri32", "CMP32rr", "JCC_1")
            assert not packed_body[0].operands and self.opcodes["PHI"] == 0
            self.emitter.set_instruction(0, ())
            raw, fixup = self.emitter.encode()
            assert not raw and fixup is None
        layout, decoded, _, code = self.encode_function(function)
        instructions = [ins for block in decoded for ins in block]
        packed = [ins.address for ins in instructions if ins.mnemonic == "vmovdqu"]
        assert len(packed) == int(lowered and self.output not in FILLS)
        body = [ins.mnemonic for ins in decoded[-1]] if lowered else []
        if lowered and self.output in FILLS:
            assert body == ["add", "add", "cmp", "je", "jmp"]
        return dict(block_offsets=layout, code=code.hex(), packed_load_offsets=packed, final_packed_body=body)

    def run_output(self, output, bound, taken_exit):
        self.output, self.check_source_selection = output, True
        source_graph, source = self.prepare_source("MOV64rr", bound, taken_exit)
        self.lookup_sources.clear()
        self.scans, self.flattened = [], 0
        function, before, graph = self.run_selected_loop(bound, taken_exit, 4 if taken_exit else 5)
        assert graph == source_graph
        gates = [name for _, name in self.gates]
        stop = self.machine.reg_read(x86.UC_X86_REG_RIP)
        if output in LIVE_LOADS:
            assert stop == EMPTY and gates == list(GATES.values())[:3]
            assert not self.results and not self.builder_calls and not self.materializations and not self.invalidations
            assert self.pointer_vector(function + 0x3E0) == before and self.describe_graph(before, ()) == graph
            result = self.emit(function, False)
            assert result == source
            decision = "retained scalar loop"
        else:
            assert stop == ADVANCE and gates == list(GATES.values()) and self.results == self.invalidations == [1]
            assert not self.builder_calls and not self.lookup_sources and self.limit == DEFAULT
            assert self.scans == [(2, 2)] and self.flattened == 1
            assert self.materializations == [(self.register_ids[bound], False), (self.register_ids[bound], True)]
            result = self.emit(function, True)
            assert result["code"] != source["code"]
            decision = "packed body with zero-byte store placeholder" if output in FILLS else "packed load with scalar exit"
        return dict(output=output, bound=bound, taken_exit=taken_exit, automatic_selection=self.automatic_selection,
                    decision=decision, stop_rva=stop, gates=gates,
                    worker_results=self.results.copy(), source=source, after_driver=result)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ins, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, target in ((0x347AD3, 0x3409D0), (0x347AEA, 0x3423E0), (0x83BEF5, 0x53E9E0), (0x83DD19, 0x839960)):
        assert (ins[site].mnemonic, ins[site].op_str) == ("call", hex(target))
    probe = ObservableOutputProbe(image)
    pairs = [probe.run_output(*case) for case in product(OUTPUTS, ("R8", "R10"), (False, True))]
    result = dict(sha256=digest, ranges=ranges,
                  support={hex(lo): hashlib.sha256(read_rva(image, lo, hi - lo)).hexdigest() for lo, hi in CODE},
                  fixtures=["original candidate collector on each intact source graph, then one preselected loop in a fresh replay",
                            "original filter, worker, branch repair and encoder",
                            "pointer to input or fill buffer in RCX, positive count in RDX, separate output word at R9",
                            "source graphs constructed and encoded independently of the filtered graphs"],
                  decisions=dict(Counter(pair["decision"] for pair in pairs)), pairs=pairs)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
