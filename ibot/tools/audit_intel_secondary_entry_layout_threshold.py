"""Trace complete native profiles across Intel's ten-block layout threshold."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.block_order import ExtTSPInputs, ext_tsp_inputs
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, solve_ext_tsp
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, NO_THREADS, RANGES as DEFAULT_RANGES, SUPPORT, TABLES
from .audit_intel_ext_tsp_inputs import RANGES as WRAPPER_RANGES
from .audit_intel_ext_tsp_layout import READ_ONLY, RANGES as SOLVER_RANGES
from .audit_intel_ext_tsp_score import CONSTANTS, OPTIONS
from .audit_intel_function_data_emission import SHIMS as EMISSION_SERVICES
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inline_profile_layout import INSTALL, RELEASE
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_layout_modes import DEFAULT_SMALL_THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_secondary_entry_blocks import INSERT_LABEL, KEY
from .audit_intel_secondary_entry_finalization import check_finalizer, check_normalizer
from .audit_intel_secondary_entry_layout import ProfileLayoutProbe, emit_and_check
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe, initialize_encoder
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import SUBTARGET, map_ranges


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, {
        **DEFAULT_RANGES, "select_precise_solver_below_threshold": (0x330390, 0x33043D),
        "ext_tsp_wrapper": WRAPPER_RANGES["ext_tsp_wrapper"], "measure_instruction_sizes": WRAPPER_RANGES["sum_instruction_sizes"],
        "solve_ext_tsp": SOLVER_RANGES["ext_tsp_solver"],
    })
    for site, operands in (
        (0x3306F7, hex(INSTALL)), (0x8165DE, "0x2c5c20"), (0x816994, hex(EXT_SOLVER)),
        (0x86AB8B, "0x86c0e0"), (0x86AB95, "0x86cda0"), (0x86AB9F, "0x86d080"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def arms_case(n):
    def arm(mov, count):
        return (mov + b"\xeb\x00") * (count - 1) + mov + b"\xc3"

    left = arm(bytes.fromhex("48 89 c8"), (n - 1) // 2)
    right = arm(bytes.fromhex("48 89 d0"), n // 2)
    right_start = 2 + len(left)
    body = bytes((0x75, len(left))) + left + right
    return f"two_arms_{n}", body, (2, right_start), (2, right_start)


class ThresholdProbe(ProfileLayoutProbe):
    heap_size, max_allocation_size = 0x50000, 0x20000

    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)
        map_ranges(self.machine, image, (*DEFAULT_RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        constants = (*READ_ONLY, *((address, address + length) for address, length in CONSTANTS))
        map_ranges(self.machine, image, (*constants, *((table, table + 8 * len(entries)) for table, entries in TABLES.items())),
                   UC_PROT_READ, reuse_pages=True)
        for table, entries in TABLES.items():
            self.put(table, f"{len(entries)}Q", *entries)
        for name, option in OPTIONS.items():
            if not any(start <= option.address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(option.address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            self.put(option.address, "I" if option.store == option.initializer else "d", getattr(DEFAULT_PARAMETERS, name))
        self.put(NO_THREADS, "B", 1)
        fill = EMISSION_SERVICES["zero"]
        self.machine.mem_write(fill, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=fill, end=fill)
        self.machine.hook_add(UC_HOOK_CODE, self.record_layout, begin=EXT_TSP, end=EXT_TSP)
        self.machine.hook_add(UC_HOOK_CODE, self.solver_vectors, begin=EXT_SOLVER, end=EXT_SOLVER)
        self.machine.hook_add(UC_HOOK_CODE, self.count_encoding, begin=0x2AA4AC, end=0x2AA4AC)

    def entries(self, start, body, offsets, preexisting, requested):
        owner, labels = super().entries(start, body, offsets, preexisting, requested)
        tree, = self.get(owner + 0x2E0, "Q")
        for offset in sorted(self.local_targets - labels.keys()):
            self.put(KEY, "I", offset)
            field = self.invoke(INSERT_LABEL, owner + 0x2E0, KEY)
            labels[offset] = self.reserve(0x28)
            self.put(field, "Q", labels[offset])
        assert self.read_tree(tree) == labels
        self.put(BC + 0x3B0, "Q", ENCODER)
        self.put(BC + 0x3D0, "Q", SUBTARGET)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        return owner, labels

    def count_encoding(self, vm, _address, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == ENCODER
        self.encoder_calls += 1

    def solver_vectors(self, vm, site, _size, _data):
        self.layout_calls.append(site)
        result = []
        for reg, width in ((x86.UC_X86_REG_RDX, 1), (x86.UC_X86_REG_R8, 1), (x86.UC_X86_REG_R9, 3)):
            base, count = self.get(vm.reg_read(reg), "2Q")
            if width == 1:
                result.append(self.get(base, f"{count}Q"))
            else:
                result.append(tuple(self.get(base + 24 * i, "3Q") for i in range(count)))
        assert ExtTSPInputs(*result) == self.expected_inputs

    def expected_layout(self, graph, state):
        self.encoder_calls = 0
        if len(graph.blocks) <= DEFAULT_SMALL_THRESHOLD:
            return super().expected_layout(graph, state)
        lengths = {"MOV64rr": 3, "JCC_1": 2, "JMP_1": 2, "RET64": 1}
        sizes = [sum(lengths[opcode] for opcode in row["code"]) for row in state["blocks"]]
        self.expected_inputs = ext_tsp_inputs(graph, sizes, state["block_counts"])
        indices = solve_ext_tsp(self.expected_inputs).order
        return tuple(graph.blocks[i].label for i in indices), [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]

    def build_graph(self, decoder, registers, disassembly, case, start, requested):
        _, body, _, _ = case
        self.local_targets = {i.operands[0].imm - start for i in disassembly.disasm(body, start) if i.group(capstone.CS_GRP_JUMP)}
        return super().build_graph(decoder, registers, disassembly, case, start, requested)


def compare(image):
    probe, decoder = ThresholdProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    encoder, fixups, padding = EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for n in (9, 10, 11, 12):
        case = arms_case(n)
        _, body, offsets, _ = case
        for start, requested, variant, infer in product(
            (NORMAL, FRAGMENT), ((), offsets), ("empty", "entries_and_edges", "high_entry", "unknown_misses"), (False, True),
        ):
            result = probe.run_profile(decoder, registers, disassembly, case, start, requested, variant, infer)
            check_finalizer(result, infer)
            check_normalizer(result, case, requested)
            state = result["normalized"]
            assert len(state["blocks"]) == n
            order, graph, alignments = probe.layout(state, requested)
            large = n > DEFAULT_SMALL_THRESHOLD
            assert probe.encoder_calls == (sum(len(row["code"]) for row in state["blocks"]) if large else 0)
            payload, branches, pad, positions, baseline = emit_and_check(
                probe, graph, order, alignments, body, requested, encoder, fixups, padding, disassembly)
            assert pad == 0
            if variant == "entries_and_edges" or (variant == "high_entry" and infer):
                assert order[1] == offsets[0 if variant == "high_entry" else 1]
            totals.update(layouts=1, precise_tsp=int(not large), ext_tsp=int(large), ext_tsp_size_encodings=probe.encoder_calls,
                          order_changed=int(order != tuple(row["start"] for row in state["blocks"])),
                          resolved_branches=len(branches), semantic_comparisons=len(baseline),
                          secondary_entry_comparisons=4 * len(requested))
            record = dict(blocks=n, source=body.hex(), profile=variant, infer_fall_throughs=infer, registered=requested,
                          solver="ExtTSP" if large else "Precise TSP", measured_instructions=probe.encoder_calls,
                          physical_order=order, source_to_output=positions, output_bytes=payload.hex(), branches=branches)
            if large:
                record["solver_inputs"] = probe.expected_inputs._asdict()
            digest.update(repr((start, record, baseline)).encode("ascii"))
            if start == NORMAL and n in (10, 11) and requested and (variant, infer) in (("entries_and_edges", False), ("high_entry", True)):
                witnesses.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["secondary-entry-layout.json", "default-block-order.json", "ext-tsp-pipeline.json"],
                  fixtures=["decoded x64 arms with direct transfers, local target labels seeded from disassembly",
                            "complete raw-profile routine and original per-function normalization, ordering and branch repair",
                            "default solver tuning and shared native x64 size encoder, synthetic BTF0 samples and single-fragment functions",
                            "native output encoding and branch displacement workers with mapped local symbols"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
