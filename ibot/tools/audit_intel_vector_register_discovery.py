"""Compare first-use register discovery with the original allocator and its emitted callers."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_saves import RegisterAccesses, discover_registers
from .audit_intel_allocated_read_callers import compare
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_sibling_loads import MODES
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_register_coloring import LIVE, pressure_source, tree_nodes
from .audit_intel_vector_register_saves import RegionSaveProbe
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_lowering_rounding import CLASSES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


DISCOVER, DISCOVERED, RESOLVED_CALLEE = 0x84B1E0, 0x344E8D, 0x84B2BB


def additional_definitions(probe, storage):
    head, count = probe.get(storage, "2Q")
    pending = [probe.get(head + 8, "Q")[0]]
    keys = []
    while pending:
        node = pending.pop()
        if node != head:
            left, _, right = probe.get(node, "3Q")
            pending.extend((left, right))
            keys.append(probe.get(node + 0x1C, "I")[0])
    assert len(keys) == len(set(keys)) == count
    return tuple(sorted(keys))


def ordinary_accesses(probe, node):
    primary, = probe.get(node + 0x110, "I")
    extra = additional_definitions(probe, node + 0x138)
    used, = probe.get(node + 0x160, "Q")
    indices = probe.read_vector(node + 0x1B8)
    slots = probe.operand_slots(node)
    assert used <= len(slots)
    reads = []
    for i, slot in enumerate(slots[:used]):
        value, = probe.get(slot, "Q")
        if probe.get(value, "B") == (0x1D,) and probe.get(value + 0x148, "B") == (0,):
            reads.append(indices[i])
    return primary, extra, tuple(reads)


class DiscoveryProbe(RegionSaveProbe):
    def operand_accesses(self, node):
        raw, = self.get(node + 0x114, "I")
        return raw, *ordinary_accesses(self, node)

    def __init__(self, vendor):
        super().__init__(vendor)
        self.integer_class = frozenset(r for descriptor, _, _, _, members in register_classes(vendor)
                                       if descriptor in CLASSES for r in members)
        for site in (DISCOVER, DISCOVERED, RESOLVED_CALLEE):
            self.machine.hook_add(UC_HOOK_CODE, self.discovery, begin=site, end=site)

    def prepare_caller_and_leaf(self, edges, incoming, entry_rva):
        result = super().prepare_caller_and_leaf(edges, incoming, entry_rva)
        self.helper_symbol = result[2]
        return result

    def discovery(self, machine, pc, size, data):
        if pc == RESOLVED_CALLEE:
            self.discovery_callees.append(machine.reg_read(reg.UC_X86_REG_RAX))
            return
        if pc == DISCOVERED:
            self.check_discovery()
            return
        state = self.discovery_state = machine.reg_read(reg.UC_X86_REG_RCX)
        assert not any(tree_nodes(self, state + off) for off in (0x10, 0x78, 0x88))
        lifted_functions = self.read_tree(self.get(self.get(state, "Q")[0], "Q")[0])
        lifted_blocks = self.read_tree(self.get(self.get(state + 8, "Q")[0], "Q")[0])
        summaries = {callee: RegisterAccesses(tuple(sorted(tree_nodes(self, n + 0x28))),
                                               tuple(sorted(tree_nodes(self, n + 0x38))))
                     for callee, n in tree_nodes(self, state + 0x20).items()}
        self.discovery_callees, self.expected_callees = [], []
        self.discovery_stats, rows = Counter(), []
        for _, lifted in sorted(lifted_blocks.items()):
            for node in self.read_vector(lifted + 0x10):
                mc, = self.get(node + 0x38, "Q")
                if not mc:
                    self.discovery_stats["markers"] += 1
                    continue
                opcode, _, _, operands = self.instruction(mc)
                if opcode == "CALL64pcrel32":
                    (_, expression), = operands
                    assert self.get(expression, "B") == (2,) and self.get(expression + 0x10, "Q") == (self.helper_symbol,)
                    target = lifted_functions[self.helper]
                    self.expected_callees.append(target)
                    if target in summaries:
                        rows.append(summaries[target])
                    self.discovery_stats["calls"] += 1
                    continue
                _, primary, extra, raw_reads = self.operand_accesses(node)
                reads = tuple(r for r in raw_reads if r)
                rows.append(RegisterAccesses(((primary,) if primary else ()) + extra, reads))
                self.discovery_stats.update(ordinary=1, implicit_outputs=len(extra), register_reads=len(reads))
        self.discovered = discover_registers(rows, self.integer_class)

    def check_discovery(self):
        state, model = self.discovery_state, self.discovered
        assert model.registers == tree_nodes(self, state + 0x10).keys()
        assert model.exempt_integers == tree_nodes(self, state + 0x78).keys()
        assert model.exempt_other == tree_nodes(self, state + 0x88).keys()
        assert self.discovery_callees == self.expected_callees

    def assignment_exemptions(self):
        return self.discovered.exempt_integers

    def discovery_report(self):
        return dict(**self.discovery_stats, register_ids=sorted(self.discovered.registers),
                    integer_exempt=[self.names[i] for i in sorted(self.discovered.exempt_integers)],
                    other_exempt=[self.names[i] for i in sorted(self.discovered.exempt_other)])


def program(base, pressure, prefix=(), bound="r10", scratch=("r11d", "r11b")):
    source = pressure_source(base, LIVE[:pressure])
    guard = "    testq %r8, %r8"
    assert source.count(guard + "\n    je .Lzero") == 1
    source = source.replace("movq %r14, %r10", f"movq %r14, %{bound}").replace("cmpq %r10, %rax", f"cmpq %{bound}, %rax")
    source = source.replace("%r11d", "%" + scratch[0]).replace("%r11b", "%" + scratch[1])
    return source.replace(guard, "\n".join([*("    " + i for i in prefix), guard]), 1)


def supply_callee_summary(p, state, definitions, reads):
    """Populate a summary using the original container operations while the caller is parked."""
    frame, stack = p.machine.context_save(), p.stack_pointer
    functions = p.read_tree(p.get(p.get(state, "Q")[0], "Q")[0])
    p.stack_pointer = p.reserve(0x4000) + 0x3C08
    try:
        key, returned = p.reserve(8), p.reserve(16)
        p.put(key, "Q", functions[p.helper])
        summary = p.call(0x3495F0, ((reg.UC_X86_REG_RCX, state + 0x20), (reg.UC_X86_REG_RDX, key)), count=50_000)
        for offset, names in ((0, definitions), (0x10, reads)):
            for name in names:
                p.put(key, "Q", p.register_ids[name])
                p.call(0x16D7B0, ((reg.UC_X86_REG_RCX, summary + offset), (reg.UC_X86_REG_RDX, returned),
                                  (reg.UC_X86_REG_R8, key)), count=50_000)
    finally:
        p.machine.context_restore(frame)
        p.stack_pointer = stack


def callee_controls(work, vendor, decoder, cs, tool):
    source = work / "read.S"
    source.write_text(program("rsi", 0))
    _, image, rvas, sizes = link(work, source=source, modes=MODES)
    c, h = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    results = []
    for definitions, reads in ((("RBP", "R13", "ZMM7"), ("R13", "R11")), (("R11",), ("RBP", "ZMM7"))):
        p = DiscoveryProbe(vendor)
        initialize_terminal_trap(p, vendor)
        p.run_linked(c, h, rvas, "count_reads", until=DISCOVER)
        state = p.machine.reg_read(reg.UC_X86_REG_RCX)
        supply_callee_summary(p, state, definitions, reads)
        p.machine.emu_start(DISCOVER, DISCOVERED, count=2_000_000)
        assert p.machine.reg_read(reg.UC_X86_REG_RIP) == DISCOVERED
        p.check_discovery()
        report = p.discovery_report()
        assert report["calls"] == 3
        assert ("RBP" in report["integer_exempt"]) == ("RBP" in definitions)
        assert ("R11" in report["integer_exempt"]) == ("R11" in definitions)
        assert ("ZMM7" in report["other_exempt"]) == ("ZMM7" in definitions)
        results.append(dict(definitions=definitions, reads=reads, **report))
    return results


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    decoder, emitter, writer = NativeX86Decoder(vendor), EmissionProbe(vendor), BranchFixupProbe(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    scenarios = (
        ("original", "rsi", 0, {}),
        ("read_rax", "rsi", 0, dict(prefix=("testq %rax, %rax",))),
        ("write_rax", "rsi", 0, dict(prefix=("movl $0, %eax",))),
        ("read_scratch_and_bound", "rsi", 0, dict(prefix=("testq %r10, %r11",))),
        ("read_stack_pointer", "rsi", 0, dict(prefix=("testq %rsp, %rsp",))),
        ("read_vector_inputs", "rsi", 0, dict(prefix=("vucomiss %xmm4, %xmm5",))),
        ("change_bound_and_scratch", "rsi", 0, dict(bound="r9", scratch=("ecx", "cl"))),
        ("all_registers_live", "rsi", 15, {}),
        ("alternate_base", "r13", 0, dict(prefix=("testq %rax, %rax",))),
    )
    variants, totals = {}, Counter()
    for name, base, pressure, options in scenarios:
        work = directory / name
        work.mkdir()
        differences = Counter()

        def check_counts(entry, alignment, count, returned, stored):
            stale_index = name in {"read_rax", "alternate_base"} and count > 8 and count % 8 == 0
            expected = 0 if stale_index else count
            assert (returned, stored) == (expected, expected), (name, entry, alignment, count, returned, stored)
            if returned != count:
                differences[(entry, count, returned, stored)] += 1

        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool, probe_class=DiscoveryProbe,
                         instruction_limit=16_000_000, source_text=program(base, pressure, **options), packed_count_check=check_counts,
                         extra_evidence=lambda p: {"discovery": p.discovery_report()})
        result["scalar_count_differences"] = [dict(entry=e, count=c, returned=r, stored=s, alignments=n)
                                              for (e, c, r, s), n in sorted(differences.items())]
        variants[name] = result
        report = result["discovery"]
        totals.update(register_records=len(report["register_ids"]), integer_exempt=len(report["integer_exempt"]),
                      other_exempt=len(report["other_exempt"]), ordinary=report["ordinary"], calls=report["calls"],
                      placements=len(result["outputs"]), matched_bytes=sum(o["bytes"] for o in result["outputs"]),
                      hardware_calls=result["hardware_calls"], saved_registers=len(result["saved"]),
                      differing_hardware_calls=sum(differences.values()))
    base = variants["original"]
    assert variants["write_rax"]["saved"] == base["saved"]
    assert set(variants["read_rax"]["saved"]) == set(base["saved"]) | {"RAX"} and "RAX" not in base["saved"]
    for name, removed in (("read_rax", {"RAX"}), ("read_scratch_and_bound", {"R11", "R10"}),
                          ("read_stack_pointer", {"RSP"})):
        assert set(variants[name]["discovery"]["integer_exempt"]) == set(base["discovery"]["integer_exempt"]) - removed
    assert set(variants["read_vector_inputs"]["discovery"]["other_exempt"]) == set(base["discovery"]["other_exempt"]) - {"ZMM4", "ZMM5"}
    assert len({v["source_pe_sha256"] for v in variants.values()}) == len(variants)
    controls = directory / "callee-summaries"
    controls.mkdir()
    return dict(sha256=REFERENCE_SHA256, linked_pes=len(variants), totals=dict(totals), variants=variants,
                supplied_callee_controls=callee_controls(controls, vendor, decoder, cs, tool))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
