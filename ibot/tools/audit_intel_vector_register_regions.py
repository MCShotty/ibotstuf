"""Reproduce allocator block order, statement positions and the selected preservation ranges."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_regions import number_register_blocks, preservation_regions, register_block_visits
from .audit_intel_allocated_read_callers import compare
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_sibling_loads import MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_register_coloring import tree_nodes, vector_bounds
from .audit_intel_vector_register_discovery import DiscoveryProbe, program
from .audit_intel_vector_register_saves import ordinary_block_rows
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_lift_order import BUILDER, REGISTER_COUNT, reference as binary_walk
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


PLAN, LIVENESS, ORDER, QUEUE_VISIT = 0x344B00, 0x84E110, 0x82B0D0, 0x82BBC7
NUMBER, NUMBERED, SELECT_REGIONS, REGIONS_READY = 0x84C480, 0x84E15F, 0x344E99, 0x345242


def queue_visit(probe, machine, labels):
    block = machine.reg_read(reg.UC_X86_REG_R9)
    pending = machine.reg_read(reg.UC_X86_REG_RCX)
    return labels[block], probe.get(pending + 0x30, "Q") == (0,)


def range_vector(probe, header):
    return tuple(probe.get(i, "2Q") for i in vector_bounds(probe, header, 16))


class PositionProbe(DiscoveryProbe):
    def __init__(self, vendor):
        super().__init__(vendor)
        for site in (PLAN, LIVENESS, QUEUE_VISIT, NUMBER, NUMBERED):
            self.machine.hook_add(UC_HOOK_CODE, self.numbering, begin=site, end=site)

    def run_linked(self, caller, helper, rvas, mode, **options):
        head, = (i for i, rows in enumerate(caller.blocks)
                 if i in caller.predecessors[i] and not any(r.instruction.opcode == "CALL64pcrel32" for r in rows))
        self.source_member, = (b for b in caller.predecessors[head] if b != head)
        return super().run_linked(caller, helper, rvas, mode, **options)

    def numbering(self, machine, pc, size, data):
        r = machine.reg_read
        if pc == PLAN:
            self.region_plan = r(reg.UC_X86_REG_RDX)
        elif pc == LIVENESS:
            blocks = self.pointer_vector(self.function + 0x410)
            self.labels = {p: i for i, p in enumerate(blocks)}
            def ids(pointers):
                return tuple(self.labels[p] for p in pointers)
            owner_order = ids(self.pointer_vector(self.function + 0x3E0))
            assert self.get(self.function + 0xF0, "I") == (0,)
            self.edges = tuple(ids(self.pointer_vector(p + 0x28)) for p in blocks)
            exceptional = tuple(ids(self.pointer_vector(p + 0x58)) for p in blocks)
            priorities = tuple(self.get(p + 0x80, "I")[0] for p in blocks)
            walk = binary_walk(self.edges, owner_order, (), priorities, exceptional)
            self.visits = register_block_visits(self.edges, walk, {owner_order[0]})
            self.native_visits = []
            self.order = tuple(b for b, ready in self.visits if ready)
            abstract, = self.get(r(reg.UC_X86_REG_RCX) + 8, "Q")
            lifted = self.read_tree(self.get(abstract, "Q")[0])
            self.lifted = {self.labels[b]: v for b, v in lifted.items()}
            self.statements = {b: self.read_vector(v + 0x10) for b, v in self.lifted.items()}
            self.bounds = number_register_blocks(self.order, {b: len(s) for b, s in self.statements.items()})
            self.scalar_setup, self.vector_setup = self.edges[self.source_member]
            packed, = self.edges[self.vector_setup]
            self.join, = (b for b in self.edges[packed] if b != packed)
            assert ids(self.get(self.region_plan + 0x30, "3Q")) == (self.vector_setup, self.scalar_setup, self.join)
            assert ids(self.pointer_vector(self.region_plan + 0x58)) == (self.source_member,)
            self.native_block_set = r(reg.UC_X86_REG_RCX) + 0x68
        elif pc == QUEUE_VISIT:
            self.native_visits.append(queue_visit(self, machine, self.labels))
        elif pc == NUMBER:
            assert tuple(self.native_visits) == self.visits
            assert tuple(self.labels[b] for b in self.read_vector(r(reg.UC_X86_REG_RDX))) == self.order
        else:
            assert tree_nodes(self, self.native_block_set).keys() == set(self.lifted.values())
            for b, (start, end) in self.bounds.items():
                assert self.get(self.lifted[b] + 0x138, "2Q") == (start, end)
                for i, node in enumerate(self.statements[b]):
                    pos = start + 8 * i
                    assert self.get(node + 0x1A8, "2Q") == (pos, pos + 8)

    def operand_indices(self, node):
        return self.read_vector(node + 0x1B8)

    def selected_ranges(self, members):
        reads = [self.operand_indices(n) if self.get(n + 0x60, "B") == (0,) else ()
                 for n in self.statements[members[0]]]
        return preservation_regions(self.bounds, self.edges, self.vector_setup, self.join, self.scalar_setup, members, reads)

    def region_inputs(self, vector):
        regions = self.selected_ranges((self.source_member,))
        assert regions == range_vector(self, vector)
        rows = [row for label, block in self.lifted.items()
                for row in ordinary_block_rows(self, block, self.bounds[label][0])]
        return regions, rows

    def position_report(self):
        return dict(order=self.order, waiting_visits=sum(not ready for _, ready in self.visits),
                    bounds=[self.bounds[b] for b in range(len(self.bounds))],
                    statements=sum(map(len, self.statements.values())), regions=self.regions,
                    selected_instructions=len(self.traced_positions))


def order_controls(vendor):
    probe = DiscoveryProbe(vendor)
    labels, native = {}, []
    def visit(machine, pc, size, data):
        native.append(queue_visit(probe, machine, labels))
    probe.machine.hook_add(UC_HOOK_CODE, visit, begin=QUEUE_VISIT, end=QUEUE_VISIT)
    totals, witnesses, hashed = Counter(), [], hashlib.sha256()

    def compare_order(edges, order, extra, priorities, exceptions, *, witness=False):
        labels.clear()
        native.clear()
        probe.heap_cursor, probe.allocations = probe.heap_base, {}
        parents = tuple(tuple(b for b, targets in enumerate(edges) for x in targets if x == i) for i in range(len(edges)))
        function, blocks = probe.prepare_graph(edges, parents, order, extra)
        labels.update((b, i) for i, b in enumerate(blocks))
        ctx, registers, output, abstract = (probe.reserve(n) for n in (0x480, 0x20, 0x50, 0x198))
        probe.put(ctx + 0x3E8, "2Q", BUILDER, registers)
        probe.put(registers + 8, "I", REGISTER_COUNT)
        probe.put(function + 0xA0, "Q", ctx)
        probe.put(abstract + 0x190, "Q", function)
        for block, priority, targets in zip(blocks, priorities, exceptions, strict=True):
            probe.put(block + 0x80, "I", priority)
            array = probe.reserve(max(8, len(targets) * 8))
            probe.put(block + 0x58, "QII", array, len(targets), len(targets))
            probe.put(array, f"{len(targets)}Q", *(blocks[i] for i in targets))
        walk = binary_walk(edges, order, extra, priorities, exceptions)
        visits = register_block_visits(edges, walk, {order[0], *extra} if order else set())
        probe.call(ORDER, ((reg.UC_X86_REG_RCX, abstract), (reg.UC_X86_REG_RDX, output)), count=1_000_000)
        actual = tuple(labels[b] for b in probe.read_vector(output))
        assert visits == tuple(native) and tuple(b for b, ready in visits if ready) == actual
        totals.update(graphs=1, visits=len(visits), waits=len(visits) - len(actual), numbered_blocks=len(actual))
        row = dict(edges=edges, layout=order, alternate=extra, priorities=priorities, exceptional=exceptions, visits=visits, result=actual)
        hashed.update(json.dumps(row, separators=(",", ":")).encode() + b"\n")
        if witness:
            witnesses.append(row)

    for mask in range(1 << 9):
        edges = tuple(tuple(t for t in range(3) if mask & (1 << (3 * b + t))) for b in range(3))
        compare_order(edges, (0, 1, 2), (), (0, 0, 0), ((), (), ()))
        compare_order(edges, (2, 1, 0), (1,), (0, 1, 2), ((), (), ()))
        compare_order(tuple(e[::-1] for e in edges), (0, 1, 2), (1, 2), (2, 1, 0), ((), (), ()))
    for edges, extra, exceptions in (
        (((1, 1, 2), (1, 3), (3,), ()), (), ((),) * 4),
        (((1,), (), (3,), ()), (), ((2,), (), (), ())),
        (((1,), (2,), (), (1,)), (), ((),) * 4),
        (((1, 2, 3, 4, 5, 6, 7, 8, 9), *((10,),) * 9, ()), (), ((),) * 11),
    ):
        order = tuple(range(len(edges)))
        compare_order(edges, order, extra, order, exceptions, witness=True)
    return dict(**totals, sha256=hashed.hexdigest(), witnesses=witnesses)


def member_controls(vendor, work, decoder, cs, tool):
    _, image, rvas, sizes = link(work, source=SOURCE, modes=MODES)
    c, h = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    p = PositionProbe(vendor)
    initialize_terminal_trap(p, vendor)
    p.run_linked(c, h, rvas, "count_reads", until=SELECT_REGIONS)
    machine = p.machine
    frame = machine.context_save()
    rbp = machine.reg_read(reg.UC_X86_REG_RBP)
    blocks = p.pointer_vector(p.function + 0x410)
    packed, = p.edges[p.vector_setup]
    cases = ((p.source_member,), (p.vector_setup,), (packed,), (p.join,),
             (p.scalar_setup,), (p.vector_setup, packed), (packed, p.scalar_setup, p.scalar_setup))
    buffer = p.reserve(8 * max(map(len, cases)))
    results = []
    for members in cases:
        machine.context_restore(frame)
        p.put(buffer, f"{len(members)}Q", *(blocks[i] for i in members))
        p.put(p.region_plan + 0x58, "QII", buffer, len(members), len(members))
        expected = p.selected_ranges(members)
        machine.emu_start(SELECT_REGIONS, REGIONS_READY, count=500_000)
        assert machine.reg_read(reg.UC_X86_REG_RIP) == REGIONS_READY and range_vector(p, rbp + 0x38) == expected
        results.append(dict(members=members, regions=expected))
    assert len({r["regions"] for r in results}) >= 5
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
    orders = order_controls(vendor)
    control_work = directory / "regions"
    control_work.mkdir()
    controls = member_controls(vendor, control_work, decoder, cs, tool)
    variants, totals = [], Counter()
    for base, pressure in [("rsi", n) for n in (0, 4, 8, 12, 15)] + [("r13", 0)]:
        work = directory / f"{base}-{pressure}"
        work.mkdir()
        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool, probe_class=PositionProbe,
                         instruction_limit=16_000_000, source_text=program(base, pressure),
                         extra_evidence=lambda p: {"positions": p.position_report()})
        detail = result["positions"]
        variants.append(result)
        totals.update(blocks=len(detail["order"]), statements=detail["statements"], regions=len(detail["regions"]),
                      saved_registers=len(result["saved"]), hardware_calls=result["hardware_calls"],
                      matched_bytes=sum(o["bytes"] for o in result["outputs"]), placements=len(result["outputs"]))
    return dict(sha256=REFERENCE_SHA256, order_controls=orders, region_controls=controls, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
