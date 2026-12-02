"""Run both CFG cleanups and the full Intel inliner on one profiled module in dispatcher order."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, X86_NOPS
from ibot.reference.inline_module import DirectTarget, dispatch_decoded_inlining
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.x86_shortening import ANNOTATION_MARKER, IMMEDIATE, Instruction
from .audit_intel_early_cfg import NORMALIZE, REMOVE_NOPS, NativeEarlyCFG
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_early_cfg import COUNTS, LAYOUTS, NAMES
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_pass_multiblock import ADDRESSES, InlineMultiblockPassProbe
from .audit_intel_inline_pipeline import ADD, METADATA, MOV, NOOP, RET, TAGS, WIDTHS
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import CALL_PROFILE_NAME, COUNT_NAME
from .audit_intel_pass_dispatch import observe as observe_dispatch
from .audit_intel_pass_gates import OPTIONS
from .audit_intel_pass_sequence import FIXUP, RANGES, SequenceProbe, observe
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, map_ranges


REMOVE, EARLY, INLINE, LATE = 0x1763A4, 0x176611, 0x1768D8, 0x176E83
STAGES = {REMOVE: "remove NOPs", EARLY: "early CFG", INLINE: "inliner", LATE: "late CFG"}
SYMBOLS = {address: DirectTarget(address) for address in ADDRESSES}


class Case(NamedTuple):
    layout: tuple = LAYOUTS[0]
    counts: tuple = COUNTS[0]
    padding: str = "nops"
    nested: bool = False
    leaf_add: bool = True
    top_down: bool = False
    cascade: bool = True


def descriptor(row):
    return InlineInstruction(WIDTHS[row.opcode], returns=row.opcode == "RET64", calls=row.opcode == "CALL64pcrel32",
                             accesses_stack_pointer=row.opcode == "CALL64pcrel32")


class ModuleProbe(NativeEarlyCFG, InlineMultiblockPassProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_early_cfg(image)
        map_ranges(self.machine, image, ((0x3328C0, 0x3328C8),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def prepare(self, case):
        _, self.result = self.initialize_inliner(NAMES, case.cascade)
        self.mc_context, self.new_labels = EMIT_CONTEXT, []
        arena = self.reserve(0x4000)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", arena, arena + 0x4000)
        self.register_function_tree(ADDRESSES)
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2))
        self.symbol_addresses = dict(zip(symbols, ADDRESSES, strict=True))
        self.annotation_values = {}
        self.put(TOP_DOWN, "B", int(case.top_down))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x1000)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x1000, buffer)

        groups = []
        for owner, symbol, size, count in zip(self.functions, symbols, (len(case.layout), 1, 1), (100, 40, 11), strict=True):
            labels = (symbol, *(self.reserve(0x28) for _ in range(size - 1)))
            blocks = self.setup_function(owner, labels, count, 1.0)
            groups.append(blocks)
            self.put(owner + 0xF8, "B", 1)
            tree = self.reserve(0x40)
            put_address_tree(self, tree, ())
            self.put(owner + 0x3A8, "Q", tree)
            for block in blocks:
                self.put(block + 0xC1, "B", 1)
        self.block_ids = {ptr: (f, i) for f, group in enumerate(groups) for i, ptr in enumerate(group)}
        root = groups[0]
        layout, = self.get(self.functions[0] + 0x410, "Q")
        self.put(layout, f"{len(root)}Q", *(root[i] for i in case.layout))
        for position, i in enumerate(case.layout):
            self.put(root[i] + 0xA4, "I", position)
        self.put(root[1] + 0xB0, "B", int(case.padding == "anchor"))
        self.put(self.functions[0] + 0xFE, "B", int(case.padding == "preserve"))
        padding = ((ADD,) if case.padding == "add" else ()) + (NOOP,) * 3
        root_code = [(MOV,), padding, *((self.make_call(site, symbols),) for site in (22, 4, 15))]
        root_code.extend((ADD,) for _ in root[5:])
        root_code[case.layout[-1]] += (RET,)
        helper = (NOOP, ADD) + ((self.make_call(4, symbols),) if case.nested else ()) + (RET,)
        leaf = (NOOP,) + ((ADD,) if case.leaf_add else ()) + (RET,)
        for blocks, code, counts in zip(groups, (root_code, (helper,), (leaf,)), (case.counts, (40,), (11,)), strict=True):
            for block, rows, weight in zip(blocks, code, counts, strict=True):
                self.put(block + 0x98, "Q", weight)
                self.write_block_code(block, rows, 0)
        for source, dest in zip(case.layout, case.layout[1:]):
            self.add_edge(root[source], root[dest], case.counts[source], 2 + source)
        self.counters, self.nop_options = self.reserve(0x30), self.reserve(0x10)
        self.put(self.nop_options + 8, "Q", self.counters)
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None

    def run_stage(self, site):
        if site == INLINE:
            self.put(self.result, "Q", 1)
            value = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, self.result),
                                     (UC_X86_REG_R8, self.context)), count=2_000_000)
            assert value == self.result and self.get(self.result, "Q") == (0,) and not self.locked
            return
        for owner in self.functions:
            if site == REMOVE:
                if self.call(0x3328C0, ((UC_X86_REG_RDX, owner),)) & 0xFF:
                    continue
                worker, state = REMOVE_NOPS, self.nop_options
            else:
                assert site in (EARLY, LATE)
                worker, state = NORMALIZE, self.counters
            self.call(worker, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, owner)), count=400_000)

    def decode_row(self, row):
        operands, after_marker = [], False
        for kind, value in row.operands:
            if kind == SYMBOL:
                assert self.get(value, "B") == (2,)
                symbol, = self.get(value + 0x10, "Q")
                value = self.symbol_addresses[symbol]
            elif kind == ANNOTATION_MARKER:
                after_marker = True
            elif after_marker:
                assert kind == IMMEDIATE
                tag, owner = value >> 56, value & ((1 << 56) - 1)
                if tag == TAGS[COUNT_NAME]:
                    data = self.get(owner + 8, "Q")
                else:
                    assert tag == TAGS[CALL_PROFILE_NAME]
                    rows, length = self.get(owner + 8, "QI")
                    data = tuple(self.get(rows + 32 * i, "4Q") for i in range(length))
                # Give equal annotation contents the same ID, independent of storage address.
                annotation_id = self.annotation_values.setdefault((tag, data), len(self.annotation_values) + 1)
                value = (tag << 56) | annotation_id
            operands.append((kind, value))
        return Instruction(row.opcode, row.flags, row.location, tuple(operands))

    def snapshot(self):
        functions = {}
        for address, owner in zip(ADDRESSES, self.functions, strict=True):
            owned, layout = (self.pointer_vector(owner + offset) for offset in (0x3E0, 0x410))
            fragment, = self.pointer_vector(owner + 0x400)
            assert self.get(fragment + 0x10, "I") == (len(layout),)
            blocks, anchors = [], set()
            for ordinal, ptr in enumerate(owned):
                _, label = self.block_ids[ptr]
                assert self.get(ptr + 0xA0, "2I") == (ordinal, layout.index(ptr))
                target_list = self.pointer_vector(ptr + 0x28)
                profile, length = self.get(ptr + 0x38, "QI")
                assert length == len(target_list)
                edges = []
                for i, target in enumerate(target_list):
                    assert ptr in self.pointer_vector(target + 0x18)
                    edges.append(Edge(self.block_ids[target][1], EdgeKind.FALLTHROUGH, *self.get(profile + 16 * i, "2Q")))
                preds = self.pointer_vector(ptr + 0x18)
                assert set(preds) == {b for b in owned if ptr in self.pointer_vector(b + 0x28)}
                if self.get(ptr + 0xB0, "B")[0]:
                    anchors.add(label)
                rows = tuple(self.decode_row(row) for row in self.read_block_code(ptr))
                blocks.append(DecodedBlock(label, rows, self.get(ptr + 0x98, "Q")[0], tuple(edges)))
            functions[address] = DecodedFunction(0, tuple(blocks), tuple(self.block_ids[b][1] for b in layout),
                                                self.get(owner + 0x1A8, "Q")[0], frozenset(anchors),
                                                bool(self.get(owner + 0xFE, "B")[0]))
        return functions


class ModuleDispatcher(SequenceProbe):
    def run_pass(self, machine, address, size, data):
        super().run_pass(machine, address, size, data)
        _, site = self.timeline[-1]
        if site in STAGES:
            self.module.run_stage(site)
            self.snapshots[site] = self.module.snapshot()
        if site == FIXUP and self.late_setting is not None:
            option, = self.get(OPTIONS + self.slots["DoNormalizeCFG"], "Q")
            self.put(option + 0x30, "I", self.late_setting)


def configurations():
    for layout, counts, padding, nested, leaf, top, cascade in product(
        LAYOUTS, COUNTS, ("nops", "add", "anchor", "preserve"), (False, True), (False, True), (False, True), (False, True),
    ):
        yield Case(layout, counts, padding, nested, leaf, top, cascade), {}, None
    for layout, nested, leaf in product(LAYOUTS, (False, True), (False, True)):
        case = Case(layout, COUNTS[0], "nops", nested, leaf)
        for settings, late in (({"DoRemoveNops": 0}, None), ({"DoInline": 0}, None), ({"DoNormalizeCFG": 0}, None),
                               ({"DoNormalizeCFG": 0}, 1), ({}, 0)):
            yield case, settings, late


def compare_case(dispatcher, case, settings, late_setting):
    module = dispatcher.module
    module.prepare(case)
    source = module.snapshot()
    dispatcher.snapshots, dispatcher.late_setting = {}, late_setting
    options = {slot: settings.get(name, DEFAULT_SETTINGS[name]) for name, slot in dispatcher.slots.items()}
    timeline, errors, _ = dispatcher.dispatch(options, (), 0, False)
    assert not errors
    values, observed = dict(settings), {}

    def visit(site, functions):
        if site.call_rva in STAGES:
            assert functions == dispatcher.snapshots[site.call_rva], (case, site, functions, dispatcher.snapshots[site.call_rva])
            observed[site.call_rva] = functions
        if site.call_rva == FIXUP and late_setting is not None:
            values["DoNormalizeCFG"] = late_setting

    run = dispatch_decoded_inlining(source, SYMBOLS, descriptor, values, top_down=case.top_down, cascade=case.cascade,
                                    on_pass=visit)
    assert [s.call_rva for s in run.dispatch.calls] == [v for kind, v in timeline if kind == "run"]
    assert list(observed) == list(dispatcher.snapshots) and run.functions == module.snapshot()
    if run.inlining is not None:
        inline = run.inlining
        assert inline.order == tuple(ADDRESSES[i] for i in module.function_order), (case, inline.order, module.function_order)
        assert inline.heap_pops == tuple((ADDRESSES[i], b) for i, b in module.pops), (case, inline.heap_pops, module.pops)
        actual = [(ADDRESSES[i], b, loc, ADDRESSES[j]) for (i, b), loc, j in module.clones]
        assert actual == [s[:4] for s in inline.clones], (case, actual, inline.clones)
        counts = [METADATA[s.location] for s in inline.clones]
        stats = (sum(s.charged_count for s in inline.clones), sum(c if c is not None else sum(p) for c, p in counts),
                 len(inline.clones), len({s.caller for s in inline.clones}), sum(s.size_change for s in inline.clones) & UNKNOWN_COUNT)
        assert stats == module.stats, (case, stats, module.stats)
    return source, observed, run


def prepare_dispatcher(dll, *, dispatcher_type=ModuleDispatcher, module_type=ModuleProbe):
    dispatch = observe_dispatch(dll)
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, defaults = observe(dll, image, dispatch)
    dispatcher = dispatcher_type(image, sites, RANGES.values())
    dispatcher.module = module_type(image)
    dispatcher.slots = {row["name"].removeprefix("Settings::"): slot for slot, row in defaults.items()}
    return dispatch["sha256"], dispatcher


# The original receipt records these quality-one fixtures without a quality field.
def recorded_function(f):
    result = asdict(f)
    assert result.pop("profile_quality") == 1.0
    result["anchors"] = sorted(f.anchors)
    return result


def audit(dll):
    sha, dispatcher = prepare_dispatcher(dll)
    module = dispatcher.module
    nops = {module.opcode_name(i): i for i in range(OPCODE_COUNT) if module.call(0x308C50, ((UC_X86_REG_RCX, i),)) & 0xFF}
    assert set(nops) == X86_NOPS
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for case, settings, late_setting in configurations():
        source, stages, run = compare_case(dispatcher, case, settings, late_setting)
        clones = run.inlining.clones if run.inlining else ()
        previous = source
        for site, snapshot in stages.items():
            root = ADDRESSES[0]
            if site in (EARLY, LATE):
                totals[STAGES[site] + " blocks removed"] += len(previous[root].blocks) - len(snapshot[root].blocks)
            previous = snapshot
        totals.update(modules=1, dispatched_calls=len(run.dispatch.calls), compared_stages=len(stages), clones=len(clones),
                      function_visits=len(module.function_order), heap_pops=len(module.pops))
        output = [[site, [recorded_function(f) for f in functions.values()]] for site, functions in stages.items()]
        digest.update(json.dumps((case, settings, late_setting, output, clones, module.stats), separators=(",", ":")).encode() + b"\n")
        if (not settings and late_setting is None and case.counts == COUNTS[0] and case.cascade and
            ((case.layout == LAYOUTS[0] and case.padding in ("nops", "add") and not case.nested and case.leaf_add and not case.top_down)
             or (case.layout == LAYOUTS[1] and case.padding == "nops" and case.nested and not case.leaf_add))):
            witnesses.append(dict(case=case._asdict(), function_order=module.function_order, clone_order=module.clones,
                                  caller_layouts={STAGES[s]: fs[root].layout for s, fs in stages.items()},
                                  callee_entry_counts=[f.count for f in run.functions.values()][1:],
                                  charged_count=module.stats[0], annotated_count=module.stats[1]))
    assert len(witnesses) == 4 and totals["late CFG blocks removed"] > 0
    return dict(sha256=sha, native_workers=dict(remove=REMOVE_NOPS, normalize=NORMALIZE, inliner=PASS),
                fixtures=["separate dispatcher and module VMs, success callbacks for the other pass bodies",
                          "three decoded functions with resolved symbols, instruction annotations and branch profiles",
                          "ordinary direct calls to single-block returning helpers, physical fallthrough in the caller"],
                opcodes_classified=OPCODE_COUNT, nop_opcodes=nops, comparison=dict(totals),
                state_sha256=digest.hexdigest(), witnesses=witnesses)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
