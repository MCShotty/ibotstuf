"""Replay the Intel non-temporal store dispatcher with native loop discovery and rewriting."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.control_flow import UNKNOWN_COUNT, Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.ntstore import NTSTORE_COUNT_THRESHOLD, select_ntstore_loops
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.x86_shortening import Instruction
from . import audit_intel_loop_analysis as loops
from .audit_intel_config_exports import SWITCH_TABLE
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL, TEMP_LABEL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE, Row
from .audit_intel_inline_multiblock import MAKE_LABEL
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_ntstore import LOOP, THRESHOLD_RVA, RANGES as LOOP_WORKER_RANGES, control_rows
from .audit_intel_ntstore_loop import NtStoreLoopProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_prefetch import DATA as SCHEDULER_DATA, NO_THREADS, RANGES as SCHEDULER_RANGES
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_split_scheduler import BATCHES
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, map_ranges


DISPATCH, NEXT_PASS = 0x176447, 0x1764E5
PASS, CALLBACK, CHILD = 0x3378B0, 0x337EA0, 0x337DC0
PASS_TABLE, CALLABLE_TABLE, SUMMARY_TABLE = 0x1EC7A88, 0x1B6E6B0, 0x1753D98
DISCOVERED, GUARD, SCHEDULED = 0x337EC5, 0x33778E, 0x3379CC
SETTING, SETTING_SLOT, PRINT = "DoNtStoreOptimizer", 0x230, 0x2253C90
FORMAT, PREFIX = 0x1FAB180, b"IBOT-INFO: AngelFireNtStoreOptimizer"
TABLES = {PASS_TABLE: 5, CALLABLE_TABLE: 6, SUMMARY_TABLE: 2}
RANGES = {
    "dispatch_and_destroy_ntstore_pass": (DISPATCH, NEXT_PASS),
    "construct_named_setting": (0x65E29, 0x65E90),
    "copy_integer_setting_default": (0x78136, 0x7813B),
    "read_setting_key": (0x62AE2, 0x62AF9),
    "named_setting_switch_target": (0x203584, 0x20359A),
    "pass_name": (0x17A390, 0x17A398),
    "destroy_ntstore_pass": (0x17A280, 0x17A316),
    "copy_function_callback": (0x337E80, 0x337E96),
    "select_external_predecessor_and_read_first_outgoing_count": (0x33768A, 0x3376E1),
    **{name: LOOP_WORKER_RANGES[name] for name in (
        "initialize_ntstore_count_option", "run_ntstore_pass", "visit_function_loops", "visit_nested_loops",
    )},
    **{name: SCHEDULER_RANGES[name] for name in (
        "calculate_and_dispatch_function_batches", "run_function_range", "release_event_name",
        "destroy_scheduler_callable", "append_prefetch_summary",
    )},
}
DATA = (*SCHEDULER_DATA, *loops.DATA, (0x1B6E6F0, 0x1B6E700), (0x1F0EE88, 0x1F0EEC9), (FORMAT, FORMAT + 22))
SHAPES = {
    "linear": (((1,), (2,), ()), (1,)),
    "detached_loop": (((1,), (1, 2), (), (3,)), (1, 3)),
    "two_block_loop": (((1,), (2,), (1, 3), ()), (1, 2)),
    "siblings": (((1,), (1, 2), (3,), (3, 4), ()), (1, 3)),
    "nested_siblings": (((1,), (2,), (3,), (3, 4), (5,), (5, 6), (1, 7), ()), (1, 3, 5)),
    "multiple_predecessors": (((2, 1), (3,), (3,), (3, 4), ()), (3,)),
    "predecessor_side_exit": (((2, 1), (1, 2), ()), (1,)),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, PASS_TABLE) == ".?AVAngelFireNtStoreOptimizer@bolt@llvm@@"
    for table, slot, target in ((PASS_TABLE, 8, 0x17A280), (PASS_TABLE, 0x20, PASS),
                                (CALLABLE_TABLE, 8, 0x337E80), (CALLABLE_TABLE, 0x10, CALLBACK),
                                (CALLABLE_TABLE, 0x20, 0x28D1D0), (SUMMARY_TABLE, 8, 0x28FE70)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + target
    for site, operand, target in ((DISPATCH, 1, OPTIONS_GLOBAL), (0x17647B, 1, PASS_TABLE),
                                  (0x3378D6, 1, BATCHES), (0x320915, 0, NO_THREADS), (0x210007, 0, THRESHOLD_RVA)):
        assert rip_target(instructions[site], operand) == target
    for site, mnemonic, operands in (
        (0x65E30, "mov", "dword ptr [rbp + 0x137c], 0"), (0x78138, "mov", "dword ptr [rcx + 0x30], eax"),
        (0x17644E, "mov", "rcx, qword ptr [rax + 0x230]"), (0x176455, "cmp", "dword ptr [rcx + 0x30], 0"),
        (0x176459, "je", "0x1764e5"), (0x1764B5, "call", "0x3378b0"),
        (0x203584, "mov", "rcx, qword ptr [r15 + 0x230]"), (0x203592, "call", "qword ptr [rax + 8]"),
        (0x210007, "mov", "dword ptr [rip + 0x1f4b86f], 0x186a0"),
        (0x3379C7, "call", "0x3208d0"), (0x320CD3, "call", "0x320f50"),
        (0x337EC0, "call", "0x299ae0"), (0x337ECF, "mov", "qword ptr [rbx + 0x20], rax"),
        (0x337F39, "call", "0x3372b0"), (0x337F8D, "call", "0x337dc0"),
        (0x337E09, "call", "0x3372b0"), (0x337E59, "call", "0x337dc0"),
        (0x3376A3, "cmovne", "r15, qword ptr [rcx]"), (0x3376C1, "mov", "rdx, qword ptr [r15 + 0x28]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    key = rip_target(instructions[0x65E48], 1)
    assert key == rip_target(instructions[0x62AE2], 1)
    assert image.get_string_at_rva(key) == f"Settings::{SETTING}".encode()
    setting_index = (SETTING_SLOT - 0x80) // 8
    assert instructions[0x62AEF].operands[1].imm == setting_index
    offset, = struct.unpack("<i", read_rva(image, SWITCH_TABLE + 4 * setting_index, 4))
    assert SWITCH_TABLE + offset == 0x203584
    assert image.get_string_at_rva(rip_target(instructions[0x17A390], 1)) == b"angel-fire-ntstore-optimizer"
    assert image.get_string_at_rva(FORMAT) == b" modified %zu funcs.\n"
    assert image.get_string_at_rva(0x1F0EE88) == PREFIX
    return dict(ranges=ranges, pass_table=PASS_TABLE, callback_table=CALLABLE_TABLE,
                gate=dict(setting=f"Settings::{SETTING}", value_bits=32, default=DEFAULT_SETTINGS[SETTING],
                          setting_offset=SETTING_SLOT, value_offset=0x30, fallthrough_pass=PASS, skip=NEXT_PASS,
                          setting_index=setting_index, named_setter_switch_target=SWITCH_TABLE + offset),
                related_audits=["application-dispatch.json", "config-exports.json", "loop-analysis.json", "ntstore-loop.json"],
                fixtures=["decoded CFGs and raw block, edge and function profiles", "serial scheduler logging and diagnostics",
                          "assembler labels, allocation, copy, fill and uncontended lock services"])


@dataclass(frozen=True, slots=True)
class Fixture:
    address: int
    function: DecodedFunction
    edge_insertion_order: tuple[int, ...]


class NtStorePassProbe(NtStoreLoopProbe):
    heap_size = 0x40000
    max_allocation_size = 0x6000
    read_map = loops.LoopAnalysisProbe.read_map
    read_analysis = loops.LoopAnalysisProbe.read_analysis
    fill = loops.LoopAnalysisProbe.fill

    def __init__(self, image):
        super().__init__(image)
        services = {0x57D9E0: self.open_event, 0x57D9A0: self.close_event, 0x28FE70: self.format_summary}
        map_ranges(self.machine, image, (*loops.CODE, *RANGES.values(), *((site, site + 1) for site in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*DATA, *((table, table + 8 * size) for table, size in TABLES.items())),
                   UC_PROT_READ, reuse_pages=True)
        for page in {value & -4096 for value in (OPTIONS_GLOBAL, PRINT, NO_THREADS, BATCHES)}:
            if not any(begin <= page <= end for begin, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        for table, size in TABLES.items():
            entries = struct.unpack(f"<{size}Q", read_rva(image, table, 8 * size))
            self.put(table, f"{size}Q", *(entry - image.OPTIONAL_HEADER.ImageBase for entry in entries))
        for site in (ALIGNED_ALLOCATE, ALLOCATION_FREE, MAKE_LABEL, TEMP_LABEL):
            self.machine.mem_write(site, b"\xc3")
        for site, handler in services.items():
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        for site, handler in ((PASS, self.note_pass), (CALLBACK, self.note_function), (DISCOVERED, self.note_discovery),
                              (LOOP, self.note_attempt), (GUARD, self.note_guard), (SCHEDULED, self.note_summary)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        self.flags = {name: self.get(DESCRIPTORS - 32 * opcode + 0x10, "I")[0]
                      for name, opcode in self.opcodes.items()}

    def open_event(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(x86.UC_X86_REG_RDX), "2Q")
        assert bytes(uc.mem_read(name, length)) == b"AngelFireNtStoreOptimizer"
        self.scopes += 1

    def close_event(self, uc, address, size, data):
        self.scopes -= 1

    def format_summary(self, uc, address, size, data):
        record, buffer, capacity = (uc.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        fmt, count = self.get(record + 8, "QI")
        assert fmt == FORMAT and count == self.summary
        text = f" modified {count} funcs.\n".encode()
        assert len(text) < capacity
        uc.mem_write(buffer, text + b"\0")
        uc.reg_write(x86.UC_X86_REG_RAX, len(text))

    def note_pass(self, uc, address, size, data):
        self.state = uc.reg_read(x86.UC_X86_REG_RCX)
        assert self.get(self.state, "Q") == (PASS_TABLE,) and self.get(self.state + 0x10, "I") == (0,)

    def successful(self):
        begin, end = self.get(self.state + 0x18, "2Q")
        return self.get(begin, f"{(end - begin) // 8}Q") if begin != end else ()

    def note_function(self, uc, address, size, data):
        self.function = uc.reg_read(x86.UC_X86_REG_RDX)
        self.source_address, self.blocks = self.functions[self.function]
        self.order.append(self.source_address)
        self.prior_loops.append(self.successful())

    def note_discovery(self, uc, address, size, data):
        self.analysis[self.source_address] = self.read_analysis()[0]

    def note_attempt(self, uc, address, size, data):
        loop = uc.reg_read(x86.UC_X86_REG_RDX)
        begin, = self.get(loop + 0x20, "Q")
        header, = self.get(begin, "Q")
        self.identities[loop] = (self.source_address, self.blocks.index(header))
        self.attempts.append(self.identities[loop])

    def note_guard(self, uc, address, size, data):
        block, register = (uc.reg_read(reg) for reg in (x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        self.guards.append((*self.attempts[-1], self.blocks.index(block), register))

    def note_summary(self, uc, address, size, data):
        self.summary, = self.get(self.state + 0x10, "I")
        self.final_loops = self.successful()

    def prepare_function(self, owner, fixture, spare):
        function = fixture.function
        labels = tuple(self.reserve(0x28) for _ in function.blocks)
        blocks = self.setup_function(owner, labels, function.count, function.profile_quality)
        self.functions[owner] = (fixture.address, blocks)
        self.put(owner + 0x60, "Q", fixture.address)
        self.put(owner + 0x2B, "B", function.state)
        jump_tables = self.reserve(0x40)
        put_address_tree(self, jump_tables, ())
        self.put(owner + 0x3A8, "Q", jump_tables)
        expressions = {source.label: self.expression_for(symbol) for source, symbol in zip(function.blocks, labels, strict=True)}
        destinations = {source.label: block for source, block in zip(function.blocks, blocks, strict=True)}
        for source, block in zip(function.blocks, blocks, strict=True):
            self.put(block + 0x98, "Q", source.count)
            self.write_block_code(block, tuple(Row(i.opcode, i.location,
                                                   tuple((kind, expressions[value] if kind == SYMBOL else value)
                                                         for kind, value in i.operands), i.flags) for i in source.code), spare)
        for index in fixture.edge_insertion_order:
            source = function.blocks[index]
            for edge in source.successors:
                self.add_edge(destinations[source.label], destinations[edge.target], edge.samples, edge.misses)
        return self.describe_graph(blocks, ())

    def execute(self, fixtures, setting, threshold, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.stop, self.locked, self.new_labels = None, False, []
        self.order, self.attempts, self.guards, self.prior_loops = [], [], [], []
        self.analysis, self.functions, self.identities = {}, {}, {}
        self.scopes, self.state, self.summary, self.final_loops = 0, None, None, ()
        self.context, self.mc_context, subtarget, expressions, origins, options, value, frame, module, stream, log = (
            self.reserve(size) for size in (0x480, 0x800, 0x40, 0x600, 0x40, 0x280, 0x40, 0x100, 0x228, 0x40, 0x200)
        )
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x380, "Q", subtarget)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.context + 0x410, "Q", stream)
        self.put(self.mc_context + 0xB8, "Q", origins)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        self.put(stream + 0x10, "3Q", log, log + 0x200, log)
        self.put(options + SETTING_SLOT, "Q", value)
        self.put(value + 0x30, "I", setting)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(module + 0x220, "Q", self.context)
        self.put(NO_THREADS, "B", 1)
        self.put(BATCHES, "I", 20)
        self.put(THRESHOLD_RVA, "I", threshold)
        self.put(PRINT, "B", 0)
        header = self.reserve(0x500 * (1 + len(fixtures)))
        nodes = put_address_tree(self, header, ((fixture.address, 0) for fixture in fixtures), stride=0x500)
        self.put(self.context + 0xB0, "2Q", header, len(nodes))
        before = {fixture.address: self.prepare_function(nodes[fixture.address], fixture, spare) for fixture in fixtures}
        frame += 0x40
        self.put(frame - 0x38, "Q", 1)
        for reg, val in ((x86.UC_X86_REG_RSP, self.stack_pointer & -16), (x86.UC_X86_REG_RBP, frame),
                         (x86.UC_X86_REG_RBX, module)):
            self.machine.reg_write(reg, val)
        self.machine.emu_start(DISPATCH, NEXT_PASS, count=800_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT_PASS and not self.locked and self.scopes == 0
        assert self.get(frame - 0x38, "Q") == (int(not setting),)
        assert self.state is None or self.state not in self.allocations
        length, = self.get(stream + 0x20, "Q")
        message = bytes(self.machine.mem_read(log, length - log)) if length != log else b""
        return nodes, before, message


def fixture(probe, shape, instructions, count, function_count, quality, address=0x5000, reverse=False):
    links, loop_rows = SHAPES[shape]
    by_label = tuple(range(len(links)))
    rcx = probe.registers.index("RCX")
    blocks = []
    for label, targets in enumerate(links):
        offset = address + 0x100 * label
        visits = count if label in loop_rows else 83 + label
        rows = tuple(row._replace(location=offset + i) for i, row in enumerate(instructions)) if label in loop_rows else ()
        weighted = tuple(Edge(target, EdgeKind.JUMP, max(0, count - 13) if target == label else 47 + label + 11 * edge,
                              5 + edge) for edge, target in enumerate(targets))
        if len(targets) == 2:
            rows += (Row("JCC_1", offset + 0x40, ((SYMBOL, targets[0]), (IMMEDIATE, 5))),)
        elif targets and targets[0] != label + 1:
            rows += (Row("JMP_1", offset + 0x40, ((SYMBOL, targets[0]),)),)
        elif not targets:
            rows += (Row("RET64", offset + 0x40),)
        elif not rows:
            rows = (Row("TEST64ri32", offset, ((REGISTER, rcx), (IMMEDIATE, 1))),)
        blocks.append(DecodedBlock(label, tuple(Instruction(row.opcode, row.flags, row.location, row.operands) for row in rows),
                                   visits, weighted))
    function = DecodedFunction(0, tuple(blocks), by_label, function_count, profile_quality=quality)
    return Fixture(address, function, by_label[::-1] if reverse else by_label)


def check_rewrites(probe, fixtures, nodes, before, plans):
    stats, side_exits = Counter(), []
    fallbacks = dict(zip(((address, header) for address, header, _, _ in probe.guards), probe.new_labels, strict=True))
    for item in fixtures:
        address, function, insertion_order = item.address, item.function, item.edge_insertion_order
        owner = nodes[address]
        originals = probe.functions[owner][1]
        owned = probe.pointer_vector(owner + 0x3E0)
        assert owned == probe.pointer_vector(owner + 0x410)
        actual = probe.describe_graph(owned, ())
        expected = plans[address].selected if address in plans else ()
        assert len(owned) == len(originals) + len(expected)
        if not expected:
            assert actual == before[address]
        for loop in expected:
            header, register, rewrites = loop
            source = owned.index(originals[header])
            assert probe.get(owned[source + 1] + 0x70, "Q") == (fallbacks[address, header],)
            preds = tuple(i for i in insertion_order if i != header and
                          any(edge.target == header for edge in function.blocks[i].successors))
            pred = owned.index(originals[preds[-1]])
            assert (address, header, preds[-1], register) in probe.guards
            assert any(row.opcode == "TEST64ri32" and row.location == 0 and row.operands == ((REGISTER, register), (IMMEDIATE, 31))
                       for row in actual[pred][1])
            src, fallback = actual[source:source + 2]
            original = before[address][header]
            assert src[0] == original[0] and fallback[0] == int(original[0] * 0.1)
            assert tuple((i, row.opcode) for i, row in enumerate(src[1][:len(original[1])])
                         if row.opcode != original[1][i].opcode) == rewrites
            assert tuple(row.opcode for row in fallback[1][:len(original[1])]) == tuple(row.opcode for row in original[1])
            assert (source + 1, int(original[2][0][1] * 0.1), 0) in fallback[2]
            assert (source, original[2][0][1], original[2][0][2]) in src[2]
            before_pred = before[address][preds[-1]]
            first_count = before_pred[2][0][1]
            assert (source, int(first_count * 0.9), 0) in actual[pred][2]
            assert (source + 1, int(first_count * 0.1), 0) in actual[pred][2]
            if len(before_pred[2]) > 1:
                side_exits.append(dict(before_opcodes=[row.opcode for row in before_pred[1]],
                                       after_opcodes=[row.opcode for row in actual[pred][1]],
                                       before_edge_counts=[edge[1] for edge in before_pred[2]],
                                       after_edge_counts=[edge[1] for edge in actual[pred][2]]))
            stats.update(fallbacks=1, opcode_rewrites=len(rewrites), vector_only_admissions=not rewrites,
                         multi_predecessor_guards=len(preds) > 1, guards_on_side_exit_blocks=len(before_pred[2]) > 1)
    return stats, side_exits


def compare(image):
    probe = NtStorePassProbe(image)
    vstore, wstore = control_rows(probe.registers)[2][0]
    vload, vcopy = control_rows(probe.registers)[4][0]
    inputs = {"stores": (vstore, wstore), "loads_and_copies": (vload, vcopy), "too_few_moves": (vstore,),
              "unsupported_opcode": (vstore, Row("NOOP", 0), wstore)}
    profiles = {"below": (99_999, 10_000_000, 1.0), "equal": (100_000, 2, 1.0), "zero_function": (100_001, 0, 1.0),
                "unknown_function": (100_001, UNKNOWN_COUNT, 1.0), "unknown_body": (UNKNOWN_COUNT, 1, 0.5),
                "low_quality": (100_001, 1, 0.5), "zero": (0, 0, 1.0)}
    totals, witnesses = Counter(), []

    def examine(fixtures, setting=1, threshold=NTSTORE_COUNT_THRESHOLD, spare=0):
        nodes, before, message = probe.execute(fixtures, setting, threshold, spare)
        ordered = sorted(fixtures, key=lambda item: item.address) if setting else ()
        plans = {item.address: select_ntstore_loops(item.function, probe.opcodes, probe.flags, threshold) for item in ordered}
        assert probe.order == list(plans) and probe.analysis == {address: plan.analysis for address, plan in plans.items()}
        assert probe.attempts == [(address, header) for address, plan in plans.items() for header in plan.attempted]
        selected = {address: tuple((address, loop.header) for loop in plan.selected) for address, plan in plans.items()}
        expected = tuple(item for group in selected.values() for item in group)
        assert tuple((address, header) for address, header, _, _ in probe.guards) == expected
        retained = tuple(selected.values())
        if ordered:
            batches = (*probe.prior_loops, probe.final_loops)
            assert tuple(tuple(probe.identities[loop] for loop in batch) for batch in batches) == ((), *retained)
        expected_summary = len(expected) if setting else None
        assert probe.summary == expected_summary
        assert message == (PREFIX + f" modified {expected_summary} funcs.\n".encode() if setting else b"")
        changes, side_exits = check_rewrites(probe, fixtures, nodes, before, plans)
        totals.update(changes)
        totals.update(dispatches=1, enabled=bool(setting), function_callbacks=len(probe.order), loop_attempts=len(probe.attempts),
                      functions_with_admissions=sum(map(bool, selected.values())))
        result = dict(functions=probe.order, attempted=probe.attempts, summary=message.decode(),
                      guards=[dict(function=address, header=header, predecessor=pred, register=probe.registers[register])
                              for address, header, pred, register in probe.guards])
        if side_exits:
            result["side_exits"] = side_exits
        return result

    for shape, (name, code), (profile, counts) in product(SHAPES, inputs.items(), profiles.items()):
        expected = examine((fixture(probe, shape, code, *counts),), spare=2 if profile == "unknown_body" else 0)
        if name == "stores" and (profile == "equal" or shape == "siblings" and profile in ("below", "unknown_body")):
            witnesses.append(dict(graph=shape, profile=profile, **expected))
    fanin = fixture(probe, "multiple_predecessors", inputs["stores"], *profiles["equal"], reverse=True)
    witnesses.append(dict(graph="multiple_predecessors_reversed_insertion", **examine((fanin,))))
    mixed = tuple(fixture(probe, shape, inputs["stores"], *profiles[profile], address) for shape, profile, address in (
        ("linear", "below", 0x9000), ("nested_siblings", "zero_function", 0x3000), ("siblings", "equal", 0x5000),
    ))
    for setting in (0, 1, 0x100, 0x80000000):
        witnesses.append(dict(graph="mixed_module", setting=setting, **examine(mixed, setting=setting)))
    examine(())
    for threshold in (0, 1, 0xFFFFFFFF):
        for profile in ("zero", "unknown_body"):
            expected = examine((fixture(probe, "siblings", inputs["stores"], *profiles[profile]),), threshold=threshold)
            witnesses.append(dict(graph="siblings", profile=profile, threshold=threshold, **expected))
    return dict(totals=dict(totals), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
