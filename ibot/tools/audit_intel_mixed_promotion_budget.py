"""Follow a compiled arithmetic switch and register-indirect call through the shared promotion budget."""

import argparse
from collections import Counter
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value, set_annotation
from ibot.reference.indirect_call_module import BoundIndexJump, promote_module_calls
from ibot.reference.profile_records import BRANCH
from ibot.reference.promotion import CallProfileEntry, call_promotion_candidates
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_compiled_pic_output import bind_switch, build_pic
from .audit_intel_compiled_pic_promotion import executable_graph, reorder_and_repair
from .audit_intel_compiled_switch_promotion import SELECTED, encode_switch, prime
from .audit_intel_compiled_switch_target_slots import SlotWriterModule
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_dispatched_call_promotion import relabel
from .audit_intel_guard_absolute_relocation import AbsoluteGuardWriter
from .audit_intel_guard_address_annotation import TAG as WRITER_ADDRESS_TAG
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import DATA_OBJECTS, DATA_TREE, FIRST_ALIAS, FLAGGED_ALIAS, FRAME, FUNCTIONS, HW_TREE, SECOND_ALIAS
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_module_callsite_selection import CALL_REGISTER, DO_TAG
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import observe as observe_sequence
from .audit_intel_profiled_pic_output import decode_pic
from .audit_intel_selected_call_rewrites import ADDRESS_TAG, TARGETS
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe
from .intel_switch_cfg import NativeSwitchCFG


MIXED_SOURCE = SOURCE.replace("unsigned value)", "unsigned value, unsigned (*callee)(unsigned, unsigned))").replace(
    "default: return 0;", "default: return callee(index, value) + 17;"
) + """
unsigned add3(unsigned index, unsigned value) { return value + 3; }
unsigned times7(unsigned index, unsigned value) { return value * 7; }
unsigned inverse(unsigned index, unsigned value) { return ~value; }
"""
HELPERS = ("add3", "times7", "inverse")
SKEW = (50, 30, 12, 2, 2, 1, 1, 2)
EVEN = (1238,) * 4 + (1237,) * 4
VISIBLE = (0, 1, 2)


def workloads():
    large = tuple(99 * n for n in SKEW)
    crossed = (51, *SKEW[1:])
    yield "even_call_at_cutoff", SKEW, (3300, 3300, 3300), 99, VISIBLE
    yield "even_call_one_visit_moved", crossed, (3300, 3300, 3299), 99, VISIBLE
    yield "even_call_one_unresolved", SKEW, (3300, 3300, 3300), 99, (0, 1)
    yield "even_switch_at_cutoff", EVEN, (100, 0, 0), 99, VISIBLE
    yield "even_switch_one_visit_moved", (*EVEN[:-1], EVEN[-1] - 1), (101, 0, 0), 99, VISIBLE
    yield "skewed_call_at_cutoff", SKEW, (9900, 0, 0), 99, VISIBLE
    yield "skewed_call_one_visit_moved", crossed, (9899, 0, 0), 99, VISIBLE
    yield "skewed_switch_at_cutoff", large, (100, 0, 0), 99, VISIBLE
    yield "skewed_switch_one_visit_moved", (*large[:-1], large[-1] - 1), (101, 0, 0), 99, VISIBLE
    yield "all_sites_control", SKEW, (3300, 3300, 3300), 100, VISIBLE
    yield "equal_site_weights_control", SKEW, (50, 30, 20), 50, VISIBLE


def answer(index, helper, value, bits):
    index &= (1 << bits) - 1
    cases = (value + 11, value * 7, value ^ 0x81, value >> 5, value - 13, value | 0x410, value * value, ~value)
    if index < len(cases):
        return cases[index] & 0xffffffff
    return ((value + 3, value * 7, ~value)[helper] + 17) & 0xffffffff


def routes(case_counts, call_counts):
    return [(i, 0, n) for i, n in enumerate(case_counts)] + [(8, i, n) for i, n in enumerate(call_counts)]


def helper_rvas(directory, pe):
    listing = subprocess.check_output(["nm", "--defined-only", "choose.pe"], cwd=directory, text=True)
    symbols = {fields[2]: int(fields[0], 16) for line in listing.splitlines()
               if len(fields := line.split()) == 3 and fields[2] in HELPERS}
    return tuple(symbols[s] - pe.OPTIONAL_HEADER.ImageBase for s in HELPERS)


class Execution:
    def __init__(self, pe, helpers, load, entry, table, output=b"", *, caller_offset=0):
        self.vm = vm = Uc(UC_ARCH_X86, UC_MODE_64)
        self.entry, self.table = load + entry + caller_offset, load + table
        self.helpers = [load + r for r in helpers]
        for section in pe.sections:
            name = section.Name.rstrip(b"\0")
            if name in (b".text", b".rodata"):
                size = (section.SizeOfRawData + 4095) & -4096
                vm.mem_map(load + section.VirtualAddress, size, UC_PROT_READ | (UC_PROT_EXEC if name == b".text" else 0))
                vm.mem_write(load + section.VirtualAddress, section.get_data())
        if output:
            vm.mem_map(load + entry, (len(output) + 4095) & -4096, UC_PROT_READ | UC_PROT_EXEC)
            vm.mem_write(load + entry, output)
        self.stack, self.done = 0x7400808, 0x7402000
        vm.mem_map(self.stack & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_write(self.stack, struct.pack("<Q", self.done))
        vm.hook_add(UC_HOOK_CODE, self.instruction)
        vm.hook_add(UC_HOOK_MEM_READ, self.read, begin=self.table, end=self.table + 31)

    def instruction(self, vm, pc, size, unused):
        self.path.append(pc)

    def read(self, vm, access, address, size, value, unused):
        assert size == 4
        self.slots.append((address - self.table) // 4)

    def run(self, index, helper, value, bits, *, pointer=None):
        self.path, self.slots = [], []
        for r, v in ((reg.UC_X86_REG_RSP, self.stack), (reg.UC_X86_REG_RCX, index),
                     (reg.UC_X86_REG_RDX, value), (reg.UC_X86_REG_R8, self.helpers[helper] if pointer is None else pointer)):
            self.vm.reg_write(r, v)
        self.vm.emu_start(self.entry, self.done, count=64)
        assert self.vm.reg_read(reg.UC_X86_REG_RIP) == self.done
        assert self.vm.reg_read(reg.UC_X86_REG_RSP) == self.stack + 8
        assert self.vm.reg_read(reg.UC_X86_REG_EAX) == answer(index, helper, value, bits)
        return self.path, self.slots


class MixedPromotion(SlotWriterModule):
    def __init__(self, image):
        super().__init__(image)
        # The module prepass has marked both instruction types before either worker runs.
        self.vm.hook_add(UC_HOOK_CODE, self.read_marks, begin=self.base + 0x35A0C7, end=self.base + 0x35A0C7)

    def read_marks(self, vm, pc, size, unused):
        self.marked = {r.location for b in self.snapshot()[self.caller].blocks for r in b.code
                       if annotation_value(r, DO_TAG) == 1}

    def observe_switch(self, vm, pc, size, unused):
        # The frequency-prefix code also serves ordinary calls. This return is specific to the table worker.
        if pc == self.base + SELECTED:
            address, = self.get(vm.reg_read(reg.UC_X86_REG_RSP) + 0x70, "Q")
            assert self.read_row(address).opcode == "JMP64r"
            self.table_selected = vm.reg_read(reg.UC_X86_REG_RAX)

    def add_call_profile(self, records):
        self.marked, self.table_selected = set(), None
        owner, array = self.reserve(0x20), self.reserve(32 * len(records))
        self.put(owner + 8, "QI", array, len(records))
        for i, record in enumerate(records):
            self.put(array + 32 * i, "4Q", *astuple(record))
        calls = [p for block in self.vector(self.caller + 0x3e0) for p in range(*self.get(block, "2Q"), 32)
                 if self.read_row(p, False).opcode == "CALL64r"]
        call, = calls
        self.write_row(call, set_annotation(self.read_row(call, False), CALL_PROFILE_TAG, owner))
        return owner


def source_profile(reader, matcher, switch, source_traces, helpers, call, case_counts, call_counts, visible):
    start, visits, edges = switch.base + switch.entry, Counter(), Counter()
    for (index, helper, count), (path, slots) in zip(routes(case_counts, call_counts), source_traces, strict=True):
        assert slots == ([index] if index < 8 else [])
        for pc, dest in zip(path, path[1:]):
            head = pc - start
            if head in switch.heads:
                visits[head] += count
            if head == switch.jump or pc == call or (head == switch.guard and dest == start + switch.default):
                if count:
                    edges[pc, dest] += count
    assert visits[0] == sum(case_counts) + sum(call_counts) and visits[switch.dispatch] == sum(case_counts)
    assert visits[switch.default] == sum(call_counts)
    branches = b"".join(BRANCH.pack(0, 0, a - switch.base, b - switch.base, n, 0) for (a, b), n in sorted(edges.items()))
    outgoing, _, _ = reader.attach(branches, b"", (switch.base,), 0, start, len(switch.body))
    assert {(a, b): n for a, targets in outgoing.items() for b, (n, _) in targets.items()} == edges
    matcher.load_profile(reader)
    nodes, symbols = [], {}
    for i, (rva, symbol, alias) in enumerate(zip(helpers, TARGETS, (FIRST_ALIAS, SECOND_ALIAS, FLAGGED_ALIAS), strict=True)):
        fn, node, address = FUNCTIONS + 0x300 * i, DATA_OBJECTS + 0x80 * i, switch.base + rva
        matcher.put(fn + 0x60, "Q", address)
        matcher.put(fn + 0x100, "Q", symbol)
        matcher.put(fn + 0xf9, "B", int(i not in visible))
        matcher.put(node + 0x10, "2Q", node + 0x30, node + 0x38)
        matcher.put(node + 0x30, "Q", alias)
        nodes.append((address, node))
        symbols[address] = symbol if i in visible else 0
    put_address_tree(matcher, DATA_TREE, nodes)
    put_address_tree(matcher, HW_TREE, [(address, i + 1) for i, (address, _) in enumerate(nodes)])
    matcher.reset_attachment()
    call_row, = (r for r in switch.blocks[switch.default] if r.opcode == "CALL64r")
    assert call_row.location == call and start == FUNCTION_ADDRESS
    records = matcher.match((CALL_REGISTER, call_row.operands, None, "indirect"), call - start)[CALL_PROFILE_TAG]
    expected = tuple(CallProfileEntry(symbols[b], 0 if symbols[b] else b, n, 0) for b, (n, _) in outgoing[call].items())
    assert records == expected and matcher.collect_attached(False) == call_promotion_candidates(expected)
    attached = {(a - start, b - start): n for (a, b), n in edges.items() if a != call}
    return visits, attached, records


def compare_promotion(module, switch, records, profile_owner, call, percentage, static_mode):
    source = module.snapshot()[module.caller]
    start, dispatch = switch.base + switch.entry, module.labels[switch.dispatch]
    block = next(b for b in source.blocks if b.label == dispatch)
    jump = block.code[-1]
    register = annotation_value(jump, module.named_tags[b"JTIndexReg"])
    index, = module.get(register + 8, "H")
    fetches = tuple(r.location for r in block.code if any(annotation_value(r, module.named_tags[t]) is not None
                    for t in (b"PICJumpTableLEA", b"PICJumpTableRelatedInstr")))
    assert len(fetches) == 3 and jump.location == start + switch.jump
    tables = {(module.caller, jump.location): BoundIndexJump(module.case_labels, index, fetches)}
    functions, profiles = {module.caller: source}, {profile_owner: records}
    calls_only = promote_module_calls(functions, profiles, module.tags, percentage=percentage, relative=static_mode)
    call_only_targets, = calls_only.targets.values()
    plan = promote_module_calls(functions, profiles, module.tags,
                                percentage=percentage, relative=static_mode, index_jumps=tables)
    module.promote(percentage, False, static_mode)
    ranked = tuple((site.instruction, n) for site, n in plan.selection.ranked)
    rows = [r for b in source.blocks for r in b.code]
    assert module.weights == tuple(n for _, n in ranked)
    assert module.budget == plan.selection.budget
    assert module.marked == {rows[site.instruction - 1].location for site in plan.selection.marked}
    code_blocks = {b.label: b for b in source.blocks}
    labels, chosen_calls = {}, []
    for location, portable in plan.generated.items():
        pc = code_blocks[location.block].code[location.index].location
        labels.update(zip(portable, module.rewrites[pc], strict=True))
        if pc == call:
            chosen_calls = [TARGETS.index(t.symbol) for t in plan.targets[location]]
    expected = relabel(plan.functions, labels)[module.caller]
    assert executable_graph(expected) == executable_graph(module.snapshot()[module.caller])
    table_labels = module.rewrites.get(jump.location, ())
    assert module.table_selected == len(table_labels) and not module.slots()
    cases = []
    for label in ((dispatch, *table_labels[:-1]) if table_labels else ()):
        guard = next(b for b in expected.blocks if b.label == label)
        cases.append(module.case_labels.index(prime(guard.code[-1])[0][1]))
    site_names = {jump.location: "switch", call: "call"}
    return expected, dict(budget=module.budget, ranked=[(site_names[rows[i - 1].location], n) for i, n in ranked],
                          marked=sorted(site_names[pc] for pc in module.marked), switch_cases=cases,
                          call_targets=chosen_calls, call_targets_in_call_only_model=[TARGETS.index(t.symbol) for t in call_only_targets])


def build_section(module, encoder, resolver, fixed, helpers, translated, decoder):
    switch = module.switch
    external = dict(zip(TARGETS, (switch.base + r for r in helpers), strict=True))
    first, _, _ = encode_switch(module, encoder, fixed, {}, code_va=translated, external_symbols=external)
    prefix = (len(first) + 7) & -8
    code, table, placed = encode_switch(module, encoder, fixed, {}, code_va=translated, table_va=translated + prefix,
                                       external_symbols=external)
    assert len(first) == len(code)
    raw = bytearray(code)
    originals = []
    blocks = {b.label: b for b in fixed.blocks}
    rows = [r for label in fixed.layout for r in blocks[label].code]
    instructions = tuple(decoder.disasm(code, translated))
    for row, inst in zip(rows, instructions, strict=True):
        references = [symbol for kind, symbol in prime(row) if kind == SYMBOL and symbol in external]
        if not references:
            continue
        symbol, = references
        target = external[symbol] - switch.base
        absolute = row.opcode == "MOV64ri"
        assert absolute or row.opcode in ("LEA64r", "CALL64pcrel32")
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in prime(row))
        opcode = module.opcodes[row.opcode]
        encoder.set_instruction(opcode, operands)
        binary, fixup = encoder.encode()
        offset = inst.address - translated
        assert len(binary) == inst.size
        if absolute:
            assert annotation_value(row, ADDRESS_TAG) == 1 and fixup.kind == 4
            operands += ((MARKER, 0), (IMMEDIATE, (WRITER_ADDRESS_TAG << 56) | 1))
        private, emitted, diagnostics = resolver.resolve(opcode, operands, binary, fixup, offset, target, absolute, True, True,
                                                        original_base=switch.base, layout_base=translated)
        field = offset + fixup.offset
        width = 8 if absolute else 4
        expected = (int(not absolute), 0, 1, target, offset, field, 0 if absolute else width)
        assert emitted == (expected,) and diagnostics == 0, (row.opcode, fixup, emitted, expected, resolver.diagnostics)
        assert private == code[offset:offset + len(binary)]
        raw[offset:offset + len(binary)] = binary
        originals.extend(emitted)
    staged, local = module.emit_data(bytes(raw), prefix, translated, placed, table, False)
    return staged, local, tuple(originals), code, table, prefix, instructions


def emitted_images(normal, static, pe, original, staged, local, originals, code, table, prefix, static_mode, loads):
    opts = pe.OPTIONAL_HEADER
    rva = opts.SizeOfImage
    expected = bytearray(staged)
    assert apply_runtime_relocations(expected, local, originals, opts.ImageBase, opts.ImageBase + rva, static=static_mode)
    assert expected[:len(code)] == code and expected[prefix:] == table
    if static_mode:
        raw_end = pe.get_overlay_data_start_offset()
        result = static.write_image(original, staged, rva, len(original) if raw_end is None else raw_end,
                                    opts.FileAlignment, opts.SectionAlignment, False, fixups=(local, originals))
        assert result["status"] == "appended"
        cell, = static.get(FRAME - 0x10, "Q")
        address, size = static.get(cell, "QI")
        image = pefile.PE(data=bytes(static.machine.mem_read(address, size)), fast_load=True)
        body = image.get_data(rva, len(expected))
        assert body == expected
        return [body] * len(loads), result["file_sha256"]
    outputs = []
    for base in loads:
        accepted, body = normal.apply(local, originals, base, base + rva, body=staged, exception=0)
        rebased = bytearray(staged)
        assert accepted and apply_runtime_relocations(rebased, local, originals, base, base + rva)
        assert body == rebased and body[prefix:] == table
        outputs.append(bytes(body))
    return outputs, None


def check_host(directory, pe, switch, helpers, base, body, bits, cases, counts, *, independent=(), caller_offset=0,
               translated_helpers=None):
    inputs = [(i, h, 0xa1257d, n) for i, h, n in routes(cases, counts) if n]
    for i in (*range(10), 0x100000000, 0x100000005, 0xffffffff00000007, 0xffffffffffffffff):
        for h in range(len(helpers)):
            inputs.extend((i, h, v, 1) for v in (0, 1, 0x80000000, 0xffffffff))
    rows = [struct.pack("<QQIIII", i, base + helpers[h], v, answer(i, h, v, bits), n, 0) for i, h, v, n in inputs]
    translated_helpers = translated_helpers or {}
    for h, n in enumerate(independent):
        if n:
            value = 0xba25c + h
            targets = [base + helpers[h]]
            if h in translated_helpers:
                targets.append(translated_helpers[h])
            for ptr in targets:
                rows.append(struct.pack("<QQIIII", 8, ptr, value, (answer(8, h, value, bits) - 17) & 0xffffffff, n, 1))
    for h, ptr in translated_helpers.items():
        value = 0xe5fa4002
        rows.append(struct.pack("<QQIIII", 8, ptr, value, answer(8, h, value, bits), counts[h] or 1, 0))
    (directory / "mixed-inputs.bin").write_bytes(b"".join(rows))
    (directory / "mixed-output.bin").write_bytes(body)
    (directory / "mixed-text.bin").write_bytes(pe.get_section_by_rva(switch.entry).get_data())
    (directory / "mixed-table.bin").write_bytes(pe.get_data(switch.table, 32))
    fixture = Path(__file__).with_name("fixtures") / "check_mixed_switch_calls.S"
    subprocess.run(["as", "--64", "--defsym", f"caller_offset={caller_offset}", "-o", "mixed.o", fixture], cwd=directory, check=True)
    subprocess.run(["ld", "-m", "elf_x86_64", "-Ttext=0x1800000", f"--section-start=.sourcetext={base + switch.entry:#x}",
                    f"--section-start=.sourcetable={base + switch.table:#x}",
                    f"--section-start=.translated={base + pe.OPTIONAL_HEADER.SizeOfImage:#x}",
                    "mixed.o", "-o", "mixed-check"], cwd=directory, check=True)
    subprocess.run([str(directory / "mixed-check")], cwd=directory, check=True)
    return sum(n for _, _, _, n in inputs) + sum(counts[h] or 1 for h in translated_helpers)


def trace_output(machine, instructions, bits, case_counts, call_counts, decision, *, inlined=None, translated_helpers=None):
    origin = instructions[0].address
    transfers = {}
    for r in instructions:
        form = r.operands[0].type if r.mnemonic in ("jmp", "call") else None
        if (r.mnemonic, form) == ("jmp", X86_OP_REG):
            transfers[r.address - origin] = "indirect_jumps"
        elif r.mnemonic == "call":
            transfers[r.address - origin] = "direct_calls" if form == X86_OP_IMM else "indirect_calls"
    assert tuple(transfers.values()).count("indirect_jumps") == tuple(transfers.values()).count("indirect_calls") == 1
    cloned = set(inlined or ())
    assert cloned <= set(decision["call_targets"])
    assert tuple(transfers.values()).count("direct_calls") == len(decision["call_targets"]) - len(cloned)
    table_load, = (r for r in instructions if r.mnemonic == "lea" and r.operands[1].type == X86_OP_MEM
                   and r.operands[1].mem.base == X86_REG_RIP
                   and r.address + r.size + r.operands[1].mem.disp - origin == machine.table - machine.entry)
    totals = Counter(dict(table_reads=0, indirect_jumps=0, direct_calls=0, indirect_calls=0))
    helper_visits = [0] * len(machine.helpers)
    local = translated_helpers or {}
    local_visits = [0] * len(machine.helpers)
    entries = set(machine.helpers) | set(local.values())
    for i, h, n in routes(case_counts, call_counts):
        path, slots = machine.run(i, h, 0xa1257d, bits)
        reached = [transfers[pc - machine.entry] for pc in path if pc - machine.entry in transfers]
        needs_table = i < 8 and i not in decision["switch_cases"]
        assert slots == ([i] if needs_table else [])
        assert (machine.entry + table_load.address - origin in path) == needs_table
        wanted = ["indirect_jumps"] if needs_table else []
        if i >= 8:
            if h not in cloned:
                wanted = ["direct_calls" if h in decision["call_targets"] else "indirect_calls"]
            visits = [pc for pc in path if pc in entries]
            goes_local = h in local and h in decision["call_targets"]
            expected = local[h] if goes_local else machine.helpers[h]
            assert visits == ([] if h in cloned else [expected])
            if visits:
                (local_visits if goes_local else helper_visits)[h] += n
        assert reached == wanted
        totals["table_reads"] += n * len(slots)
        for kind in reached:
            totals[kind] += n
    result = dict(totals)
    if inlined is not None:
        result["inlined_calls"] = sum(call_counts) - sum(helper_visits) - sum(local_visits)
        result["source_helper_visits"] = helper_visits
    if translated_helpers is not None:
        result["translated_helper_visits"] = local_visits
    return result


def audit(dll):
    dispatch = observe_dispatch(dll)
    assert dispatch["sha256"] == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, _ = observe_sequence(dll, image, dispatch)
    intel, binder, module = DecodedJumpTables(image), DecodedJumpLabels(image), MixedPromotion(image)
    cfg, reader, matcher = NativeSwitchCFG(intel.decoder), RecordAttachmentProbe(image), NativeTransferProbe(image)
    resolver, normal, static = AbsoluteGuardWriter(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    totals, variants = Counter(), []
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for bits, scheduled in ((32, True), (32, False), (64, True)):
            pe, original, source, ranges = build_pic(directory, bits, scheduled, source_text=MIXED_SOURCE)
            region = ranges["choose"]
            bound = bind_switch(intel, binder, pe, source, region["end_rva"] - region["start_rva"])
            switch = decode_pic(intel, pe, source, bound)
            cfg.build(switch, bound["taken_pairs"])
            helpers = helper_rvas(directory, pe)
            call, = (r.location for r in switch.blocks[switch.default] if r.opcode == "CALL64r")
            machine = Execution(pe, helpers, switch.base, switch.entry, switch.table)
            traces = [machine.run(i, h, 0xa1257d, bits) for i, h, _ in routes((1,) * 8, (1,) * 3)]
            loads, rva = (switch.base, 0x400000), pe.OPTIONAL_HEADER.SizeOfImage
            reports = []
            for name, cases, counts, percentage, visible in workloads():
                visits, attached, records = source_profile(reader, matcher, switch, traces, helpers, call,
                                                          cases, counts, visible)
                outputs = []
                for static_mode in (False, True):
                    module.prepare(switch, binder, visits, attached, bound=bound)
                    profile = module.add_call_profile(records)
                    graph, decision = compare_promotion(module, switch, records, profile, call, percentage, static_mode)
                    fixed = reorder_and_repair(module, intel.encoder, graph, sites)
                    staged, local, refs, code, table, prefix, instructions = build_section(
                        module, intel.encoder, resolver, fixed, helpers, switch.base + rva, decoder)
                    bodies, file_hash = emitted_images(normal, static, pe, original, staged, local, refs, code, table,
                                                       prefix, static_mode, loads)
                    paths, pairs = [], 0
                    for load, body in zip(loads, bodies, strict=True):
                        emitted = Execution(pe, helpers, load, rva, rva + prefix, body)
                        paths.append(trace_output(emitted, instructions, bits, cases, counts, decision))
                        pairs += check_host(directory, pe, switch, helpers, load, body, bits, cases, counts)
                    assert paths[0] == paths[1]
                    outputs.append(dict(mode="static" if static_mode else "runtime", decision=decision, paths=paths[0],
                                        block_count=len(fixed.blocks), block_solver=module.solvers[0], original_fixups=refs,
                                        table_fixups=local, static_pe_sha256=file_hash,
                                        section_hashes=[sha256(body).hexdigest() for body in bodies], hardware_pairs=pairs))
                    totals.update(compilations=1, hardware_return_pairs=pairs, executable_placements=len(loads),
                                  original_fixups=len(refs), table_fixups=len(local))
                assert outputs[0]["decision"] == outputs[1]["decision"] and outputs[0]["paths"] == outputs[1]["paths"]
                reports.append(dict(workload=name, in_range=cases, by_callee=counts, percentage=percentage,
                                    visible_helpers=visible, outputs=outputs))
            variants.append(dict(index_bits=bits, scheduled=scheduled, source_sha256=sha256(original).hexdigest(),
                                 helper_rvas=helpers, table_jump_rva=switch.entry + switch.jump, call_rva=call - switch.base,
                                 runs=reports))
    return dict(dll_sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
