"""Compare conditional branch repair with Intel's worker across physical fragment layouts."""

import argparse
from collections import Counter
import hashlib
from itertools import chain, product
import json
from pathlib import Path

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.branch_repair import repair_conditional
from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .audit_intel_default_block_order import DefaultBlockOrderProbe
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_late_cfg import REPAIR
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe


ENTRY, SOURCE, TAKEN, OTHER, EXIT = range(5)
LAYOUTS = (
    ((0, 1, 2, 3, 4),), ((0, 1, 3, 2, 4),), ((0, 1, 4, 2, 3),),
    ((0, 1, 4, 3), (2,)), ((0, 1, 4, 2), (3,)), ((0, 1, 4), (2, 3)),
    ((0, 1), (2, 3, 4)), ((0, 1), (3, 2, 4)),
    ((0, 1, 3, 4), (2,)), ((0, 1, 2, 4), (3,)),
    ((0, 3, 1), (2, 4)), ((0, 2, 1), (3, 4)), ((0, 2, 3, 4, 1),),
    ((0,), (3, 1, 4), (2,)), ((0, 2), (1,), (3, 4)),
)
PROFILES = (((99, 7), (5, 3)), ((0, UNKNOWN_COUNT), (UNKNOWN_COUNT, 0x8000000100000003)))
SITES = {0x2A74AF: "reverse_for_fallthrough", 0x2A7504: "retarget_condition",
         0x2A755D: "reverse_at_fragment_boundary", 0x2A756A: "append_jump"}


class RepairProbe(DefaultBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        for site in SITES:
            self.machine.hook_add(UC_HOOK_CODE, self.visit, begin=site, end=site)

    def visit(self, machine, pc, size, data):
        if pc != 0x2A756A or machine.reg_read(x86.UC_X86_REG_RCX) == self.subject:
            self.trace.append(SITES[pc])

    def prepare(self, groups, condition, form, jump, stale, profile):
        blocks, labels = self.prepare_function(5, 1.0)
        self.subject = blocks[SOURCE]
        arch = self.reserve(0x40)
        self.put(arch + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", arch)
        registry = self.reserve(0x40)
        put_address_tree(self, registry, ())
        self.put(self.caller + 0x3A8, "Q", registry)

        order = []
        fragments = self.reserve(8 * len(groups))
        layout, = self.get(self.caller + 0x410, "Q")
        for index, group in enumerate(groups):
            descriptor = self.reserve(0x18)
            self.put(fragments + 8 * index, "Q", descriptor)
            self.put(descriptor, "Q3I", self.caller + 0x400, index, len(order), len(group))
            for label in group:
                self.put(blocks[label] + 0xBC, "I", index)
                self.put(blocks[label] + 0xA4, "I", len(order))
                order.append(label)
        self.put(self.caller + 0x400, "QII", fragments, len(groups), len(groups))
        self.put(layout, "5Q", *(blocks[i] for i in order))
        for start, end, counts in ((ENTRY, SOURCE, (100, 0)), (SOURCE, TAKEN, profile[0]),
                                   (SOURCE, OTHER, profile[1]), (OTHER, EXIT, (5, 0))):
            self.add_edge(blocks[start], blocks[end], *counts)

        def symbol(label):
            expression = self.reserve(0x20)
            self.put(expression, "B7xQQ", 2, 0, labels[label])
            return SYMBOL, expression

        subject = [Row(form, 100, (symbol(EXIT if stale else TAKEN), (IMMEDIATE, condition)))]
        if jump is not None:
            subject.append(Row(jump, 109, (symbol(OTHER),)))
        code = ((Row("JMP_4", 93, (symbol(SOURCE),)),), subject, (Row("RET64", 120),),
                (Row("JMP_4", 128, (symbol(EXIT),)),), (Row("RET64", 135),))
        for block, rows in zip(blocks, code, strict=True):
            self.write_block_code(block, rows, 0)
            self.put(block + 0xC1, "B", 1)
        return blocks

    def repaired(self, blocks):
        self.trace = []
        self.call(REPAIR, ((x86.UC_X86_REG_RCX, self.caller),), count=100_000)
        _, rows, successors, _ = self.describe_graph(blocks, ())[SOURCE]
        return rows, successors, tuple(self.trace)


def check_flags(encoder, opcodes, groups, rows, original):
    """Run the repaired branch bytes for the complete set of five Jcc flags."""
    def encode(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else val) for kind, val in row.operands)
        encoder.set_instruction(opcodes[row.opcode], operands)
        return encoder.encode()

    source_size = sum(len(encode(row)[0]) for row in rows)
    base, starts = 0x10000, {}
    for i, group in enumerate(groups):
        address = base + 32 * i
        for label in group:
            starts[label] = address
            address += source_size if label == SOURCE else 1
    pc = starts[SOURCE]
    encoded = bytearray()
    for row in rows:
        _, fix = encode(row)
        target = starts[row.operands[0][1]]
        encoded.extend(encoder.apply_fixup(target + fix.addend - pc - len(encoded) - fix.offset))
    assert len(encoded) == source_size
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, 4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(pc, bytes(encoded))
    end_conditional = pc + len(encode(rows[0])[0])
    for carry, parity, zero, sign, overflow in product(range(2), repeat=5):
        flags = 2 | carry | (parity << 2) | (zero << 6) | (sign << 7) | (overflow << 11)
        even_conditions = (overflow, carry, zero, carry or zero, sign, parity, sign != overflow,
                           zero or sign != overflow)
        expect_taken = bool(even_conditions[original // 2]) != bool(original & 1)
        vm.reg_write(x86.UC_X86_REG_EFLAGS, flags)
        vm.emu_start(pc, base + 4095, count=1)
        if len(rows) == 2 and vm.reg_read(x86.UC_X86_REG_RIP) == end_conditional:
            vm.emu_start(end_conditional, base + 4095, count=1)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == starts[TAKEN if expect_taken else OTHER]
        assert vm.reg_read(x86.UC_X86_REG_EFLAGS) == flags
    return encoded.hex()


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, {
        "find_next_block_in_fragment": (0x2A72BA, 0x2A72D4),
        "repair_two_distinct_successors": (0x2A7476, 0x2A756F),
    })
    assert instructions[0x2A72C8].op_str == "0x2c37c0"
    assert all(instructions[site].mnemonic == "call" for site in SITES)
    probe, encoder = RepairProbe(image), EmissionProbe(image)
    digest, totals, witnesses, encoded = hashlib.sha256(), Counter(), [], {}
    for i, groups in enumerate(LAYOUTS):
        fragments = {label: index for index, group in enumerate(groups) for label in group}
        order = tuple(chain.from_iterable(groups))
        assert set(order) == set(range(5)) and len(order) == 5
        following = next(iter(order[order.index(SOURCE) + 1:]), None)
        matrix = product(range(16), ("JCC_1", "JCC_4"), (None, "JMP_1", "JMP_4"), range(len(PROFILES)))
        cases = chain(((cc, form, jump, k, False) for cc, form, jump, k in matrix),
                      ((cc, "JCC_4", "JMP_4", 0, True) for cc in range(16)))
        for cc, form, jump, k, stale in cases:
            profiles = PROFILES[k]
            expected = repair_conditional(cc, Edge(TAKEN, EdgeKind.TAKEN, *profiles[0]),
                                          Edge(OTHER, EdgeKind.FALLTHROUGH, *profiles[1]),
                                          source=SOURCE, next_block=following, fragments=fragments)
            blocks = probe.prepare(groups, cc, form, jump, stale, profiles)
            rows, edges, trace = probe.repaired(blocks)
            branch = Row(form, 100, ((SYMBOL, expected.taken.target), (IMMEDIATE, expected.condition)))
            trailing = () if expected.jump_target is None else (Row("JMP_1", 0, ((SYMBOL, expected.jump_target),)),)
            assert rows == (branch, *trailing), (groups, cc, form, jump, stale, rows)
            assert edges == tuple((e.target, e.samples, e.misses) for e in (expected.taken, expected.fallthrough))
            again, repeated_edges, repeated_trace = probe.repaired(blocks)
            assert (again, repeated_edges) == (rows, edges)
            assert all(site == "append_jump" for site in repeated_trace)
            totals.update(("cases", *trace))
            totals["stale_inputs"] += stale
            key = (i, cc, form)
            if key not in encoded:
                encoded[key] = check_flags(encoder, probe.opcodes, groups, rows, cc)
            digest.update(json.dumps((i, cc, form, jump, k, stale, rows, edges, trace, repeated_trace, encoded[key]),
                                     separators=(",", ":")).encode() + b"\n")
            if (cc, form, jump, k, stale) == (7, "JCC_4", "JMP_4", 0, False):
                witnesses.append(dict(fragments=groups, rows=rows, successors=edges, worker_sites=trace, code=encoded[key]))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, predicate_count=16, layouts=len(LAYOUTS), profiles=PROFILES,
                totals=totals, repeat_worker_calls=totals["cases"], encoded_layouts=len(encoded),
                x64_flag_executions=len(encoded) * 32, matrix_sha256=digest.hexdigest(), witnesses=witnesses)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
