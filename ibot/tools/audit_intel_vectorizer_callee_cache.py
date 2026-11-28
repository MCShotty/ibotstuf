"""Run native callee summary creation and reuse for selected vectorizer loops."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import HEAP, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import METHODS, RANGES as CALL_RANGES, write_profile_call_symbols
from .audit_intel_vectorizer_callee_outputs import AbstractOutputProbe, Definition, EXPORTS, WRITES, has_visible_consumer
from .audit_intel_vectorizer_callee_registers import INPUTS, STACK_PREDICATE, RegisterValue
from .audit_intel_x86_shortening import BUILDER, map_ranges


BUILD_CACHE = 0x3429D0
RANGES = {
    "build_and_reuse_vectorizer_callee_cache": (BUILD_CACHE, 0x343053),
    "initialize_callee_summary": (0x3387A0, 0x338819),
    "move_register_set": (0x338390, 0x33842D),
    "destroy_moved_register_set": (0x59C00, 0x59C53),
}
STAGES = (INPUTS, EXPORTS, WRITES, STACK_PREDICATE)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x342AE0, "call", "qword ptr [rax + 0xe0]"), (0x342B0D, "call", "0x2ffc00"),
        (0x342C0F, "jne", "0x342fc0"), (0x342CF3, "call", "0x3387a0"),
        (0x342FBC, "mov", "byte ptr [r14 + 0x60], al"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for site, target in zip((0x342F87, 0x342F97, 0x342FA7, 0x342FB3), STAGES, strict=True):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    return dict(ranges=ranges, native_inputs="vectorizer-callee-registers.json", native_outputs="vectorizer-callee-outputs.json",
                fixtures=["selected loop membership and decoded caller instructions", "lifted abstract callees",
                          "symbol lookup indexes and runtime allocation and locking"])


class CalleeCacheProbe(AbstractOutputProbe):
    seed_map = MispredictRegionProbe.seed_map

    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), CALL_RANGES["read_plain_symbol_reference"], CALL_RANGES["find_function_for_symbol"])
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        for address in STAGES:
            self.machine.hook_add(UC_HOOK_CODE, self.note_stage, begin=address, end=address)

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328 and not self.locked
        self.locked = True
        self.resolutions += 1

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328 and self.locked
        self.locked = False

    def note_stage(self, uc, address, size, data):
        arg = UC_X86_REG_R8 if address == WRITES else UC_X86_REG_RDX
        self.stages.append((self.abstracts.index(uc.reg_read(arg)), address))

    def prepare_cache(self, definitions, loops, split):
        self.heap_cursor, self.allocations = HEAP, {}
        self.locked, self.stages, self.resolutions = False, [], 0
        self.context, self.state, self.owner, loop_info = (self.reserve(n) for n in (0x480, 0x40, 0x500, 0x28))
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.owner + 0xA0, "2Q", self.context, loop_info)
        self.abstracts = tuple(self.prepare_definitions(rows, (tuple(range(len(rows))),), split) for rows in definitions)
        self.helpers = tuple(self.get(abstract + 0x190, "Q")[0] for abstract in self.abstracts)
        symbols = write_profile_call_symbols(self, self.context, self.helpers, tuple(range(len(definitions))))
        expressions = tuple(self.reserve(0x20) for _ in symbols)
        for expression, symbol in zip(expressions, symbols, strict=True):
            self.put(expression, "B3xIQQ", 2, 0, 0, symbol)
        self.seed = self.reserve(0x10)
        header = self.reserve(0x30 * (1 + len(self.helpers)))
        put_address_tree(self, header, zip(self.helpers, self.abstracts, strict=True), stride=0x30)
        self.put(self.seed, "2Q", header, len(self.helpers))
        sentinel = self.reserve(0x68)
        self.put(self.state + 0x10, "2Q", sentinel, 0)
        self.put(sentinel, "3QH", sentinel, sentinel, sentinel, 0x101)
        entries, self.loop_heads = [], []
        for members in loops:
            loop = self.reserve(0x48)
            begin = self.reserve(max(8, 8 * len(members)))
            blocks = tuple(self.reserve(0xD0) for _ in members)
            self.put(begin, f"{len(blocks)}Q", *blocks)
            self.put(loop + 0x20, "3Q", begin, begin + 8 * len(blocks), begin + 8 * len(blocks))
            self.loop_heads.append(blocks[0])
            for block, calls in zip(blocks, members, strict=True):
                code = self.reserve(32 * (len(calls) + 1))
                self.put(block, "3Q", code, code + 32 * (len(calls) + 1), code + 32 * (len(calls) + 1))
                self.put(block + 0x68, "Q", self.owner)
                self.put_instruction(code, 0, self.opcodes["NOOP"], 0, 0x1000, ())
                entries.append((block, loop))
                for i, target in enumerate(calls, start=1):
                    operands = self.reserve(16)
                    self.put_instruction(code + 32 * i, operands, self.opcodes["CALL64pcrel32"], 0, 0x1000 + i,
                                         ((SYMBOL, expressions[target]),))
        self.seed_map(loop_info, entries, 16)
        self.candidates, self.candidate_storage = self.reserve(0x18), self.reserve(0x80)

    def run_cache(self, selected):
        start = self.candidate_storage
        self.put(start, f"{len(selected)}Q", *(self.loop_heads[i] for i in selected))
        self.put(self.candidates, "3Q", start, start + 8 * len(selected), start + 0x80)
        self.call(BUILD_CACHE, ((UC_X86_REG_RCX, self.state), (UC_X86_REG_RDX, self.candidates), (UC_X86_REG_R8, self.seed)),
                  count=250_000)
        assert not self.locked
        return self.summaries()

    def summaries(self):
        sentinel, count = self.get(self.state + 0x10, "2Q")

        def walk(node):
            if node != sentinel:
                left, _, right = self.get(node, "3Q")
                yield from walk(left)
                yield node
                yield from walk(right)

        summaries = {}
        for node in walk(self.get(sentinel + 8, "Q")[0]):
            helper, = self.get(node + 0x20, "Q")
            begin, end, limit = self.get(node + 0x48, "3Q")
            assert begin <= end <= limit
            writes = self.get(begin, f"{(end - begin) // 8}Q") if begin else ()
            summaries[self.helpers.index(helper)] = (self.read_register_set(node + 0x28), self.read_register_set(node + 0x38),
                                                     writes, bool(self.get(node + 0x60, "B")[0]))
        assert count == len(summaries)
        return summaries


def summary(definitions, eligible):
    passed = {value.register for item in definitions for value in item.inputs
              if value.marked and value.kind == 0x1D and value.register in eligible}
    returned = {item.register for item in definitions if item.register in eligible and item.register and not item.forwarding
                and not has_visible_consumer(definitions, item.users)}
    writes = tuple(item.write_value for item in definitions if item.write)
    frame = any(item.write and item.register in (0x34, 0x3D) for item in definitions)
    return tuple(sorted(passed)), tuple(sorted(returned)), writes, frame


def compare(probe):
    rax, rbx, rsp, xmm0, xmm1 = (probe.names.index(name) for name in ("RAX", "RBX", "RSP", "XMM0", "XMM1"))
    bodies = (
        (Definition(rax, (1,), write=True, write_value=99, inputs=(RegisterValue(rbx),)),
         Definition(xmm0, inputs=(RegisterValue(xmm1), RegisterValue(rbx)))),
        (Definition(rsp, write=True, write_value=0, inputs=(RegisterValue(rax), RegisterValue(rsp),)),
         Definition(xmm1, write=True, write_value=55, inputs=(RegisterValue(xmm0, marked=False),))),
    )
    loops = (((0, 0), (0,)), ((1,), (), (1,)), ((0, 1, 0),), ((), ()))
    sequences = (((), ()), ((0,), (0,)), ((1,), (0, 1)), ((2,), (2, 0)), ((3, 0, 0), (1, 3)), ((), (3, 2, 1)))
    totals, witnesses = Counter(), []
    for definitions, (first, second), split in product((bodies, bodies[::-1]), sequences, (False, True)):
        probe.prepare_cache(definitions, loops, split)
        expected, expected_stages, scanned_calls = {}, [], 0
        for selected in (first, second):
            targets = [target for loop in selected for member in loops[loop] for target in member]
            scanned_calls += len(targets)
            for target in targets:
                if target not in expected:
                    expected[target] = summary(definitions[target], probe.eligible)
                    expected_stages.extend((target, address) for address in STAGES)
            actual = probe.run_cache(selected)
            assert actual == expected and probe.stages == expected_stages, (selected, actual, expected)
            assert probe.resolutions == scanned_calls
        totals.update(cases=1, cache_invocations=2, call_resolutions=scanned_calls,
                      constructed=len(expected), reused=scanned_calls - len(expected), analysis_calls=len(probe.stages))
        if definitions == bodies and (first, second) == ((2,), (2, 0)) and not split:
            for callee, (inputs, outputs, writes, frame) in sorted(actual.items()):
                witnesses.append(dict(callee=callee, inputs=[probe.names[i] for i in inputs],
                                      outputs=[probe.names[i] for i in outputs], writes=writes, changes_frame=frame))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(CalleeCacheProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
