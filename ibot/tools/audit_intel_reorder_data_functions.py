"""Replay the function-usage strategy for Intel's data-ordering pass."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_aggressive_index import RCX, RAX
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_map_adder_records import ANNOTATION_TAG, BUILDER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_rank import SECTION_BASE, DataItem, ReorderDataRankProbe, expected_rank
from .audit_intel_x86_shortening import map_ranges


RANK, USES, BEFORE_RANK = 0x38A640, 0x38D680, 0x38AAFD
VALID_QUALITY = 0x3F800000
RANGES = {
    "collect_function_weights_sort_and_split": (RANK, 0x38ADBE),
    "collect_distinct_objects_from_hot_blocks": (USES, 0x38D9F0),
    "resolve_object_symbol_as_function": (0x2FFC00, 0x2FFD28),
    "sort_function_weight_access_density_and_address": (0x38E270, 0x38E3E9),
    "initialize_function_ranking_option": (0x214C92, 0x214D06),
}
SUPPORT = ((0x283AD0, 0x283D2B), (0x291360, 0x291449), (0x2AEF20, 0x2AEF90), (0x2AF150, 0x2AF1A5),
           (0x38E160, 0x38E230), (0x38E8B0, 0x38F970), (0x390300, 0x390650))
ITEMS = (
    DataItem("root", 32, 200), DataItem("child_a", 8, 3, parent="root"),
    DataItem("child_b", 8, 9, parent="root"), DataItem("rival", 16, 320),
    DataItem("tie_large", 8, 80), DataItem("tie_small", 4, 40),
    DataItem("no_count", 120, None), DataItem("cold_block", 10, 900),
    DataItem("known_code", 20, 1000), DataItem("unused", 15, 300),
    DataItem("other_section", 16, 99, section="other"),
)
USE_ROWS = (
    (("child_a", "child_a", "rival", "tie_large", "tie_small", "known_code", None),
     ("child_a", "child_b", "root", "no_count", "other_section"), ("cold_block",), None),
    (("rival", "rival", "tie_large", "tie_small", "no_count"),
     ("child_b", "child_b", "known_code"), ("cold_block", "unused"), None),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x214C92], 1)) == b"funcs"
    assert instructions[0x214CFE].operands[1].imm == 1
    quality_rva = rip_target(instructions[0x38A6DE], 1)
    assert struct.unpack("<I", read_rva(image, quality_rva, 4)) == (VALID_QUALITY,)
    for site, mnemonic, operands in (
        (0x38A6F4, "cmp", "qword ptr [r12 + 0x1a8], -1"), (0x38A710, "jp", "0x38aa95"),
        (0x38A72B, "call", "0x38d680"), (0x38A752, "call", "0x2ffc00"),
        (0x38A9E4, "add", "qword ptr [rcx + 0x28], r14"), (0x38D6F8, "cmp", "dword ptr [rdi + 0xbc], 0"),
        (0x38AB2A, "call", "0x38e270"), (0x38AC17, "cmp", "qword ptr [rcx + 0x28], 0"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, option=dict(name="reorder-data-algo", mode="funcs", value=1),
                fixtures=["function counts, quality words and basic-block fragments",
                          "typed memory annotations and BinaryData symbol and parent tables",
                          "runtime locks, allocation and byte movement"])


class ReorderDataFunctionProbe(ReorderDataRankProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*tuple(RANGES.values())[:-1], *SUPPORT),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1753EF8, 0x1753EFC),), UC_PROT_READ, reuse_pages=True)
        for address, callback in ((0x38A730, self.read_uses), (BEFORE_RANK, self.read_scores)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) in (BUILDER + 0x198, self.context + 0x328) and not self.locked
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) in (BUILDER + 0x198, self.context + 0x328) and self.locked
        self.locked = False

    def nodes(self, head):
        pending = [self.get(head + 8, "Q")[0]]
        nodes = []
        while pending:
            node = pending.pop()
            if node == head:
                continue
            assert len(nodes) < len(ITEMS)
            left, _, right = self.get(node, "3Q")
            pending.extend((left, right))
            nodes.append(node)
        return nodes

    def read_uses(self, uc, address, size, data):
        frame = uc.reg_read(UC_X86_REG_RBP)
        head, count = self.get(frame - 0x59, "2Q")
        keys = {self.keys[self.get(node + 0x20, "Q")[0]] for node in self.nodes(head)}
        assert len(keys) == count
        self.uses.append(sorted(keys))

    def read_scores(self, uc, address, size, data):
        frame = uc.reg_read(UC_X86_REG_RBP)
        head, count = self.get(frame - 0x79, "2Q")
        self.scores = {self.keys[key]: weight for key, weight in
                       (self.get(node + 0x20, "2Q") for node in self.nodes(head))}
        assert len(self.scores) == count

    def prepare_profile_blocks(self, function, objects, rows, cold):
        blocks = self.reserve(8 * len(rows))
        self.put(function + 0x3E0, "Q2I", blocks, len(rows), len(rows))
        for i, names in enumerate(rows):
            block, code, operands = (self.reserve(size) for size in (0xC0, 0x30, 0x80))
            self.put(blocks + 8 * i, "Q", block)
            self.put(block, "3Q", code, code + 0x20, code + 0x20)
            self.put(block + 0xBC, "I", cold if i == 2 else 0)
            decoded = ((REGISTER, RAX), (REGISTER, RCX), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 8), (REGISTER, 0))
            if names is not None:
                owner, records = self.reserve(0x20), self.reserve(24 * len(names))
                self.put(owner + 0x10, "Q2I", records, len(names), len(names))
                decoded += ((MARKER, 0), (IMMEDIATE, (ANNOTATION_TAG << 56) | owner))
                for j, name in enumerate(names):
                    self.put(records + 24 * j, "3Q", objects.get(name, 0), 0x100 + j, (0, 17, 0xFFFFFFFF)[j % 3])
            self.put_instruction(code, operands, 0x9F0, 0, 0x101000 + i * 4, decoded)

    def rank_functions(self, items, profiles, cold, known_code):
        self.context, state, result, section, objects = self.prepare_rank(items, SECTION_BASE)
        tree = self.reserve(0xF00)
        functions = put_address_tree(self, tree, ((0x101000, 0), (0x102000, 0)), stride=0x500)
        self.put(self.context + 0xB0, "2Q", tree, len(profiles))
        self.put(self.context + 0x3E8, "Q", BUILDER)
        for function, rows, (count, quality) in zip(functions.values(), USE_ROWS, profiles, strict=True):
            self.put(function + 0x1A8, "QI", count, quality)
            self.prepare_profile_blocks(function, objects, rows, cold)

        symbols = self.reserve(8 * len(items))
        for i, item in enumerate(items):
            slot = symbols + 8 * i
            self.put(slot, "Q", self.reserve(0x10))
            self.put(objects[item.name] + 0x10, "Q", slot)
        symbol_map = self.context + 0x2E8
        self.seed_pointer_table(symbol_map)
        if known_code:
            slot, = self.get(objects["known_code"] + 0x10, "Q")
            symbol, = self.get(slot, "Q")
            self.insert_count(symbol_map, symbol, functions[0x102000], self.reserve(8), self.reserve(0x10))
        self.seed_profile_name()
        self.keys = {pointer: name for name, pointer in objects.items()}
        self.uses, self.scores = [], None
        self.put(self.stack_pointer + 0x28, "Q", self.context + 0xB0)
        at = self.call(RANK, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, result),
                              (UC_X86_REG_R8, self.context), (UC_X86_REG_R9, section)), count=650_000)
        assert at == result and not self.locked and self.scores is not None
        return self.uses, self.scores, self.read_rank(result, objects)


def expected_functions(items, profiles, cold, known_code):
    scores, uses = {}, []
    for rows, (count, quality) in zip(USE_ROWS, profiles, strict=True):
        if count == UNKNOWN_COUNT or quality != VALID_QUALITY:
            continue
        eligible = {name for row in (rows[:2] if cold else rows[:3]) for name in row if name is not None}
        uses.append(sorted(eligible))
        for obj in sorted(eligible):
            if known_code and obj == "known_code":
                continue
            parent = "root" if obj in ("child_a", "child_b") else obj
            scores[parent] = (scores.get(parent, 0) + count) & UNKNOWN_COUNT

    _, ranked, sizes = expected_rank(items)
    source_order = {item.name: i for i, item in enumerate(items)}
    ranked.sort(key=lambda row: (-scores.get(row[0], 0), -float(row[1]) / float(row[2]), source_order[row[0]]))
    split = sum(scores.get(name, 0) > 0 for name, _, _ in ranked)
    return uses, scores, (split, ranked, sizes)


def compare(image):
    probe = ReorderDataFunctionProbe(image)
    profiles = ((91, VALID_QUALITY), (23, VALID_QUALITY), (0, VALID_QUALITY), (UNKNOWN_COUNT, VALID_QUALITY),
                (91, 0x3F7FFFFF), (91, 0x7FC00000), (0x8000000000000100, VALID_QUALITY))
    cases, rows, witnesses = 0, 0, []
    for items, left, right, cold, known_code in product((ITEMS, ITEMS[::-1]), profiles, profiles, (0, 3), (False, True)):
        observed = probe.rank_functions(items, (left, right), cold, known_code)
        assert observed == expected_functions(items, (left, right), cold, known_code), (left, right, cold, known_code, observed)
        cases += 1
        uses, scores, (split, ordered, _) = observed
        rows += len(ordered)
        if items == ITEMS and cold and (left, right) in ((profiles[0], profiles[1]), (profiles[4], profiles[0]),
                                                        (profiles[-1], profiles[-1])):
            witnesses.append(dict(profiles=(left, right), known_code=known_code, uses=uses, scores=scores,
                                  split=split, order=ordered))
    return dict(cases=cases, rows=rows, witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
