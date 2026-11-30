"""Follow native code references from resolution to secondary function entry points."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_fh4_writer_binding import RANGES as LABEL_RANGES
from .audit_intel_icp_jump_registry import DATA_SYMBOL
from .audit_intel_icp_jump_validation import BC, DATA, ENTRY_SP, FUNCTION, FUNCTION_TREE, RETURN, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reference_table_resolution import RESOLVE, RESULT, ReferenceTableProbe
from .audit_intel_x86_shortening import map_ranges


ENQUEUE, PROCESS, SECONDARY_ENTRY = 0x291900, 0x2FF1E0, 0x29CED0
WARNING, AFTER_WARNING = 0x2FF2D1, 0x2FF479
RANGES = {
    "enqueue_target_for_later_processing": (ENQUEUE, 0x291984),
    "resolve_cross_function_code_reference": (0x2FE09D, 0x2FE0E8),
    "enqueue_from_reference_resolution": (0x2FE210, 0x2FE265),
    "process_queued_code_references": (PROCESS, 0x2FF52B),
    "call_post_decode_reference_processor": (0x1663F2, 0x166406),
    **{name: LABEL_RANGES[name] for name in (
        "find_local_symbol", "create_secondary_entry", "find_secondary_entry", "associate_secondary_entry",
    )},
}
ARENA = 0x5700000
DATA_TREE, ALIAS_OBJECTS, SYMBOLS, LOCAL_TREES, MAPS, PARENTS, ALIAS_LIST, ALIAS_BUCKETS = (
    ARENA + offset for offset in (0, 0x400, 0xA00, 0xD00, 0x1100, 0x1500, 0x1600, 0x1700)
)
NORMAL, FRAGMENT = TABLE + 0x20, TABLE + 0x60
OFFSETS = (4, 7)
EMPTY = 0xFFFFFFFFFFFFF000


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x2FF2EF], 1)) == (
        b"BOLT-WARNING: interprocedural reference between unrelated fragments: "
    )
    for site, operands in (
        (0x166401, hex(PROCESS)), (0x291945, "qword ptr [rax + 0x18], rsi"),
        (0x2FE0CA, "0x2fe210"), (0x2FE248, "qword ptr [r14 + 0x628]"),
        (0x2FF251, "byte ptr [rbp + 0xf9], 0"), (0x2FF25A, "byte ptr [r15 + 0x42a], 0"),
        (0x2FF274, "0x2f9d70"), (0x2FF2A5, "0x291ab0"), (0x2FF485, hex(SECONDARY_ENTRY)),
        (0x2FF4B8, "0x3ba304"), (0x2FF4DA, "qword ptr [r15 + 0x628], rdi"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ReferenceQueueProbe(ReferenceTableProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for site, callback in ((WARNING, self.note_warning), (SECONDARY_ENTRY, self.note_entry)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def note_warning(self, vm, _address, _size, _data):
        self.warnings.append(tuple(vm.reg_read(reg) for reg in (
            x86.UC_X86_REG_RBP, x86.UC_X86_REG_RSI, x86.UC_X86_REG_R14,
        )))
        vm.emu_stop()

    def note_entry(self, vm, _address, _size, _data):
        self.visits.append((vm.reg_read(x86.UC_X86_REG_RCX), vm.reg_read(x86.UC_X86_REG_RDX)))

    def seed_functions(self, ignored, alternate, related, *, label_offsets=OFFSETS):
        self.setup(b"\x90" * 0x100, data_name=b"text_fixture", code=True, section_prefix=0)
        self.initialize_flags()
        self.machine.mem_write(ARENA, bytes(0x2000))
        self.put(BC + 0x42A, "B", alternate)
        self.functions = put_address_tree(self, FUNCTION_TREE, ((FUNCTION, 0), (NORMAL, 0), (FRAGMENT, 0)), stride=0x500)
        assert self.functions[FUNCTION] == self.owner
        self.put(self.owner + 0xF9, "B", ignored)
        self.put(self.functions[FRAGMENT] + 0x104, "B", 1)
        self.put(PARENTS, "Q", self.owner if related else self.functions[NORMAL])
        self.put(self.functions[FRAGMENT] + 0x150, "2Q2I", PARENTS, PARENTS, 0, 1)
        data = [(TABLE, DATA)]
        self.labels = {}
        for index, (start, owner) in enumerate(self.functions.items()):
            self.put(owner + 0x60, "2Q", start, 0x18)
            self.put(owner + 0xA0, "Q", BC)
            tree, dense = LOCAL_TREES + index * 0x100, MAPS + index * 0x100
            self.put(owner + 0xE0, "Q3I", dense, 0, 0, 16)
            self.put(dense, "32Q", *((EMPTY, 0) * 16))
            keys = []
            if start != FUNCTION:
                for offset in label_offsets:
                    slot = len(data) - 1
                    entry, label, alias = ALIAS_OBJECTS + 0x80 * slot, SYMBOLS + 0x60 * slot, SYMBOLS + 0x60 * slot + 0x30
                    keys.append((offset, label))
                    data.append((start + offset, entry))
                    self.labels[owner, offset] = label, alias
                    self.put(entry + 0x8, "2Q", DATA, entry + 0x60)
                    self.put(entry + 0x30, "2Q", start + offset, 0)
                    self.put(entry + 0x60, "Q", alias)
            put_address_tree(self, tree, keys)
            self.put(owner + 0x2E0, "2Q", tree, len(keys))
        put_address_tree(self, DATA_TREE, data)
        self.put(BC + 0x2D8, "Q", DATA_TREE)
        self.put(BC + 0x2E8, "f4x7Q", 1.0, ALIAS_LIST, 0, ALIAS_BUCKETS, ALIAS_BUCKETS + 0x100, ALIAS_BUCKETS + 0x100, 15, 16)
        self.put(ALIAS_LIST, "2Q", ALIAS_LIST, ALIAS_LIST)
        self.put(ALIAS_BUCKETS, "32Q", *([ALIAS_LIST] * 32))
        self.sentinel = self.reserve(0x20)
        self.put(self.sentinel, "2Q", self.sentinel, self.sentinel)
        self.put(BC + 0x620, "2Q", self.sentinel, 0)
        self.visits, self.warnings = [], []

    def resolve_cross_reference(self, target):
        self.put(ENTRY_SP + 0x28, "B", 1)
        assert self.invoke(RESOLVE, BC, RESULT, target, self.owner) == RESULT
        expected = next((alias for (owner, offset), (_, alias) in self.labels.items()
                         if self.get(owner + 0x60, "Q")[0] + offset == target), DATA_SYMBOL)
        assert self.get(RESULT, "2Q") == (expected, target - TABLE if expected == DATA_SYMBOL else 0)

    def verify_queue(self, targets):
        assert self.get(BC + 0x628, "Q") == (len(targets),)
        previous, = self.get(BC + 0x620, "Q")
        current, = self.get(previous, "Q")
        for target in targets:
            assert self.allocations[current] == 0x20
            following, prior, owner, address = self.get(current, "4Q")
            assert (prior, owner, address) == (previous, self.owner, target)
            previous, current = current, following
        assert current == self.sentinel and self.get(self.sentinel + 8, "Q") == (previous,)

    def drain(self):
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(x86.UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(x86.UC_X86_REG_RCX, BC)
        self.machine.emu_start(PROCESS, RETURN, count=50_000)
        while self.machine.reg_read(x86.UC_X86_REG_RIP) == WARNING:
            self.machine.emu_start(AFTER_WARNING, RETURN, count=50_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
        self.verify_queue(())

    def verify_entries(self, expected):
        remaining = {self.sentinel}
        actual = set()
        node, = self.get(ALIAS_LIST, "Q")
        while node != ALIAS_LIST:
            assert node not in remaining and self.allocations[node] == 0x20
            remaining.add(node)
            node, _, alias, owner = self.get(node, "4Q")
            actual.add((owner, alias))
        assert set(self.allocations) == remaining
        assert actual == {(owner, self.labels[owner, offset][1]) for owner, offset in expected}
        assert self.get(BC + 0x2F8, "Q") == (len(expected),)
        for owner in self.functions.values():
            dense, count = self.get(owner + 0xE0, "QI")
            slots = (self.get(dense + index * 16, "2Q") for index in range(16))
            entries = {key: alias for key, alias in slots if key != EMPTY}
            selected = dict(self.labels[owner, offset] for address, offset in expected if address == owner)
            assert count == len(selected) and entries == selected


def compare(image):
    probe = ReferenceQueueProbe(image)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    targets = (NORMAL, NORMAL + 4, FRAGMENT + 7, NORMAL + 4, NORMAL + 7, FRAGMENT + 4,
               FRAGMENT, TABLE + 0x44, FRAGMENT + 0x18)
    for ignored, alternate, related, prebound, reverse in product((False, True), repeat=5):
        probe.seed_functions(ignored, alternate, related)
        seeded = {(probe.functions[start], 4) for start in (NORMAL, FRAGMENT)} if prebound else set()
        for owner, offset in sorted(seeded):
            assert probe.invoke(SECONDARY_ENTRY, owner, offset) == probe.labels[owner, offset][1]
        probe.visits.clear()
        for target in (0, FUNCTION + 8):
            probe.invoke(ENQUEUE, BC, probe.owner, target)
        ordered = targets[::-1] if reverse else targets
        for target in ordered:
            probe.resolve_cross_reference(target)
        probe.verify_queue((0, FUNCTION + 8, *ordered))
        live = not ignored or alternate
        visits = [(probe.functions[start], target - start) for target in ordered for start in (NORMAL, FRAGMENT)
                  if live and target - start in OFFSETS]
        warnings = [(probe.owner, probe.functions[FRAGMENT], target) for target in ordered
                    if live and not related and FRAGMENT <= target < FRAGMENT + 0x18]
        probe.drain()
        assert probe.visits == visits and probe.warnings == warnings
        new = set(visits) - seeded
        probe.verify_entries(set(visits) | seeded)
        probe.visits.clear()
        probe.warnings.clear()
        probe.drain()
        assert not probe.visits and not probe.warnings
        probe.verify_entries(set(visits) | seeded)
        totals.update(replays=1, queued_by_resolver=len(ordered), queue_controls=2, secondary_entry_calls=len(visits),
                      distinct_new_entries=len(new), warnings=len(warnings), empty_queue_replays=1)
        record = dict(ignored_source=ignored, alternate_mode=alternate, related_fragment=related, prebound=prebound,
                      reversed_queue=reverse, secondary_entries=[(probe.get(owner + 0x60, "Q")[0], ofs) for owner, ofs in visits],
                      warning_targets=[entry[2] for entry in warnings], new_entries=len(new))
        digest.update(repr(record).encode("ascii"))
        if not reverse and prebound:
            witnesses.append(record)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
                  components=["reference-table-resolution.json", "fh4-writer-binding.json"],
                  fixtures=["native reference resolver, queue insertion, and secondary-entry binding",
                            "supplied original function extents, local labels and data symbols",
                            "warning condition recorded before formatting"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
