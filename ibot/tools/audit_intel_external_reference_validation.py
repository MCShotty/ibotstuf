"""Replay Intel's instruction-boundary checks for references into a function."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_jump_validation import BC, ENTRY_SP, FUNCTION, RETURN, JumpTableValidationProbe
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import map_ranges


CHECK, WARNING, FINISH_WARNING = 0x2A3DA0, 0x2A401F, 0x2A4153
OPTIONS = (
    ("aggregate-only", 0x2218668, 0x21CDF0, 0x21CE08, 0x21CE78),
    ("use-old-text", 0x2217370, 0x21ECC0, 0x21ECD8, 0x21ED48),
    ("strict", 0x2218260, 0x21E9E0, 0x21E9F8, 0x21EA68),
)
CODE = bytes.fromhex("b8 07 00 00 00 75 02 90 c3 c3")
RANGES = {
    "validate_references_to_local_labels": (CHECK, 0x2A4197),
    "ignore_function": (0x2A12C0, 0x2A149C),
    "preserve_decoded_state_mode": (0x56ED40, 0x56ED63),
    "clear_decoded_state": (0x2986C0, 0x298843),
    "clear_instruction_tree": (0x2AAC40, 0x2AAD26),
    "destroy_instruction_subtree": (0x2B1DD0, 0x2B1E52),
    "swap_and_clear_pair_vector": (0x2964F0, 0x296663),
    "record_local_symbol_in_context": (0x2AEA50, 0x2AECF4),
}
CALLER = (0x16617C, 0x16619E)


def observe(path, image):
    settings = {name: (start, name_load + 7) for name, _, start, _, name_load in OPTIONS}
    code, ranges = observe_instruction_ranges(path, image, {**RANGES, **settings, "validate_then_bind_tables": CALLER})
    assert read_rva(image, rip_target(code[0x2A403D], 1), 0x4A) == (
        b"BOLT-WARNING: reference in the middle of instruction detected in function "
    )
    for name, flag, _, store, name_load in OPTIONS:
        assert image.get_string_at_rva(rip_target(code[name_load], 1)) == name.encode("ascii")
        assert rip_target(code[store], 0) == flag and code[store].operands[1].imm == 0
    for site, operands in (
        (0x166183, hex(CHECK)), (0x16618B, "0x2a41a0"), (0x166190, "byte ptr [r13 + 0x121], 0"),
        (0x2A3E7B, "byte ptr [rbp + 0xf8], 0"), (0x2A4166, "0x2a12c0"),
        (0x2A1480, "word ptr [rsi + 0xf8], 0x100"), (0x2A148F, "byte ptr [rsi + 0xf9], 1"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ExternalReferenceChecks:
    def install_external_reference_checks(self, image):
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for page in {flag & -0x1000 for _, flag, *_ in OPTIONS}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_warning, begin=WARNING, end=WARNING)

    def stop_warning(self, vm, _address, _size, _data):
        self.warning = vm.reg_read(x86.UC_X86_REG_R15)
        vm.emu_stop()

    def seed_instruction_tree(self, owner, offsets):
        head, *nodes = (self.reserve(0x48) for _ in range(len(offsets) + 1))
        fields = put_address_tree(self, head, ((offset, 0) for offset in offsets), stride=0x50)
        assert set(nodes) == {field - 0x28 for field in fields.values()}
        for node in nodes:
            self.put(node + 0x38, "Q", node + 0x48)
        self.put(owner + 0x2F0, "2Q", head, len(nodes))
        return head, nodes

    def seed_references(self, owner, references):
        head = self.reserve(NODE_SIZE * (1 + len(references)))
        symbols = {offset: self.reserve(0x30) for offset, _ in references}
        put_address_tree(self, head, symbols.items())
        self.put(owner + 0x2E0, "2Q", head, len(symbols))
        self.seed_reference_map(owner, references, symbols)
        return symbols

    def seed_reference_map(self, owner, references, symbols):
        capacity = 8
        rows = [(0xFFFFFFFFFFFFF000, 0)] * capacity
        for offset, value in references:
            if value is None:
                continue
            label = symbols[offset]
            slot = ((label ^ (label >> 5)) >> 4) & (capacity - 1)
            step = 1
            while rows[slot][0] != 0xFFFFFFFFFFFFF000:
                slot = (slot + step) & (capacity - 1)
                step += 1
            rows[slot] = (label, value)
        table = self.reserve(16 * capacity)
        self.put(table, f"{2 * capacity}Q", *(word for row in rows for word in row))
        self.put(owner + 0xE0, "Q2II", table, sum(value is not None for _, value in references), 0, capacity)

    def seed_context_symbol_set(self):
        sentinel, buckets = self.reserve(0x18), self.reserve(0x80)
        self.put(sentinel, "2Q", sentinel, sentinel)
        self.put(buckets, "16Q", *([sentinel] * 16))
        self.put(BC + 0x280, "f4x7Q", 1.0, sentinel, 0, buckets, buckets + 0x80, buckets + 0x80, 7, 8)
        return sentinel


class ExternalReferenceProbe(ExternalReferenceChecks, JumpTableValidationProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_external_reference_checks(image)

    def replay(self, boundaries, references, available, relocations, alternate, settings):
        owner = self.prepare(b"", relocations=((), ()) if relocations else None)
        self.put(owner + 0x60, "2Q", FUNCTION, len(CODE))
        self.put(owner + 0x2B, "B", 1)
        self.put(owner + 0xF8, "2B", available, 0)
        self.put(BC + 0x42A, "B", alternate)
        for (_, flag, *_), value in zip(OPTIONS, settings, strict=True):
            self.put(flag, "B", value)
        original_head, nodes = self.seed_instruction_tree(owner, boundaries)
        symbols = self.seed_references(owner, references)
        pairs = []
        for offset in (0x2C0, 0x2D0):
            storage = self.reserve(0x10)
            self.put(storage, "2I", 5, 8)
            self.put(owner + offset, "Q2I", storage, 1, 2)
            pairs.append(storage)
        sentinel = self.seed_context_symbol_set()

        self.warning = None
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(x86.UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(x86.UC_X86_REG_RCX, owner)
        self.machine.emu_start(CHECK, RETURN, count=20000)
        if self.warning is not None:
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == WARNING
            self.machine.emu_start(FINISH_WARNING, RETURN, count=20000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
        live, ignored = self.get(owner + 0xF8, "2B")
        state, = self.get(owner + 0x2B, "B")
        head, count = self.get(owner + 0x2F0, "2Q")
        disposed = state == 0
        assert count == (0 if disposed else len(boundaries))
        assert (head == original_head) == (not disposed)
        assert all((row in self.allocations) == (not disposed) for row in (original_head, *nodes))
        assert all(row in self.allocations for row in pairs)
        vectors = tuple(self.get(owner + offset, "Q2I") for offset in (0x2C0, 0x2D0))
        assert vectors == tuple((storage, int(not disposed), 2) for storage in pairs)
        found, pointer = set(), self.get(sentinel, "Q")[0]
        while pointer != sentinel:
            following, _, symbol = self.get(pointer, "3Q")
            assert symbol not in found and len(found) < len(symbols)
            found.add(symbol)
            pointer = following
        assert self.get(BC + 0x290, "Q") == (len(found),)
        assert found == (set(symbols.values()) if disposed else set())
        return live, ignored, disposed, self.warning, len(found)


def compare(image):
    probe, decoder = ExternalReferenceProbe(image), NativeX86Decoder(image)
    decoder.load(CODE)
    boundaries, cursor = [], 0
    while cursor < len(CODE):
        status, inst = decoder.decode(cursor, len(CODE) - cursor, FUNCTION)
        assert status == 0 and inst.size > 0
        boundaries.append(cursor)
        cursor += inst.size
    assert boundaries == [0, 5, 7, 8, 9]
    references = ((), ((1, None),), ((1, 0),), ((0, 1),), ((5, 1),), ((1, 1),), ((10, 1),), ((5, 1), (6, 1), (9, 1)))
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for refs, available, relocs, alternate, settings in product(references, (0, 1), (0, 1), (0, 1), product((0, 1), repeat=3)):
        actual = probe.replay(boundaries, refs, available, relocs, alternate, settings)
        referenced = bool(available and any(value for _, value in refs))
        warning = next((offset for offset, value in refs if value and offset not in boundaries), None) if referenced else None
        expected_ignore = bool(relocs and warning is not None)
        preserve = not settings[0] and any(settings[1:])
        disposed = expected_ignore and not preserve
        live = available and warning is None and (not referenced or relocs or alternate)
        assert actual == (live, expected_ignore, disposed, warning, len(refs) if disposed else 0), (refs, actual)
        totals.update(replays=1, warnings=warning is not None, ignored=expected_ignore, cleared_decoded_state=disposed,
                      preserved_decoded_state=expected_ignore and preserve, recorded_symbols=actual[-1])
        snapshot = dict(refs=refs, relocations=relocs, alternate=alternate, settings=settings, available=available, result=actual)
        digest.update(repr(snapshot).encode("ascii"))
        witnesses.setdefault(f"{available}_{relocs}_{alternate}_{actual[0]}_{expected_ignore}_{disposed}_{warning}", snapshot)
    return dict(boundaries=boundaries, totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), fixtures=["native decoded x64 instruction boundaries",
                  "supplied local labels, reference map, and relocation context", "warning formatting skipped after recording the native warning branch"],
                  options={name: dict(rva=flag, default=False) for name, flag, *_ in OPTIONS}, comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
