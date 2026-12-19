"""Replay the native producer of the third translation relocation vector."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RCX

from ibot.reference.translation_metadata import callsite_relocations, callsite_span_fits
from .audit_intel_function_data import LABELS, TARGETS, FunctionData
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_call_candidates import ENTRY_SP, HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_translation_metadata import TranslationMetadataProbe
from .audit_intel_x86_shortening import map_ranges


CONSTRUCT, PRODUCE = 0x19DDF0, 0x19DEE0
CHECK_SPAN, SPAN_FITS = 0x19E280, 0x19E2B4
SPAN_TOO_FAR_FORWARD, SPAN_TOO_FAR_BACKWARD = 0x19E5E6, 0x19E5CD
DATA, ORIGINAL_BASE = 0x5810000, 0x5840000
CONTEXT, FUNCTION_MAP, DECODED_LIST, RECORDED_LIST, FUNCTION_TREE, METADATA_TREE = (
    DATA + offset for offset in (0, 0x100, 0x200, 0x300, 0x1000, 0x2000)
)
RANGES = {
    "bind_callsite_inputs_and_image_bases": (CONSTRUCT, 0x19DE6A),
    "form_original_callsite_relocations": (PRODUCE, 0x19E5CD),
}
SUPPORT = {
    "collect_grouped_callsites": (0x1F3DD0, 0x1F43FC),
    "insert_target_membership": (0x16D7B0, 0x16D8D7),
    "release_grouped_callsites": (0x16DE40, 0x16DF05),
    "destroy_membership_and_callsite_storage": (0x16E820, 0x16EA50),
    "rebalance_target_membership": (0x16F160, 0x16F372),
    "allocate_group_index": (0x76690, 0x768AB),
    "redistribute_group_index": (0x175B40, 0x175EAF),
    "replace_group_index_storage": (0xEF5E0, 0xEF7B0),
    "ceil_group_load_factor": (0x1706EA0, 0x1706F34),
}
READ_ONLY = ((0x1753EF8, 0x1753F04), (0x1ECD750, 0x1ECD78C))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x19DE4C, "mov", "qword ptr [r10 + 0x68], rdx"), (0x19DE50, "mov", "qword ptr [r10 + 0x70], r8"),
        (0x19DFA2, "call", "0x16d7b0"), (0x19E1A7, "mov", "r8, qword ptr [rcx + 0x50]"),
        (0x19E200, "cmp", "byte ptr [rdx + rcx + 0x30], 0"), (0x19E243, "add", "qword ptr [rbp + 0x90], 0xc0"),
        (0x19E3BE, "call", "0xd4630"), (0x19E4F1, "movsxd", "rax, dword ptr [rsi + 1]"),
        (0x19E4F8, "add", "rax, 5"), (0x19E4FC, "cmp", "rax, qword ptr [rbp + 0x78]"),
        (0x19E56B, "call", "0xd4630"), (0x19E570, "jmp", "0x19e4e0"),
        (0x19E28D, "shr", "rax, 0x1f"), (0x19E293, "jmp", "0x19e5e6"),
        (0x19E2A6, "add", "rax, 5"), (0x19E2AE, "jne", "0x19e5cd"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    support = {name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
               for name, (start, end) in SUPPORT.items()}
    constants = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in READ_ONLY}
    return dict(ranges=ranges, support=support, constants=constants,
                synthetic_inputs=["original and translated function address maps",
                                                                 "decoded bytes, callsite associations and eligible metadata flags",
                                                                 "runtime allocation and memory copying"])


class CallsiteRelocationProbe(TranslationMetadataProbe):
    code_ranges = {**TranslationMetadataProbe.code_ranges, **RANGES,
                   **{name: span for name, span in SUPPORT.items() if span[0] & -0x1000 != 0x16D000}}

    def __init__(self, image):
        super().__init__(image)
        for start, end in SUPPORT.values():
            if start & -0x1000 == 0x16D000:
                self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(DATA, 0x4000)
        self.machine.mem_map(ORIGINAL_BASE, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, READ_ONLY, UC_PROT_READ)

    def put_calls(self, container, calls):
        head = self.reserve(0x20 * (len(calls) + 1))
        nodes = [head + 0x20 * (i + 1) for i in range(len(calls))]
        self.put(head, "2Q", nodes[0] if nodes else head, nodes[-1] if nodes else head)
        for index, (source, target) in enumerate(calls):
            pointer = nodes[index]
            following = nodes[index + 1] if index + 1 < len(nodes) else head
            self.put(pointer, "4Q", following, pointer - 0x20, ORIGINAL_BASE + source, ORIGINAL_BASE + target)
        self.put(container + 8, "2Q", head, len(nodes))

    def produce(self, functions, decoded_calls, recorded_calls, flags, *, output_base, prefix):
        targets = []
        for index, (original, translated) in enumerate(functions):
            value = self.reserve(0x18)
            self.put(value, "3Q", ORIGINAL_BASE + original, 0, output_base + translated)
            targets.append((index, value))
        put_address_tree(self, FUNCTION_TREE, targets)
        self.put(FUNCTION_MAP, "2Q", FUNCTION_TREE, len(functions))
        for source, _, actual in decoded_calls:
            self.put(ORIGINAL_BASE + source, "Bi", 0xE8, actual - source - 5)
        self.put_calls(DECODED_LIST, tuple((source, target) for source, target, _ in decoded_calls))
        self.put_calls(RECORDED_LIST, recorded_calls)
        metadata = self.reserve(0x68 * len(flags)) if flags else 0
        rows = []
        for index, (address, admitted) in enumerate(flags.items()):
            rows.append((address, index))
            self.put(metadata + 0x68 * index + 0x30, "B", admitted)
        put_address_tree(self, METADATA_TREE, rows)
        self.put(WRITER + 0x50, "3Q", METADATA_TREE, len(rows), metadata)
        self.seed_relocations(0xC0, prefix)
        self.put(ENTRY_SP + 0x28, "2Q", RECORDED_LIST, DECODED_LIST)
        assert self.invoke(CONSTRUCT, CONTEXT, ORIGINAL_BASE, output_base, FUNCTION_MAP) == CONTEXT
        assert self.get(CONTEXT + 0x50, "5Q") == (FUNCTION_MAP, RECORDED_LIST, DECODED_LIST, ORIGINAL_BASE, output_base)
        before = set(self.allocations)
        existing = self.get(WRITER + 0xC0, "Q")[0]
        self.invoke(PRODUCE, CONTEXT, WRITER)
        start, _, limit = self.get(WRITER + 0xC0, "3Q")
        storage = self.get(start - 8, "Q")[0] if limit - start >= 0x1000 else start
        assert set(self.allocations) == (before - {existing}) | ({storage} if storage else set())
        return tuple(self.data_rows(WRITER + 0xC0))


def cases():
    yield (), (), (), {}, -1, ()
    yield ((0x1000, 0x4000),), (
        (0x3000, 0x1000, 0x1000), (0x3010, 0x1000, 0x1100), (0x400, 0x1000, 0x1000), (0x3020, 0x1000, 0x1000),
    ), ((0x2000, 0x1000), (0x400, 0x1000), (0x2010, 0x1100)), {0x1000: 1}, 1, ()
    rng = random.Random(0x19DDF0)
    existing = (6, 0, 1, 0x500, 0x80, 0x81, 2)
    for count in (1, 3, 6, 11, 17):
        for variant in range(12):
            originals = [0x1000 + 0x40 * i for i in range(count)]
            rng.shuffle(originals)
            functions = tuple((address, 0x2000 + rng.randrange(0x7000)) for address in originals)
            flags = {address: rng.randrange(2) for address in originals if rng.randrange(4)}
            decoded = []
            recorded = []
            for index in range(count * (variant % 4)):
                target = rng.choice(originals)
                actual = target if rng.randrange(3) else target + 4
                decoded.append((0x4000 + 8 * index, target, actual))
                recorded.append((0x3900 + 8 * index, rng.choice(originals + [0x12000])))
            rng.shuffle(decoded)
            rng.shuffle(recorded)
            yield functions, tuple(decoded), tuple(recorded), flags, (-1 if variant % 2 else 1), ((existing,) if variant % 3 else ())


def compare(image):
    probe = CallsiteRelocationProbe(image)
    totals = dict(cases=0, decoded_candidates=0, recorded_candidates=0, matched_decoded_calls=0,
                  admitted_recorded_calls=0, emitted_relocations=0, native_rows_in_final_buffers=0, mixed_buffers=0,
                  span_checks=0, span_rejections=0)
    limit = 1 << 31
    for original, displacement in product((1 << 36, 1 << 40, 1 << 48),
                                          (-limit-1, -limit, -limit+3, -limit+4, -limit+5, -limit+6,
                                           -6, -5, -1, 0, 1, 4, 5, limit-2, limit-1, limit, limit+1)):
        translated = original + displacement
        fits = callsite_span_fits(original, translated)
        rejected = SPAN_TOO_FAR_FORWARD if displacement > 0 else SPAN_TOO_FAR_BACKWARD
        probe.run_span(CHECK_SPAN, SPAN_FITS if fits else rejected,
                       ((UC_X86_REG_RCX, original), (UC_X86_REG_R13, translated)), instruction_limit=40)
        totals["span_checks"] += 1
        totals["span_rejections"] += not fits
    digest = hashlib.sha256()
    data = (FunctionData(3, TARGETS, LABELS), FunctionData(1, TARGETS, LABELS + 0x40))
    for functions, decoded, recorded, flags, direction, prefix in cases():
        probe.cursor, probe.allocations = HEAP, {}
        mixed = totals["cases"] % 4 == 0
        if mixed:
            *_, layout, trampolines, _ = probe.emit(data, flag=1, first_map=True, prefix=7, initial_capacity=0, asm_flag=0)
            layout, trampolines = tuple(layout), tuple(trampolines)
        else:
            layout, trampolines = (), ()
            probe.seed_relocations(0xF0, layout)
            probe.seed_relocations(0xD8, trampolines)
        eligible = {address for address, flag in flags.items() if flag}
        output_base = ORIGINAL_BASE + direction * 0x200000
        rows = probe.produce(functions, decoded, recorded, flags, output_base=output_base, prefix=prefix)
        expected = callsite_relocations(functions, decoded, recorded, eligible)
        assert rows == prefix + expected, (functions, decoded, recorded, flags, rows, expected)
        buffer = probe.serialize((layout, trampolines, rows), (), (None, None), 16 if mixed else 0x400)
        digest.update(struct.pack("<I", len(buffer)))
        digest.update(buffer)
        totals["cases"] += 1
        totals["decoded_candidates"] += len(decoded)
        totals["recorded_candidates"] += len(recorded)
        totals["matched_decoded_calls"] += sum(claimed == target for _, claimed, target in decoded)
        totals["admitted_recorded_calls"] += sum(target in eligible for _, target in recorded)
        totals["emitted_relocations"] += len(expected)
        totals["native_rows_in_final_buffers"] += len(expected) + len(layout) + len(trampolines)
        totals["mixed_buffers"] += mixed
    return dict(**totals, serialized_payload_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
