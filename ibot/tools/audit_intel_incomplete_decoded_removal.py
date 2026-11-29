"""Trace Intel's incomplete-function queue through decoded graph removal."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSI

from ..reference.profile_records import BRANCH
from .audit_intel_filtered_function_removal import BASE, FunctionRemovalProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_incomplete_function_filter import Block, IncompleteFilterProbe, INSERT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


ENTRY, TRANSLATED_LOOKUP, DONE = 0x16775C, 0x16864C, 0x1698AC
RANGES = {
    "destroy_queued_decoded_graph_and_erase_its_index_node": (ENTRY, TRANSLATED_LOOKUP),
    "advance_to_next_address_after_translated_lookup_miss": (0x1697D0, DONE),
    "test_original_translated_lookup_result": (TRANSLATED_LOOKUP, 0x168660),
    "find_corresponding_translated_function": (0x2F9E40, 0x2FA03A),
    "queue_function_address": (INSERT, 0x16D8D8),
    "rebalance_queued_addresses": (0x16F160, 0x16F372),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x16775C, "r14, qword ptr [rbp + 0x140]"), (0x16778C, "rsi, qword ptr [r12 + 0x20]"),
        (0x167798, "rdi, qword ptr [rax + 0x258]"), (0x16794F, "0x3ba304"), (0x167B70, "0x133270"),
        (0x167E5A, "edx, 0x198"), (0x167EE0, "edx, 0x30"), (0x168647, "0x2f9e40"),
        (0x16864F, "0x1697d0"), (0x2F9E8A, "rax, [r8 + 0x28]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class IncompleteDecodedRemovalProbe(FunctionRemovalProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.note_lookup, begin=TRANSLATED_LOOKUP, end=TRANSLATED_LOOKUP)

    def note_lookup(self, vm, address, size, data):
        self.lookups.append((vm.reg_read(UC_X86_REG_RSI) - BASE, vm.reg_read(UC_X86_REG_RAX)))
        if self.stop_after_lookup:
            vm.emu_stop()

    def prepare_translated_index(self, context, engine, original_offsets, queued, translated_match):
        translation_head = self.reserve(0x100)
        alternate_head = self.reserve(0x30)
        translation = ((BASE + queued[0], 0),) if translated_match else ()
        translated = put_address_tree(self, translation_head, translation, stride=0x80)
        put_address_tree(self, alternate_head, ())
        self.put(context + 0xB0, "2Q", translation_head, len(translation))
        self.put(context + 0x2D8, "Q", alternate_head)
        return translated, set(), translated_match

    def destroy(self, functions, queued, *, translated_match=False):
        hot = tuple(start for start, *_ in functions)
        branches = b"".join(BRANCH.pack(0, 0, rva + 6, rva + 8, 21, 1) for rva in hot)
        filter_result = self.replay(0x1000, "", (), functions, branches, hot)
        assert filter_result["retained"] == hot
        index = self.read_index()
        engine, context = self.reserve(0x328), self.reserve(0x320)
        self.put(engine + 0x220, "Q", context)
        self.put(engine + 0x258, "Q", self.frame + 0xC0)
        self.put(self.frame + 0x1D0, "Q", engine)
        translated, translated_releases, self.stop_after_lookup = self.prepare_translated_index(
            context, engine, hot, queued, translated_match,
        )

        queue, key, result = (self.reserve(size) for size in (0x28, 8, 16))
        self.put(queue, "3QH", queue, queue, queue, 0x101)
        self.put(self.frame + 0x140, "2Q", queue, 0)
        self.insertions = 0
        vm = self.machine
        for rva in queued:
            self.put(key, "Q", BASE + rva)
            vm.reg_write(UC_X86_REG_R8, key)
            self.call(INSERT, self.frame + 0x140, result)
        assert self.get(self.frame + 0x148, "Q") == (len(queued),)

        self.lookups = []
        before = set(self.allocations)
        edges = self.read_tree(self.output + 0x20)
        expected = {key: value for key, value in index.items() if key not in queued}
        removed = translated_releases | {index[key][0] for key in queued}
        for rva in queued:
            removed.update(self.owned[rva])
        vm.reg_write(UC_X86_REG_RBP, self.frame)
        vm.emu_start(ENTRY, DONE, count=250000)
        assert vm.reg_read(UC_X86_REG_RIP) == (TRANSLATED_LOOKUP if self.stop_after_lookup else DONE)
        assert self.lookups == [(rva, translated.get(BASE + rva, 0)) for rva in queued]
        assert self.read_index() == expected and set(self.allocations) == before - removed
        assert self.read_tree(self.output + 0x20) == edges
        return dict(removed=list(queued), retained=list(expected), freed=len(removed), translated_match=translated_match)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    selector, probe = IncompleteFilterProbe(image), IncompleteDecodedRemovalProbe(image)
    starts = (0x100, 0x180, 0x200, 0x280, 0x300, 0x380, 0x400)
    functions = tuple((rva, rva + 16, ((rva, rva + 8, rva + 6), (rva + 8, rva + 16, rva + 13)), ((1,), ()))
                      for rva in starts)
    cases = []
    for selection, match in (((), False), (starts, False), (starts[::2], False), (starts[1::2], False),
                             ((starts[0],), True), ((starts[3],), True), ((starts[-1],), True)):
        candidate_cfg = [(rva, 2, (Block(("mov",)) if rva in selection else Block(("return",)),)) for rva in starts]
        result = selector.choose(candidate_cfg, (), 1)
        assert result["queue"] == list(selection)
        cases.append(probe.destroy(functions, result["queue"], translated_match=match))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(runs=len(cases), removed=sum(len(case["removed"]) for case in cases),
                                freed_allocations=sum(case["freed"] for case in cases)),
                fixtures=["native incomplete-function decisions replayed into the native removal queue",
                          "decoded functions and owned blocks and instructions", "translated lookup entries",
                          "the translated-match cases stop at the original lookup return"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
