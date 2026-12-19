"""Trace writer symbol registration and operand rewriting on promoted calls to emitted functions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.direct_call_image import original_guard_operand
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_function_data import FunctionDataProbe
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import MODULE_RVA, RVA, encodings
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_module_callsite_selection import FRAME, GPRS, STACK
from .audit_intel_promoted_multiblock_inlining import MultiblockModule
from .audit_intel_reorder_data_zero_relocation import MALLOC_ZERO
from .audit_intel_selected_call_rewrites import ADDRESS_TAG


class WriterSymbolModule(MultiblockModule):
    def __init__(self, image):
        super().__init__(image)
        self.vm.mem_write(self.base + MALLOC_ZERO, b"\xc3")
        self.vm.hook_add(UC_HOOK_CODE, self.calloc, begin=self.base + MALLOC_ZERO, end=self.base + MALLOC_ZERO)

    def calloc(self, vm, address, size, data):
        count, width = (vm.reg_read(arg) for arg in GPRS[:2])
        vm.reg_write(reg.UC_X86_REG_RAX, self.reserve(count * width))

    def empty_tree(self, address):
        head = self.reserve(0x30)
        put_address_tree(self, head, ())
        self.put(address, "2Q", head, 0)

    def mapping(self, address):
        head, count = self.get(address, "2Q")
        result = FunctionDataProbe.read_tree(self, head)
        assert len(result) == count
        return result

    def writer_span(self, start, end):
        self.vm.reg_write(reg.UC_X86_REG_RSP, STACK)
        self.vm.reg_write(reg.UC_X86_REG_RBP, FRAME)
        self.run(start, self.base + end)

    def prepare_symbols(self, original_base, emitted, *, extra_names=False, source_ranges=None, code_range=None):
        ctrl, fragment = self.reserve(0x480), self.reserve(0x80)
        self.put(ctrl + 0x218, "2Q", fragment, self.context)
        for offset in (0x248, 0x318, 0x328, 0x338):
            self.empty_tree(ctrl + offset)
        self.original_base, self.controller = original_base, ctrl
        # A COFF MCContext with a slab for newly interned symbols and expressions.
        mc, pool, asm = (self.reserve(n) for n in (0x820, 0x11000, 0x100))
        self.put(self.context + 0x360, "Q", mc)
        self.put(mc, "I", 3)
        self.put(mc + 0xb8, "Q", asm)
        self.put(mc + 0xe8, "2Q", pool + 0x8000, pool + 0x11000)
        self.put(mc + 0x5c0, "Q4IQ", 0, 0, 0, 0, 0x18, pool)
        self.put(mc + 0x7bb, "B", 1)
        self.put(pool + 8, "2Q", pool + 0x80, pool + 0x8000)
        section_rva, section_size = (MODULE_RVA, 0x1000) if code_range is None else code_range
        source = original_base + section_rva
        sections, absolute, code = (self.reserve(size) for size in (0x90, 0x150, 0x150))
        put_address_tree(self, sections, ((0, absolute), (source, code)), stride=0x30)
        self.put(self.context + 0x78, "2Q", sections, 2)
        self.put(absolute + 8, "16s2Q", b"<absolute>", 10, 15)
        self.put(code + 8, "16s2Q", b".text", 5, 15)
        self.put(code + 0x48, "2Q", source, section_size)
        self.empty_tree(self.context + 0x2d8)
        self.put(self.context + 0x2c0, "Q4I", 0, 0, 0, 0, 0x10)
        if source_ranges is None:
            source_ranges = dict(zip(self.owners, ((rva, 0x80) for rva in (MODULE_RVA, MODULE_RVA + 0x100, *RVA[:3])), strict=True))
        self.rvas = {f: start for f, (start, _) in source_ranges.items()}
        entries, primary, labels = {}, {}, {}
        self.emitted = tuple(f for f in self.owners if f in emitted)
        for f in self.owners:
            blocks = self.vector(f + 0x410)
            self.put(f + 0x60, "2Q", original_base + self.rvas[f], source_ranges[f][1])
            self.put(f + 0xf9, "B", int(f not in emitted))
            self.put(blocks[0] + 0x80, "I", 0)
            names, = self.get(f + 0x30, "Q")
            first, = self.get(names, "Q")
            if extra_names:
                names = self.reserve(16)
                self.put(names, "2Q", first, self.reserve(0x40))
                self.put(f + 0x30, "Q2I", names, 2, 2)
            if f in emitted:
                entries[blocks[0]], primary[first] = f, f
                labels.update((self.get(b + 0x70, "Q")[0], b) for b in blocks)
        self.put(FRAME + 0x290, "Q", self.context + 0xb0)
        self.put(FRAME + 0x3e0, "Q", ctrl)
        self.writer_span(0x15090c, 0x150dcc)
        self.primary = self.mapping(ctrl + 0x328)
        assert self.mapping(ctrl + 0x248) == entries and self.primary == primary
        assert self.mapping(ctrl + 0x338) == labels
        assert all(self.get(k, "Q") == (fragment,) for k in labels)
        return dict(registered_entries=len(entries), registered_primary_symbols=len(primary), registered_block_labels=len(labels))

    def change_annotations(self, mode):
        if mode == "set":
            return
        for f in self.emitted:
            for b in self.vector(f + 0x410):
                start, end = self.get(b, "2Q")
                for ptr in range(start, end, 32):
                    raw = self.read_row(ptr, False)
                    if raw.opcode != "MOV64ri" or raw.operands[1][0] != SYMBOL:
                        continue
                    operands = []
                    for kind, word in raw.operands:
                        if kind == IMMEDIATE and word >> 56 == ADDRESS_TAG:
                            if mode == "missing":
                                continue
                            assert mode == "false"
                            self.put((word & ((1 << 56) - 1)) + 8, "B", 0)
                        operands.append((kind, word))
                    self.write_row(ptr, raw._replace(operands=tuple(operands)))

    def rewrite_operands(self, *, local_tables=()):
        totals, aliases, evidence, expected_data = Counter(), {}, {}, {}
        self.source_symbols = {s: self.rvas[t.function] for s, t in self.symbols.items()}
        for f in self.emitted:
            for block in self.vector(f + 0x410):
                start, end = self.get(block, "2Q")
                before = {p: self.read_row(p) for p in range(start, end, 32)}
                pending = self.reserve(16)
                self.empty_tree(pending)
                self.put(FRAME + 0x1e8, "Q", block)
                self.put(FRAME + 0x3d0, "Q", pending)
                self.vm.reg_write(reg.UC_X86_REG_RDI, start)
                self.vm.reg_write(reg.UC_X86_REG_RSI, block)
                self.vm.reg_write(reg.UC_X86_REG_R13, FRAME + 0x2a0)
                self.writer_span(0x151534, 0x151450)
                queued = self.mapping(pending).keys()
                expected_queue = set()
                for ptr, previous in before.items():
                    current = self.read_row(ptr)
                    index = original_guard_operand(previous, ADDRESS_TAG)
                    totals["scanned_instructions"] += 1
                    if previous.opcode in ("JCC_1", "JMP_1", "JCC_4", "JMP_4", "CALL64pcrel32") or index == 4:
                        expected_queue.add(ptr)
                    if index == 4 and previous.operands[index][1] in local_tables:
                        assert previous == current
                        totals["local_table_loads"] += 1
                        continue
                    if index is None:
                        assert previous == current
                        if previous.opcode == "CALL64pcrel32":
                            target = previous.operands[0][1]
                            totals["direct_calls_to_emitted" if target in self.primary else "direct_calls_to_original"] += 1
                        elif previous.opcode == "MOV64ri" and previous.operands[1][0] == SYMBOL:
                            totals["unmarked_absolute_preserved"] += 1
                        continue
                    old = previous.operands[index][1]
                    kind, alias = current.operands[index]
                    assert kind == SYMBOL and alias != old and alias not in self.primary
                    operands = list(previous.operands)
                    operands[index] = SYMBOL, alias
                    assert current == previous._replace(operands=tuple(operands))
                    target = self.symbols[old].function
                    absolute = self.original_base + self.rvas[target]
                    assert self.get(alias + 0x18, "Q") == (absolute,)
                    assert self.get(alias, "Q") == self.get(self.controller + 0x218, "Q")
                    assert self.get(alias + 8, "I")[0] & 0x7000 == 0x1000
                    name, = self.get(alias - 8, "Q")
                    length, = self.get(name, "Q")
                    text = bytes(self.vm.mem_read(name + 0x18, length)).decode("ascii")
                    assert text == f"OriginalAddressAt0x{absolute:x}", (text, hex(absolute))
                    assert aliases.setdefault(absolute, alias) == alias
                    if index == 4:
                        expected_data[absolute] = alias
                    self.source_symbols[alias] = self.rvas[target]
                    totals["rewritten_rip_relative" if index == 4 else "rewritten_absolute"] += 1
                    totals["rewritten_to_emitted" if old in self.primary else "rewritten_to_original"] += 1
                    evidence.setdefault(text, dict(source_rva=self.rvas[target], target_emitted=old in self.primary,
                                                   opcode=previous.opcode, scheduled=ptr in queued))
                assert queued == expected_queue, (before, queued, expected_queue)
                totals["scheduled_instructions"] += len(queued)
        actual_data = self.mapping(self.context + 0x2d8)
        assert actual_data.keys() == expected_data.keys()
        for address, record in actual_data.items():
            assert self.get(record + 0x30, "Q") == (address,)
            names, = self.get(record + 0x10, "Q")
            assert self.get(names, "Q") == (expected_data[address],)
        totals.update(source_aliases=len(aliases), source_data_records=len(actual_data))
        self.original_address_aliases = aliases
        return totals, evidence


def audit(dll):
    sha, dispatch = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=WriterSymbolModule)
    vm = dispatch.module
    totals, examples, digest = Counter(), {}, hashlib.sha256()
    with TemporaryDirectory() as temp:
        _, describe = encodings(Path(temp))
        for base, relative, mask, inline in product((0x140000000, 0x7ffaa0004000), (False, True), (0, 1, 5, 7), (False, True)):
            modes = ("set",) if relative or mask != 7 else ("set", "false", "missing")
            for mode in modes:
                vm.shape, vm.nested, vm.prefix_call = "backedge", True, True
                settings = {"StaticBT": relative, "DoInline": inline}
                compare_setting(dispatch, "balanced", 99, False, settings, True, True, False, inline,
                                with_block_layout=True, describe=describe, verify_schedule=vm.verify_schedule)
                emitted = (*vm.owners[:2], *(f for i, f in enumerate(vm.owners[2:]) if mask & (1 << i)))
                registries = vm.prepare_symbols(base, emitted, extra_names=True)
                vm.change_annotations(mode)
                observed, names = vm.rewrite_operands()
                totals.update(registries)
                totals.update(observed)
                totals["modules"] += 1
                if mask == 5 and not inline:
                    examples.setdefault("relative" if relative else "absolute",
                                        dict(original_image_base=base, symbols=names, comparison=observed))
                digest.update(repr((base, relative, mask, inline, mode, registries, observed, names)).encode("ascii"))
    assert all(totals[k] for k in ("unmarked_absolute_preserved", "direct_calls_to_emitted", "direct_calls_to_original",
                                   "rewritten_to_emitted", "rewritten_to_original", "source_data_records"))
    return dict(sha256=sha, totals=totals, results_sha256=digest.hexdigest(), examples=examples,
                native_spans={"build_entry_and_label_maps": ["0x15090c", "0x150dcc"],
                              "scan_decoded_block": ["0x151534", "0x151450"],
                              "intern_original_address": "0x288100", "replace_operand": "0x30e350"},
                scope=["original writer map builder and instruction scan on the caller and retained callees",
                       "primary function symbols, physical block labels and original-address aliases",
                       "marked, false-valued and absent absolute annotations, RIP-relative memory operands and direct calls",
                       "additional function names, selected callee subsets and distinct source image bases"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
