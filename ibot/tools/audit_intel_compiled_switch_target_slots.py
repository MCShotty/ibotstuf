"""Follow optional switch target guards and their function-data records through both Intel writers."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.jump_tables import RelativeJumpTable, append_promotion_target_slots, stage_relative_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.x86_relaxation import x86_nop_padding
from .audit_intel_absolute_dispatch_writer import RelocationVisits
from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_compiled_pic_output import bind_switch, build_pic
from .audit_intel_compiled_pic_promotion import PicPromotion, measure_image, rebuild_guards, reorder_and_repair
from .audit_intel_compiled_switch_promotion import encode_switch
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data import EXIT, LOWER, POINTER_DATA, FunctionDataProbe
from .audit_intel_function_data_emission import (
    APPEND, APPENDED, FIXUP_VTABLE, INIT_RELOCATION_STATE, PREPARE, PREPARED, RELOCATION_FLAG, RESOLVE, RESOLVED,
)
from .audit_intel_guard_writer_symbols import MALLOC_ZERO, WriterSymbolModule
from .audit_intel_icp_jump_registers import MEMORY_OPTION, TARGET_OPTION
from .audit_intel_icp_profile_attachment import FRAME as STATIC_FRAME
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_module_callsite_selection import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import observe as observe_sequence
from .audit_intel_pic_table_emission import INIT_OPCODES, PIC_OPCODE
from .audit_intel_pic_table_lowering import DONE, START
from .audit_intel_profiled_pic_output import decode_pic, hardware_returns
from .audit_intel_profiled_switch_layout import SourceExecution, attach
from .audit_intel_shared_switch_promotion import SHARED
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_package_profile_records import RecordAttachmentProbe
from .intel_switch_cfg import NativeSwitchCFG


ACTIONS = (0, 1, 2, 3, 4, 5, 6, 0)
TRAFFIC = {
    "one_target": (35, 7, 7, 7, 3, 4, 2, 35, 4),
    "two_targets": SHARED["shared_second_at_cutoff"],
    "three_targets": SHARED["shared_third"],
    "three_indices": SHARED["after_three_singletons"],
}


class SlotWriterModule(PicPromotion):
    empty_tree = WriterSymbolModule.empty_tree
    mapping = WriterSymbolModule.mapping
    writer_span = WriterSymbolModule.writer_span
    calloc = WriterSymbolModule.calloc
    pointers = FunctionDataProbe.pointers

    def __init__(self, image):
        super().__init__(image)
        self.vm.mem_write(self.base + MALLOC_ZERO, b"\xc3")
        self.vm.hook_add(UC_HOOK_CODE, self.calloc, begin=self.base + MALLOC_ZERO, end=self.base + MALLOC_ZERO)
        # Keep the original resolver's diagnostic decision and observe the logger at its service boundary.
        for pc in (0x94010, 0x5A290):
            self.vm.mem_write(self.base + pc, b"\xc3")
            self.vm.hook_add(UC_HOOK_CODE, self.note_diagnostic, begin=self.base + pc, end=self.base + pc)

    def note_diagnostic(self, vm, pc, size, data):
        if pc == self.base + 0x94010:
            assert vm.reg_read(reg.UC_X86_REG_RCX) == FRAME + 0x2A0
            self.diagnostics.append(self.get(vm.reg_read(reg.UC_X86_REG_RSP), "Q")[0] - self.base)
            self.put(FRAME + 0x2C9, "B", 0)

    def span(self, start, end, *registers):
        for number, value in registers:
            self.vm.reg_write(number, value)
        self.writer_span(start, end)

    def register_targets(self, placed):
        ctrl, fragment = self.reserve(0x480), self.reserve(0x80)
        self.put(ctrl + 0x218, "2Q", fragment, self.context)
        for offset in (0x248, 0x318, 0x328, 0x338, 0x358):
            self.empty_tree(ctrl + offset)
        labels = {}
        for owner in self.owners:
            blocks = self.vector(owner + 0x410)
            selected = bool(blocks) and self.get(blocks[0] + 0x70, "Q")[0] in placed
            self.put(owner + 0xF9, "B", int(not selected))
            if selected:
                labels.update((self.get(b + 0x70, "Q")[0], b) for b in blocks)
        self.put(FRAME + 0x290, "Q", self.context + 0xB0)
        self.put(FRAME + 0x3E0, "Q", ctrl)
        self.writer_span(0x15090C, 0x150DCC)
        local = self.mapping(ctrl + 0x338)
        assert local == labels
        assert set(placed) == local.keys()
        assert not (self.mapping(ctrl + 0x328).keys() & set(self.slots().values()))
        for label, address in placed.items():
            self.put(label + 0x18, "Q", address)
        return ctrl

    def lower_records(self, ctrl, slots):
        blocks, data, meta = (self.reserve(0x40) for _ in range(3))
        self.empty_tree(meta)
        pool, asm = self.reserve(0x11000), self.reserve(0x80)
        self.put(self.mc + 0xE8, "2Q", pool, pool + 0x11000)
        self.put(self.mc + 0xB8, "Q", asm)
        registry, count = self.get(self.caller + 0x3A8, "2Q")
        assert count == 1
        self.put(FRAME + 0x278, "5Q", data, ctrl + 0x338, blocks, registry, meta)
        self.put(FRAME + 0x208, "Q", self.caller)
        self.writer_span(*INIT_OPCODES)
        self.span(START, DONE, (reg.UC_X86_REG_RAX, self.get(registry, "Q")[0]),
                  (reg.UC_X86_REG_RDI, FRAME + 0x2A0), (reg.UC_X86_REG_R13, FRAME + 0x2A0))
        table, = self.pointers(data)
        assert self.get(table + 0x70, "Q") == (self.table_symbol,)
        # Restore the function iterator and frame locals at the following function-data loop.
        self.put(FRAME + 0x3B8, "Q", self.caller - 0x28)
        self.put(FRAME + 0x3E0, "Q", ctrl)
        self.put(FRAME + 0x278, "5Q", data, ctrl + 0x338, blocks, registry, meta)
        self.put(FRAME + 0x240, "Q", FRAME + 0x250)
        self.span(LOWER, EXIT, (reg.UC_X86_REG_R12, FRAME + 0x230), (reg.UC_X86_REG_R13, FRAME + 0x2A0),
                  (reg.UC_X86_REG_R14, FRAME + 0x2A0), (reg.UC_X86_REG_R15, FRAME + 0x1E8), (reg.UC_X86_REG_XMM6, 0))
        table, *slot_blocks = self.pointers(data)
        lookup = self.mapping(ctrl + 0x338)
        assert self.pointers(blocks) == self.pointers(data) and lookup[self.table_symbol] == table
        first, end = self.get(table, "2Q")
        table_items = tuple(range(first, end, 32))
        for item, case in zip(table_items, self.case_labels, strict=True):
            assert self.get(item, "I") == (PIC_OPCODE,) and self.operand_symbols(item) == (case, self.table_symbol)
        slot_items = []
        for block, (slot, case) in zip(slot_blocks, slots.items(), strict=True):
            first, end = self.get(block, "2Q")
            assert self.get(block + 0x70, "Q") == (slot,) and lookup[slot] == block
            assert end == first + 32 and self.get(first, "I") == (POINTER_DATA,)
            assert self.operand_symbols(first) == (case,)
            slot_items.append(first)
        return data, meta, (*table_items, *slot_items)

    def operand_symbols(self, item):
        first, count = self.get(item + 0x10, "QI")
        result = []
        for operand in range(first, first + 16 * count, 16):
            kind, expression = self.get(operand, "B7xQ")
            assert kind == 5 and self.get(expression, "B") == (2,)
            result.append(self.get(expression + 0x10, "Q")[0])
        return tuple(result)

    def emit_data(self, code, prefix, translated, placed, private_expected, force_flag):
        slots = self.slots()
        self.diagnostics = []
        ctrl = self.register_targets(placed)
        data, meta, items = self.lower_records(ctrl, slots)
        writer = self.reserve(0x400)
        self.put(ctrl + 0x20, "Q", writer)
        self.put(ctrl + 0x90, "Q", self.switch.base)
        self.put(ctrl + 0x2B0, "2Q", translated + prefix, translated)
        self.put(self.caller + 0x2B, "B", 1)
        first, end = self.get(data, "2Q")
        self.put(ctrl + 0x228, "2Q", first, end)
        self.put(FRAME + 0x290, "2Q", end, meta)
        self.span(PREPARE, PREPARED, (reg.UC_X86_REG_RDI, first), (reg.UC_X86_REG_R13, FRAME + 0x2A0))
        assert self.pointers(ctrl + 0x300) == items
        descriptors = self.mapping(meta)
        size = 0
        storage = self.reserve(0x200)
        self.put(writer + 0x20, "3Q", storage, storage, storage + 0x200)
        for block in self.pointers(data):
            width, offset = self.get(descriptors[block] + 0x10, "2Q")
            label, = self.get(block + 0x70, "Q")
            assert size == offset and self.get(label + 0x18, "Q") == (translated + prefix + size,)
            self.put(FRAME + 0x230, "Q", block)
            self.span(APPEND, APPENDED, (reg.UC_X86_REG_R13, size), (reg.UC_X86_REG_R15, 0))
            size += width
            assert self.vm.reg_read(reg.UC_X86_REG_R13) == size

        previous_teb = self.vm.reg_read(reg.UC_X86_REG_GS_BASE)
        teb, array, state = (self.reserve(n) for n in (0x100, 0x40, 0x40))
        self.put(teb + 0x58, "Q", array)
        self.put(array, "Q", state)
        self.vm.reg_write(reg.UC_X86_REG_GS_BASE, teb)
        try:
            self.call(INIT_RELOCATION_STATE)
            assert self.get(self.base + RELOCATION_FLAG, "B") == (0,)
            if force_flag:
                self.put(self.base + RELOCATION_FLAG, "B", 1)
            queue, = self.get(ctrl + 0x300, "Q")
            self.span(RESOLVE, RESOLVED, (reg.UC_X86_REG_RAX, queue), (reg.UC_X86_REG_RDX, 0),
                      (reg.UC_X86_REG_RBX, FRAME + 0x2A0), (reg.UC_X86_REG_R12, 0))
        finally:
            self.vm.reg_write(reg.UC_X86_REG_GS_BASE, previous_teb)
        assert self.diagnostics == ([] if force_flag else [0x15823B] * len(slots))
        private = self.mapping(ctrl + 0x358)
        words = bytearray()
        for item in items:
            address, width = self.get(private[item] + 0x10, "2Q")
            words.extend(self.vm.mem_read(address, width))
        assert words == private_expected
        data_bytes = bytes(self.vm.mem_read(storage, size))
        assert data_bytes == bytes(size) and self.get(writer + 0xD8, "2Q") == (0, 0)
        rows = []
        start, end = self.get(writer + 0xF0, "2Q")
        for row in range(start, end, 40):
            vtable, *fields = self.get(row, "Q6IQ")
            assert vtable == self.base + FIXUP_VTABLE
            rows.append(tuple(fields))
        relative = RelativeJumpTable(self.switch.table, tuple(placed[label] - translated for label in self.case_labels))
        model = append_promotion_target_slots(stage_relative_jump_tables(code, (relative,)),
                                              (placed[label] - translated for label in slots.values()),
                                              relocation_flag=force_flag)
        padding = x86_nop_padding(prefix - len(code), features=2, tuning=0)
        staged = code + padding + data_bytes
        assert model.relocations == tuple(rows) and model.data == staged
        return staged, tuple(rows)


def encode_placed(module, encoder, function, translated, slots):
    sized, _, _ = encode_switch(module, encoder, function, slots)
    prefix = (len(sized) + 7) & -8
    code, private, placed = encode_switch(module, encoder, function, slots, code_va=translated, table_va=translated + prefix)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    rows = tuple(decoder.disasm(code, translated))
    assert sum(i.size for i in rows) == len(sized) == len(code)
    references = []
    for insn in rows:
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                references.append((insn.mnemonic, insn.address + insn.size + operand.mem.disp - translated))
    assert references == [("lea", prefix), *(("cmp", prefix + 32 + i * 8) for i in range(len(slots)))]
    jump, = (row for row in rows if row.mnemonic == "jmp" and row.op_str == "rax")
    moved = dict(case_offsets=tuple(placed[label] - translated for label in module.case_labels),
                 fallback=placed[module.labels[module.switch.default]] - translated)
    return code, prefix, private, placed, moved, jump.address - translated


def compare_drivers(normal, static, visits, pe, source_bytes, staged, rows, prefix, private, slot_count, force_flag):
    opts = pe.OPTIONAL_HEADER
    rva = opts.SizeOfImage
    translated = opts.ImageBase + rva
    accepted, relocated = normal.apply(rows, (), opts.ImageBase, translated, body=staged, exception=0)
    modeled = bytearray(staged)
    assert apply_runtime_relocations(modeled, rows, (), opts.ImageBase, translated) == accepted == (force_flag or not slot_count)
    assert relocated == modeled and relocated[prefix:] == private[:32] + bytes(slot_count * 8)
    raw_end = pe.get_overlay_data_start_offset()
    result = static.write_image(source_bytes, staged, rva, len(source_bytes) if raw_end is None else raw_end,
                                opts.FileAlignment, opts.SectionAlignment, False, fixups=(rows, ()))
    assert result["status"] == ("appended" if accepted else "fixups_rejected")
    cell, = static.get(STATIC_FRAME - 0x10, "Q")
    address, length = static.get(cell, "QI")
    emitted = pefile.PE(data=bytes(static.machine.mem_read(address, length)), fast_load=True)
    assert emitted.get_data(rva, len(staged)) == (relocated if accepted else bytes(len(staged)))
    normal_seen, static_seen = (v.take()["visited"] for v in visits)
    assert normal_seen == static_seen == [6] * 8 + ([] if accepted else [0])
    return emitted, dict(normal_reached_thunk=accepted, static_status=result["status"],
                         normal_rows_visited=normal_seen, static_rows_visited=static_seen,
                         static_sha256=result["file_sha256"], normal_data_after_fixups=relocated[prefix:].hex())


def audit(dll):
    dispatch = observe_dispatch(dll)
    assert dispatch["sha256"] == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, _ = observe_sequence(dll, image, dispatch)
    intel, binder, module = DecodedJumpTables(image), DecodedJumpLabels(image), SlotWriterModule(image)
    cfg, reader = NativeSwitchCFG(intel.decoder), RecordAttachmentProbe(image)
    normal, static = NormalTableHandoff(image), StaticEmissionProbe(image)
    relocation_visits = (RelocationVisits(normal), RelocationVisits(static))
    source_text = SOURCE.replace("case 7: return ~value;", "case 7: return value + 11;")
    variants, hardware, counts = [], [], Counter()
    settings = ((False, False), (False, True), (True, False), (True, True))
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for bits, scheduled in ((32, True), (32, False), (64, True)):
            pe, original, raw, ranges = build_pic(directory, bits, scheduled, source_text=source_text)
            region = ranges["choose"]
            bound = bind_switch(intel, binder, pe, raw, region["end_rva"] - region["start_rva"])
            switch = decode_pic(intel, pe, raw, bound)
            cfg.build(switch, bound["taken_pairs"])
            source = SourceExecution(switch, pe, case_actions=ACTIONS)
            rva = pe.OPTIONAL_HEADER.SizeOfImage
            translated = switch.base + rva
            reports, outputs = [], []
            for name, weights in TRAFFIC.items():
                visits, arcs = source.measure(weights)
                profile = attach(reader, switch, arcs)
                for target, memory in settings:
                    for force_flag in ((False, True) if target and memory else (False,)):
                        module.prepare(switch, binder, visits, profile, bound=bound)
                        module.put(module.base + TARGET_OPTION, "B", target)
                        module.put(module.base + MEMORY_OPTION, "B", memory)
                        module.promote(99, False, False)
                        expected, chosen, _ = rebuild_guards(module, weights, True, allow_target=target, allow_memory=memory)
                        fixed = reorder_and_repair(module, intel.encoder, expected, sites)
                        slots = module.slots()
                        code, prefix, private, placed, moved, jump = encode_placed(module, intel.encoder, fixed, translated, slots)
                        staged, rows = module.emit_data(code, prefix, translated, placed, private, force_flag)
                        emitted, drivers = compare_drivers(normal, static, relocation_visits, pe, original,
                                                           staged, rows, prefix, private, len(slots), force_flag)
                        run = None
                        if drivers["normal_reached_thunk"]:
                            result = dict(added_rva=rva, table_offset=prefix, normal_relocated_bytes=len(staged))
                            # The alternate flag leaves the slots zero. The loaded case addresses are all nonzero.
                            index_cases = [] if slots else chosen
                            runs = [measure_image(emitted, result, moved, jump, weights, index_cases, True, load, ACTIONS,
                                                  zero_slots=len(slots)) for load in (switch.base, 0x400000)]
                            assert runs[0] == runs[1]
                            run = runs[0]
                            counts["translated_calls"] += 2 * run["calls"]
                            outputs.append(emitted.get_data(rva, len(staged)))
                        else:
                            assert slots and all(row[0] == 6 for row in rows[:8]) and rows[8][0] == 0
                        counts.update(cases=1, accepted=int(drivers["normal_reached_thunk"]), records=len(slots),
                                      rejected=int(not drivers["normal_reached_thunk"]))
                        targets = [tuple(i for i, label in enumerate(module.case_labels) if label == t) for t in slots.values()]
                        reports.append(dict(profile=name, allow_by_target=target, allow_by_memory=memory,
                                            forced_relocation_flag=force_flag, prefix_lengths=module.prefixes,
                                            option_checks=module.gates, slot_target_indices=targets, data_offset=prefix,
                                            instruction_sha256=sha256(code).hexdigest(), private_data=private.hex(),
                                            rows=rows, diagnostics=module.diagnostics, drivers=drivers, per_placement=run))
            hardware.append((bits, switch.body, struct.pack("<8i", *bound["source_words"]), outputs))
            variants.append(dict(index_bits=bits, scheduled=scheduled, source_sha256=sha256(original).hexdigest(),
                                 source_base=switch.base, output_section_rva=rva, cases=reports))
        counts["hardware_return_pairs"] = hardware_returns(directory, hardware, case_actions=[ACTIONS] * len(hardware))
    return dict(dll_sha256=REFERENCE_SHA256, totals=dict(counts), variants=variants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
