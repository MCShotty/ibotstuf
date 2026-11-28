"""Replay Intel's removal of adjacent spills and lowering of memory subtracts."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import SPILL_CONSUMERS, SPILL_LOADS, SPILL_STORES, spill_register_candidates
from .audit_intel_devector_pruning import DevectorPruningProbe
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_live_state import RANGES as LIVE_RANGES, STATE_TAG
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_pass import RANGES as LOG_RANGES
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vector_pairs import REGISTER_INFO, VectorPairProbe
from .audit_intel_x86_emission import REGISTER_ENCODINGS, EmissionProbe
from .audit_intel_x86_shortening import BUILDER, INST, VTABLE, map_ranges


VISIT, FINISH, FIND_REGISTERS = 0x391CC3, 0x39209D, 0x393EB0
READ_LIVE_IN, SOLVE_LIVENESS, REFINE_LIVENESS = 0x335250, 0x35DAB0, 0x369AE0
LOAD, STORE, SUBTRACT, REWRITE = 0x39BE50, 0x39BE80, 0x39DCA0, 0x39DCC0
WIDTHS = REGISTER_INFO + 0x100
METHODS = ((0x188, LOAD), (0x190, STORE), (0x370, 0x39DBB0), (0x378, 0x39DB90), (0x3A0, SUBTRACT), (0x3A8, REWRITE))
RANGES = {
    "visit_spill_pairs_in_chosen_loops": (VISIT, FINISH),
    "find_registers_free_through_the_consumer": (FIND_REGISTERS, 0x394356),
    "classify_reload": (LOAD, 0x39BE7B),
    "classify_spill_and_read_source_register": (STORE, 0x39BEEB),
    "read_spilled_register_for_width_selection": (0x39DBB0, 0x39DC94),
    "check_flags_register": (0x39DB90, 0x39DB97),
    "classify_memory_subtract": (SUBTRACT, 0x39DCB6),
    "retarget_reload_and_rewrite_arithmetic": (REWRITE, 0x39DE13),
}
LOG_DATA = ((0x1FA65C8, 0x1FA65ED), (0x1EE305C, 0x1EE3060), (0x1FABC70, 0x1FABC79))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, rva in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + rva
    for site, mnemonic, operands in (
        (0x391D33, "cmp", "qword ptr [r14 + 0x98], 0"), (0x391D87, "call", "qword ptr [rax + 0x190]"),
        (0x391DA2, "call", "qword ptr [rax + 0x188]"), (0x391DBB, "cmp", "dword ptr [rcx + 8], eax"),
        (0x391DFB, "call", "qword ptr [rax + 0x3a0]"), (0x391E1D, "cmp", "qword ptr [rcx + 0x58], rax"),
        (0x391E9A, "call", "0x393eb0"), (0x391EA7, "je", "0x39207d"),
        (0x391EC6, "call", "qword ptr [rax + 0x3a8]"), (0x391EE8, "call", "0x2af220"),
        (0x392059, "call", "0x35dab0"), (0x39206A, "call", "0x369ae0"), (0x392086, "add", "rsi, 8"),
        (0x393F32, "inc", "r14d"), (0x393FBF, "call", "0x335250"), (0x39410F, "jbe", "0x393f50"),
        (0x394198, "cmp", "byte ptr [rcx + rax], bl"), (0x394215, "call", "qword ptr [rax + 0x378]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS, stop_at=FINISH,
                fixtures=["chosen loops and nonempty decoded blocks with original profile words",
                          "cached per-instruction liveness masks and liveness refresh callbacks",
                          "register widths from original register classes and runtime services"])


class DevectorSpillProbe(DevectorPruningProbe):
    def __init__(self, image):
        super().__init__(image)
        callbacks = ((READ_LIVE_IN, self.live_in), (SOLVE_LIVENESS, self.refresh), (REFINE_LIVENESS, self.refresh))
        code = (
            *RANGES.values(), LIVE_RANGES["get_or_initialize_liveness_analysis"],
            (0x30DE80, 0x30DF06), (0x277700, 0x2777BE), (0x2905C0, 0x29065A), (0x2EF500, 0x2EF56C),
            (0x2C0170, 0x2C018D), (0x2BD500, 0x2BD527),
            *(LOG_RANGES[name] for name in ("format_unsigned_number", "format_short_unsigned_number",
                                           "write_summary_text", "append_summary_data")),
            *((site, site + 1) for site, _ in callbacks),
        )
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, LOG_DATA, UC_PROT_READ, reuse_pages=True)
        widths = bytearray(len(self.registers))
        for _, _, _, width, ids in register_classes(image):
            for register in ids:
                widths[register] = width & 255
        self.widths, self.flags = tuple(widths), self.reg("EFLAGS")[1]
        self.machine.mem_write(WIDTHS, bytes(widths))
        self.put(BUILDER + 0x1D8, "Q", WIDTHS)
        self.put(REGISTER_INFO + 8, "I", len(widths))
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for site, callback in callbacks:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.read_candidates, begin=0x394320, end=0x394320)

    def live_in(self, uc, address, size, data):
        builder, result, row, tag = (uc.reg_read(register) for register in
                                    (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        assert builder == BUILDER and tag == STATE_TAG
        location = self.instruction(row)[2]
        self.queries.append(location)
        self.put(result, "Q", self.masks[location])
        uc.reg_write(UC_X86_REG_RAX, result)

    def refresh(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.analysis
        self.refreshes.append(address)

    def read_candidates(self, uc, address, size, data):
        begin, end = self.get(uc.reg_read(UC_X86_REG_RDI), "2Q")
        self.candidates.append(self.get(begin, f"{(end - begin) // 4}I") if end > begin else ())

    def catalogue(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        operands, register = self.reserve(0x60), self.reserve(8)
        rax = self.reg("RAX")
        totals = Counter()
        for name, opcode in self.opcodes.items():
            self.put_instruction(INST, operands, opcode, 0, 0, (rax,) * 6)
            for role, site, names in (("loads", LOAD, SPILL_LOADS), ("stores", STORE, SPILL_STORES),
                                      ("consumers", SUBTRACT, SPILL_CONSUMERS)):
                actual = self.call(site, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST), (UC_X86_REG_R8, register))) & 255
                assert actual == (name in names), (role, name, actual)
                totals.update(catalogue_calls=1)
                if actual:
                    totals[role] += 1
        return dict(totals)

    def replay_spills(self, bodies, counts, loop_blocks, live_masks, *, named_symbols, spare):
        self.queries, self.candidates, self.refreshes, self.masks = [], [], [], {}
        exit_row = Row("RET64", 0x6000)
        edges = tuple(((i + 1, 40 + i, 5),) for i in range(len(bodies))) + ((),)
        blocks, stream, log = self.prepare_graph((*counts, 50), (*bodies, (exit_row,)), edges, named_symbols=named_symbols, spare=spare)
        self.put(self.context + 0x3F0, "Q", REGISTER_INFO)
        self.analysis = self.reserve(0x90)
        self.put(self.analysis + 8, "IB", STATE_TAG, 1)
        self.put(self.analysis + 0x10, "Q", self.context)
        for row in (row for block in bodies for row in block):
            location = row.location
            state, data = self.reserve(0x48), self.reserve(8 * WORD_COUNT)
            self.put(data, f"{WORD_COUNT}Q", *words(live_masks[location]))
            self.put(state, "QII", data, WORD_COUNT, WORD_COUNT)
            self.put(state + 0x40, "I", len(self.widths))
            self.masks[location] = state
        loops = tuple(VectorPairProbe.make_loop(self, tuple(blocks[i] for i in loop), ()) for loop in loop_blocks)
        vector = self.reserve(8 * len(loops))
        self.put(vector, f"{len(loops)}Q", *loops)
        self.put(self.state + 0x18, "3Q", vector, vector + 8 * len(loops), vector + 8 * len(loops))
        stack = self.stack_pointer - 0x688
        frame = stack + 0x100
        self.put(stack + 0x58, "Q", self.context)
        self.put(stack + 0x78, "Q", self.state)
        self.put(frame - 0x70, "Q", 0)
        self.put(frame + 0x80, "Q", self.analysis)
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_R12, self.state)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(VISIT, FINISH, count=500_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == FINISH
        labels, graph = self.snapshot()
        assert labels == tuple(range(len(blocks)))
        assert tuple((count, outgoing) for count, _, outgoing, _ in graph) == tuple(zip((*counts, 50), edges, strict=True))
        assert graph[-1][1] == (exit_row,)
        self.log = bytes(self.machine.mem_read(log, self.get(stream + 0x20, "Q")[0] - log))
        return tuple(block[1] for block in graph[:-1])


def fixture_rows(probe, width):
    base, other, index = map(probe.reg, ("RSP", "RBP", "RSI"))
    source, dest, unrelated = (map(probe.reg, ("EAX", "ECX", "EDX")) if width == 32
                               else map(probe.reg, ("RAX", "RCX", "RDX")))

    def memory(offset, *, base_register=base, index_register=(REGISTER, 0)):
        return base_register, (IMMEDIATE, 1), index_register, offset, (REGISTER, 0)

    load = Row(f"MOV{width}rm", 0, (source, *memory((IMMEDIATE, 32))))
    spill = Row(f"MOV{width}mr", 0, (*memory((IMMEDIATE, 64)), source))
    sub = Row(f"SUB{width}rm", 0, (dest, dest, *memory((IMMEDIATE, 64))))
    add = sub._replace(opcode=f"ADD{width}rm")
    wrong_slot = sub._replace(operands=(dest, dest, *memory((IMMEDIATE, 48))))
    other_address = sub._replace(operands=(dest, dest, *memory((IMMEDIATE, 64), base_register=other, index_register=index)))
    symbolic_slot = sub._replace(operands=(dest, dest, *memory((SYMBOL, 1))))
    other_source = spill._replace(operands=(*spill.operands[:-1], unrelated))
    work = Row("NOOP", 0)
    return {
        "matching": (load, spill, work, sub),
        "direct_consumer": (load, spill, sub),
        "first_matching_consumer": (load, spill, wrong_slot, sub, sub),
        "no_reload": (spill, work, sub),
        "separated_store": (load, work, spill, sub),
        "different_store_source": (load, other_source, sub),
        "different_offset": (load, spill, wrong_slot),
        "equal_offset_different_address_registers": (load, spill, other_address),
        "symbolic_consumer_offset": (load, spill, symbolic_slot),
        "add_consumer": (load, spill, add),
        "one_instruction": (work,),
    }


def available_masks(probe, rows, width, style):
    first, second = map(lambda name: probe.reg(name)[1], ("R10D", "R11D") if width == 32 else ("R10", "R11"))
    registers = frozenset(range(1, len(probe.widths)))
    same_width = {first, second}
    other_width = probe.reg("RAX" if width == 32 else "EAX")[1]
    return {
        row.location: {
            "both_free": registers - same_width,
            "only_second": registers - {second, other_width, probe.flags},
            "all_live": registers,
            "alternate": registers - {first if i % 2 else second},
            "empty": frozenset(),
        }[style]
        for i, row in enumerate(rows)
    }


def model_spills(probe, rows, count, masks):
    if count == 0:
        return rows, (), (), None
    for index in range(1, len(rows)):
        load, spill = rows[index - 1:index + 1]
        if load.opcode not in SPILL_LOADS or spill.opcode not in SPILL_STORES or load.operands[0] != spill.operands[5]:
            continue
        displacement = spill.operands[3]
        if displacement[0] != IMMEDIATE:
            continue
        for later in range(index + 1, len(rows)):
            consumer = rows[later]
            if consumer.opcode not in SPILL_CONSUMERS or consumer.operands[5] != displacement:
                continue
            window = tuple(row.location for row in rows[index + 1:later + 1])
            choices = spill_register_candidates(probe.widths, spill.operands[5][1], [masks[i] for i in window], probe.flags)
            if not choices:
                return rows, window, (choices,), None
            register = REGISTER, choices[0]
            output = list(rows)
            output[index - 1] = load._replace(operands=(register, *load.operands[1:]))
            dest = consumer.operands[0]
            output[later] = consumer._replace(opcode=SPILL_CONSUMERS[consumer.opcode], operands=(dest, dest, register))
            del output[index]
            return tuple(output), window, (choices,), index
    return rows, (), (), None


def compare(image):
    probe, encoder = DevectorSpillProbe(image), EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    totals, witnesses = Counter(probe.catalogue()), []
    for width, count, style, spare in product(
        (32, 64), (0, 1, 9_999, 10_000, UNKNOWN_COUNT),
        ("both_free", "only_second", "all_live", "alternate", "empty"), (0, 4),
    ):
        for name, rows in fixture_rows(probe, width).items():
            rows = tuple(row._replace(location=0x4000 + 0x10 * i) for i, row in enumerate(rows))
            masks = available_masks(probe, rows, width, style)
            expected, queries, choices, removed = model_spills(probe, rows, count, masks)
            actual, = probe.replay_spills((rows,), (count,), ((0,),), masks, named_symbols=bool(spare), spare=spare)
            case = (width, count, style, spare, name)
            assert (actual, tuple(probe.queries), tuple(probe.candidates)) == (expected, queries, choices), case
            assert probe.refreshes == ([SOLVE_LIVENESS, REFINE_LIVENESS] if removed is not None else []), case
            label = "bb0" if spare else ""
            log = f"IBOT-INFO: DeVector removed spill in {label}'s {removed}th inst \n" if removed is not None else ""
            assert probe.log == log.encode("ascii"), (case, probe.log)
            emitted = []
            if removed is not None:
                changed = (actual[removed - 1], next(row for row in actual if row.opcode in SPILL_CONSUMERS.values()))
                register = choices[0][0]
                scratch = probe.registers[register].lower()
                if scratch == "df":
                    eax = probe.reg("EAX")[1]
                    assert width == 32 and read_rva(image, REGISTER_ENCODINGS + 2 * register, 2) == read_rva(
                        image, REGISTER_ENCODINGS + 2 * eax, 2)
                    scratch = "eax"
                    totals.update(direction_flag_id_encoded_as_eax=1)
                for row, mnemonic, slot, kinds in ((changed[0], "mov", 0, (X86_OP_REG, X86_OP_MEM)),
                                                  (changed[1], "sub", 1, (X86_OP_REG, X86_OP_REG))):
                    encoder.set_instruction(probe.opcodes[row.opcode], row.operands)
                    data, fixup = encoder.encode()
                    instruction, = decoder.disasm(data, 0)
                    assert fixup is None and instruction.size == len(data) and instruction.mnemonic == mnemonic
                    assert tuple(operand.type for operand in instruction.operands) == kinds
                    assert instruction.reg_name(instruction.operands[slot].reg) == scratch, (
                        case, row, scratch, instruction.mnemonic, instruction.op_str, data.hex())
                    emitted.append(data.hex())
            totals.update(blocks=1, accepted=removed is not None, liveness_queries=len(queries),
                          candidate_sets=len(choices), exhausted_candidates=choices == ((),), native_encoded_rows=len(emitted))
            if count in (1, UNKNOWN_COUNT) and style in ("both_free", "alternate", "empty") and not spare and name in (
                "matching", "first_matching_consumer", "equal_offset_different_address_registers",
            ):
                witnesses.append(dict(width=width, block_count=count, case=name, mask_style=style, live_queries=queries,
                                      candidates=choices, spill_index=removed, encoded_rows=emitted))

    rows = fixture_rows(probe, 64)["matching"]
    bodies = tuple(tuple(row._replace(location=0x4000 + 0x100 * block + 0x10 * i) for i, row in enumerate(rows))
                   for block in range(3))
    masks = {key: value for block, style in zip(bodies, ("all_live", "both_free", "both_free"), strict=True)
             for key, value in available_masks(probe, block, 64, style).items()}
    third = model_spills(probe, bodies[2], 1, masks)[0]
    actual = probe.replay_spills(bodies, (1, 1, 1), ((0, 1), (2,)), masks, named_symbols=False, spare=0)
    assert actual == (*bodies[:2], third)
    assert probe.queries == [row.location for i in (0, 2) for row in bodies[i][2:]]
    return dict(totals=dict(totals), example_loop_abort=dict(blocks_checked=[0, 2], unchanged_block=1), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
