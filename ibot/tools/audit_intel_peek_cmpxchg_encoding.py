"""Encode the recovered compare-exchange blocks and replay their memory accesses."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_peek_cmpxchg_alternate import compare as alternate_cases
from .audit_intel_peek_cmpxchg_rewrite import compare as direct_cases
from .audit_intel_x86_emission import EXPRESSION, RANGES as ENCODER_RANGES, BranchFixup, EmissionProbe
from .audit_intel_x86_shortening import OPCODE_COUNT


IMAGE, RETURN, DATA, STACK = 0x1000, 0x1800, 0x3000, 0x4800
LOOP_LOCATION = DATA + 8
RANGES = {name: ENCODER_RANGES[name] for name in ("emit_symbol_fixup", "fixup_byte_stores")}


def encode_graph(graph, encoder, decoder, opcodes):
    schedules = []
    for block in graph:
        rows = []
        for opcode, _, _, operands in block["code"]:
            bound = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in operands)
            encoder.set_instruction(opcodes[opcode], bound)
            data, fixup = encoder.encode()
            target = next((value for kind, value in operands if kind == SYMBOL), None)
            assert (fixup is None) == (target is None)
            rows.append((opcode, bound, data, fixup, target))
        schedules.append(rows)
    starts, end = [], IMAGE
    for rows in schedules:
        aligned = (end + 7) & -8
        starts.append(aligned)
        end = aligned + sum(len(row[2]) for row in rows)

    output, sites = bytearray(), {}
    for index, (start, rows, block) in enumerate(zip(starts, schedules, graph, strict=True)):
        output.extend(b"\x90" * (start - IMAGE - len(output)))
        branches, encoded = [], bytearray()
        for opcode, operands, data, fixup, target in rows:
            if fixup:
                address = start + len(encoded)
                distance = starts[target] - address - len(data)
                assert fixup == BranchFixup(6, 1, -1) and -128 <= distance <= 127
                encoder.set_instruction(opcodes[opcode], operands)
                assert encoder.encode() == (data, fixup)
                data = encoder.apply_fixup(distance)
                branches.append(target)
            encoded.extend(data)
        instructions = tuple(decoder.disasm(encoded, start)) if encoded else ()
        assert sum(row.size for row in instructions) == len(encoded)
        resolved = tuple(row.operands[0].imm for row in instructions if row.group(capstone.CS_GRP_JUMP))
        assert resolved == tuple(starts[target] for target in branches)
        if not rows or rows[-1][0] not in ("JMP_1", "RET64"):
            branches.append(index + 1)
        assert branches == [edge[0] for edge in block["edges"]]
        for row in instructions:
            if row.mnemonic == "lock cmpxchg":
                assert row.prefix[0] == 0xF0 and index in (1, 4)
                sites[row.address] = "locked"
            elif row.mnemonic == "cmp" and index == 3:
                mem, imm = row.operands
                assert mem.type == capstone.x86.X86_OP_MEM and mem.mem.base == capstone.x86.X86_REG_RCX
                assert mem.mem.disp == 8 and imm.type == capstone.x86.X86_OP_IMM and imm.imm == 0
                sites[row.address] = "peek"
        output.extend(encoded)
    return bytes(output), starts, sites


def run_code(compiled, width, schedule):
    code, _, sites = compiled
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(IMAGE, 0x1000)
    machine.mem_write(IMAGE, code)
    machine.mem_map(DATA, 0x2000)
    machine.mem_write(STACK, struct.pack("<Q", RETURN))
    machine.mem_write(LOOP_LOCATION + width, b"\x12\x34\x56\x78")
    payload = 0x5CA0200012345678
    for register, value in ((UC_X86_REG_RSP, STACK), (UC_X86_REG_RCX, DATA),
                            (UC_X86_REG_RDX, payload), (UC_X86_REG_RAX, 0xFEDCBA98)):
        machine.reg_write(register, value)
    observed = []

    def note_access(uc, address, size, user_data):
        offset = len(observed)
        assert offset < len(schedule)
        uc.mem_write(LOOP_LOCATION, schedule[offset].to_bytes(width, "little"))
        observed.append(sites[address])

    for address in sites:
        machine.hook_add(UC_HOOK_CODE, note_access, begin=address, end=address)
    machine.emu_start(IMAGE, RETURN, count=500)
    assert machine.reg_read(UC_X86_REG_RIP) == RETURN and machine.reg_read(UC_X86_REG_RAX) == 0
    assert bytes(machine.mem_read(LOOP_LOCATION, width)) == payload.to_bytes(8, "little")[:width]
    assert bytes(machine.mem_read(LOOP_LOCATION + width, 4)) == b"\x12\x34\x56\x78"
    assert len(observed) == len(schedule)
    return tuple(observed)


def compare(image):
    encoder = EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    graphs = tuple((form, witness) for form, source in (("direct", direct_cases), ("later_comparison", alternate_cases))
                   for witness in source(image)["witnesses"] if witness["graph"] is not None)
    opcodes = {opcode for _, witness in graphs for block in witness["graph"] for opcode, _, _, _ in block["code"]}
    opcodes.add("RET64")
    ids = {name: opcode for opcode in range(OPCODE_COUNT) if (name := encoder.opcode_name(opcode)) in opcodes}
    receipts = []
    for form, witness in graphs:
        native = list(witness["graph"])
        native[2] = {**native[2], "code": [("RET64", 0, 0, ())]}
        baseline = ({"code": [], "edges": ((1, None),)}, *native[1:3])
        old = encode_graph(baseline, encoder, decoder, ids)
        new = encode_graph(native, encoder, decoder, ids)
        assert [*old[2].values()] == ["locked"] and sorted(new[2].values()) == ["locked", "locked", "peek"]
        width = witness["width"] // 8
        busy_value = (1 << (8 * width - 1)) | 0x55
        observations = []
        for busy in (0, 1, 7, 31):
            schedule = (busy_value,) * busy
            original_trace = run_code(old, width, (*schedule, 0))
            translated_trace = run_code(new, width, (*schedule, 0, 0))
            assert original_trace == ("locked",) * (busy + 1)
            assert translated_trace == (*("peek",) * (busy + 1), "locked")
            observations.append(dict(busy_reads=busy, original_locked=len(original_trace),
                                     translated_peeks=translated_trace.count("peek"), translated_locked=1))
        race = run_code(new, width, (0, busy_value, busy_value, 0, 0))
        assert race == ("peek", "locked", "peek", "peek", "locked")
        receipts.append(dict(form=form, width=witness["width"], inside_is_second=witness["inside_is_second"],
                             original_code=old[0].hex(), translated_code=new[0].hex(), block_addresses=new[1],
                             observations=observations, race_trace=race))
    return dict(graphs=len(receipts), emulated_runs=9 * len(receipts), witnesses=receipts)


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
    _, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    result = dict(sha256=digest, ranges=ranges, fixtures=["native direct and alternate rewrite graphs",
                                                        "eight-byte block alignment and return at the exit",
                                                        "scripted memory values at each peek or locked operation"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
