"""Place decoded PIC fetch instructions on Intel's aggressive index-promotion fallback."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_decoded_jump_guards import build_index_guards
from .audit_intel_decoded_jump_selection import compare as compare_selection
from .audit_intel_icp_aggressive_index import INSTRUCTIONS, JMP64r
from .audit_intel_icp_index_fetch import BLOCK, IndexFetchProbe
from .audit_intel_icp_index_vector import SOURCE, SYMBOL, IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256


OPERAND_ARENA = 0x4A00000


class DecodedFetchProbe(IndexFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(OPERAND_ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        opcodes = (0x82F, 0x9DF, 0xA77, 0x274, JMP64r)
        self.opcodes = {self.opcode_name(opcode): opcode for opcode in opcodes}

    def prepare_block(self, rows, _second, _self_defined):
        for i, (opcode, flags, location, operands) in enumerate(rows):
            address = INSTRUCTIONS + 32 * i
            self.put_instruction(address, OPERAND_ARENA + 0x100 * i, self.opcodes[opcode], flags, location, operands)
            self.put(address + 0x1C, "I", 16)
        assert rows[-1][0] == "JMP64r"
        return INSTRUCTIONS + 32 * (len(rows) - 1)

    def prepare_fetches(self, rows):
        for i, (opcode, flags, location, operands) in enumerate(rows):
            self.put_instruction(INSTRUCTIONS + 32 * i, self.reserve(16 * len(operands)),
                                 self.opcodes[opcode], flags, location, operands)
        end = INSTRUCTIONS + 32 * len(rows)
        self.put(BLOCK, "3Q", INSTRUCTIONS, end, end)
        return tuple(self.instruction(address) for address in range(INSTRUCTIONS, end, 32))


class NativeFetchReplay:
    def __init__(self, image, on_fallback=None):
        self.fetch, self.builder = DecodedFetchProbe(image), IndexVectorProbe(image)
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()
        self.on_fallback = on_fallback

    def replay(self, transfer, index, block_count, targets, _ranked, selected, by_target, instructions, original):
        if by_target:
            return
        probe = self.fetch
        aggressive, flags = probe.qualify(instructions, None, (), always=True, by_target=False, self_defined=False)
        assert aggressive and flags == (0, 1)
        qualified = probe.instruction(INSTRUCTIONS + 32 * (len(instructions) - 1))
        name, original_flags, location, operands = qualified
        assert (name, original_flags, location) == ("JMP64r", *transfer[1:3])
        qualified_jump = transfer[0], original_flags, location, operands
        built = build_index_guards(self.builder, qualified_jump, index, selected)
        assert built[-1][1] == (qualified,) == (self.builder.instruction(SOURCE),)
        self.totals.update(qualified_switches=1, guards=len(built) - 1)

        source = (*instructions[:-1], qualified)
        for target_mode, marked in ((False, False), (True, True)):
            before, removed, retained = probe.rewrite(source, jump_table=True, by_target=target_mode,
                                                     aggressive=marked, always=True, live=None)
            assert before == retained == source and not removed
            self.totals["retention_controls"] += 1
        for capacity in (1, len(source)):
            before, removed, retained = probe.rewrite(source, jump_table=True, by_target=False,
                                                     aggressive=aggressive, always=True, live=None)
            assert before == source and removed == source[:-1] and retained == (qualified,)
            patched = probe.prepend_to_fallback(removed, capacity=capacity, fallback=(qualified_jump,))
            assert patched == (*removed, *built[-1][1]) == source
            displaced = source[1][3][4][0] == SYMBOL
            self.totals.update(fallbacks=1, moved_fetches=len(removed), symbol_displacements=displaced,
                               expanded_fallback_vectors=capacity == 1)
            snapshot = dict(offset=location, block_count=block_count, index_register=index, selected=[row.indices for row in selected],
                            case_offsets=targets, retained=[row[0] for row in retained], moved=[row[0] for row in removed],
                            guards=[[row[0] for row in rows] for _, rows in built[:-1]], fallback=[row[0] for row in patched],
                            symbol_load_displacement=displaced, expanded_fallback=capacity == 1)
            self.digest.update(repr(snapshot).encode("ascii"))
            self.witnesses.setdefault(f"{len(selected)}_{displaced}_{capacity}", snapshot)
            if self.on_fallback is not None and capacity == len(source):
                self.on_fallback(self.builder, built, patched, original, index, targets, selected)


def compare(image, *, on_fallback=None):
    replay = NativeFetchReplay(image, on_fallback)
    selection = compare_selection(image, on_selection=replay.replay)["totals"]
    assert replay.totals["qualified_switches"] == selection["by_index_accepts"]
    return dict(totals=dict(replay.totals), witnesses=replay.witnesses, result_sha256=replay.digest.hexdigest())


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
    result = dict(sha256=digest, components=["decoded-jump-guards.json", "icp-aggressive-index.json", "icp-index-fetch.json"],
                  fixtures=["native registered fetch sequence and native selected index groups",
                            "separate qualification, builder, and fetch movement contexts",
                            "original aggressive option and live-state input, with spare and exhausted fallback capacity"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
