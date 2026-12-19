"""Replay the scratch spill-slot creation and paired save and restore records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX

from ibot.reference.mispredict import ScratchSpill, TEMPORARY_GPR_CANDIDATES, scratch_spill_records
from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT
from .audit_intel_icp_live_transfer import REGISTER_COUNT, words
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import EPILOGUE, PROLOGUE
from .audit_intel_mispredict_memory_gep import REMAP
from .audit_intel_mispredict_region_entry import OWNER
from .audit_intel_mispredict_scratch import EMPTY, EXCLUSIONS, FRAME_REGISTER, LIVE, MRI, POOL_BITS, TEMP_LIVE, ScratchProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


SPILL, SPILL_RECORD, SLOT, STRLEN = 0x859918, 0x1D9EFF8, 0x85D7E0, 0x172D390
RANGES = {
    "create_spill_and_save_restore_records": (SPILL, 0x859B52),
    "append_new_named_stack_slot": (SLOT, 0x85D910),
    "append_owned_stack_slot": (0x85DF50, 0x85E086),
    "probe_spill_cache": (0x85B360, 0x85B41A),
    "grow_spill_cache": (0x857F50, 0x8580C0),
    "compose_slot_name_fragments": (0x275380, 0x27545A),
    "materialize_slot_name": (0x2C27E0, 0x2C2A91),
    "append_name_fragment": (0x2C2630, 0x2C279D),
    "append_c_string_fragment": (0x2C2BE0, 0x2C2C5D),
    "prepare_name_output_buffer": (0x2C1070, 0x2C10D3),
    "release_name_output_buffer": (0x2C0040, 0x2C005A),
    "write_name_output": (0x2C0590, 0x2C0693),
    "append_to_name_vector": (0x2C1E10, 0x2C1E77),
    "create_short_string": (0x273CD0, 0x273D82),
    "move_short_string": (0x274030, 0x2740B5),
    "destroy_short_string": (0x273C50, 0x273CA8),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x85994B], 1)) == b"scav."
    assert rip_target(instructions[0x8599BB], 1) == SPILL_RECORD
    assert int.from_bytes(read_rva(image, 0x1EC5B58, 8), "little") == image.OPTIONAL_HEADER.ImageBase + 0x2C1E10
    for site, mnemonic, operands in (
        (0x85999C, "call", "0x85d7e0"), (0x8599D3, "mov", "qword ptr [rcx + 8], rax"),
        (0x8599EA, "mov", "byte ptr [rcx + 0x30], 0"), (0x8599FF, "mov", "r8, qword ptr [rsi + 0x40]"),
        (0x859A58, "mov", "byte ptr [r8 + 0x30], 1"), (0x859A7B, "mov", "rdx, qword ptr [rax + 0x58]"),
        (0x859B3D, "mov", "qword ptr [rdx + 8], r15"), (0x85D8CA, "call", "0x85df50"),
        (0x857FB9, "call", "0x281280"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, record_vtable=SPILL_RECORD, name_prefix="scav.",
                synthetic_inputs=["decoded graph, live masks and spill pool", "runtime allocation, copying and string length"])


class SpillProbe(ScratchProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (
            (0x2C27A0, 0x2C27D8), (0x1EE2B70, 0x1EE2B76), (0x1753750, 0x1753760),
            (REGISTER_DESCS, REGISTER_DESCS + 24 * REGISTER_COUNT), (REGISTER_TEXT, REGISTER_DESCS),
            (0x1EC5B58, 0x1EC5B60),
        ), UC_PROT_READ, reuse_pages=True)
        self.put(0x1EC5B58, "Q", 0x2C1E10)
        self.put(MRI, "Q", REGISTER_DESCS)
        self.put(MRI + 0x40, "Q", REGISTER_TEXT)
        if not any(start <= STRLEN <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(STRLEN & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(STRLEN, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.length, begin=STRLEN, end=STRLEN)
        self.machine.hook_add(UC_HOOK_CODE, self.note_new_spill, begin=SPILL, end=SPILL)
        self.names, _, _ = decode_aliases(image)

    def length(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, bytes(uc.mem_read(pointer, 16)).index(0))

    def note_new_spill(self, uc, address, size, data):
        self.fresh += 1

    def prepare_spills(self, pool, live_mode, reverse):
        graph = {0: (2, 1) if reverse else (1, 2), 1: (3,), 2: (3,), 3: ()}
        self.prepare_nested(graph, {0: 3}, {0: 4}, frozenset())
        region = self.nested()
        assert region.admitted
        self.prepare_ordering(0, 3, (0, *dict(region.members)[0], 3), False)
        assert self.synthesize()[0]
        masks = {(label, ordinal): TEMPORARY_GPR_CANDIDATES for label in graph for ordinal in (-1, 0, 1)}
        self.seed_liveness(tuple(graph), masks, set())
        self.write_mask(OWNER + 0x180, POOL_BITS, words(pool))
        self.put(LIVE, "B", live_mode)
        self.put(TEMP_LIVE, "B", 1)
        self.seed_register_set(REGION, (FRAME_REGISTER,), 2)
        self.seed_register_set(REGION + 0x18, (), 16)
        self.put(REGION + 0x70, "Q", REMAP)
        self.machine.mem_write(REMAP, bytes(0x48))
        self.put(REMAP + 8, "QII", REMAP + 0x18, 0, 2)
        self.put(REMAP + 0x28, "QII", REMAP + 0x38, 0, 2)
        for boundary in (PROLOGUE, EPILOGUE):
            sentinel = boundary + 0x50
            self.put(sentinel, "2Q", sentinel, sentinel)
        self.fresh = 0

    def slot_name(self, slot):
        assert self.allocations[slot] == 0x28
        length, capacity, offset = self.get(slot + 0x10, "QQq")
        assert 0 < length < 16 and capacity == 15 and offset == -1
        data = bytes(self.machine.mem_read(slot, length + 1))
        assert data[-1] == 0
        return data[:-1].decode("ascii")

    def boundary_records(self, boundary, slots):
        sentinel = boundary + 0x50
        current, = self.get(sentinel + 8, "Q")
        previous = sentinel
        records = []
        while current != sentinel:
            pointer = current - 8
            assert self.allocations[pointer] == 0x48 and self.get(current, "Q") == (previous,)
            assert self.get(pointer, "Q24xI4xQ") == (SPILL_RECORD, 5, boundary)
            restore, register, slot, mode = self.get(pointer + 0x30, "BxH4xQH")
            assert slot == slots[register] and mode == 0 and restore in (0, 1)
            records.append(ScratchSpill(register, bool(restore), self.slot_name(slot)))
            previous, current = current, self.get(current + 8, "Q")[0]
        assert self.get(sentinel, "Q") == (previous,)
        return tuple(records)

    def snapshot(self):
        data, size, _, capacity = self.get(REGION + 0x18, "Q3I")
        slots = {}
        for index in range(capacity):
            register, slot = self.get(data + 16 * index, "H6xQ")
            if register != EMPTY:
                slots[register] = slot
        assert len(slots) == size
        pointer, count, length = self.get(REMAP + 8, "QII")
        assert count == size and count <= length
        saved_slots = self.get(pointer, f"{count}Q")
        assert set(saved_slots) == set(slots.values())
        names = tuple(self.slot_name(slot) for slot in saved_slots)
        return names, self.boundary_records(PROLOGUE, slots), self.boundary_records(EPILOGUE, slots)


def compare(image):
    probe = SpillProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, requests=0, fresh_slots=0, reuses=0, list_records=0, remap_vector_growth=0,
                  liveness_fallbacks=0, exhausted_pool=0)
    orders = ((51,), (53, 51), (126, 51, 119), (56, 60, 53, 120, 126),
              (119, 120, 121, 122, 123, 124, 125, 126), (53, 56, 51, 55, 54, 60, 119, 126, 121))
    for registers, live, reverse, repetition in product(orders, (False, True), (False, True), (0, 1, 3)):
        pool = frozenset(registers)
        probe.prepare_spills(pool, live, reverse)
        expected_names, expected_saves, expected_restores = [], [], []
        for register in (registers[::-1] if reverse else registers):
            probe.seed_register_set(EXCLUSIONS, pool - {register}, 2)
            save, restore = scratch_spill_records(register, probe.names[register])
            expected_names.append(save.slot)
            expected_saves.append(save)
            expected_restores.insert(0, restore)
            result, reads = probe.request(1, 0)
            assert result == (register, True) and len(reads) == (6 if live else 0)
            assert probe.fresh == len(expected_names)
            actual = probe.snapshot()
            assert actual == (tuple(expected_names), tuple(expected_saves), tuple(expected_restores))
            digest.update(json.dumps(actual).encode())
            saved = probe.allocations.copy()
            for _ in range(repetition):
                assert probe.request(1, 0)[0] == result and probe.snapshot() == actual
                assert probe.allocations == saved and probe.fresh == len(expected_names)
            totals["requests"] += 1 + repetition
            totals["fresh_slots"] += 1
            totals["reuses"] += repetition
            totals["list_records"] += 2
            totals["liveness_fallbacks"] += (1 + repetition) if live else 0
        probe.seed_register_set(EXCLUSIONS, pool, 2)
        assert probe.request(1, 0)[0] == (None, False)
        assert probe.snapshot() == (tuple(expected_names), tuple(expected_saves), tuple(expected_restores))
        totals["regions"] += 1
        totals["requests"] += 1
        totals["exhausted_pool"] += 1
        totals["remap_vector_growth"] += probe.get(REMAP + 8, "Q")[0] != REMAP + 0x18
    return dict(**totals, result_sha256=digest.hexdigest())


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
