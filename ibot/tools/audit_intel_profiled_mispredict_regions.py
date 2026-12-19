"""Build conditional regions on the original profiled and inlined blocks using Intel's per-function driver."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.mispredict import DEFAULT_OPTIONS
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import BC, RETURN
from .audit_intel_icp_live_transfer import LiveTransferProbe, REGISTER_COUNT, WORD_COUNT
from .audit_intel_mispredict_admission import OPTIONS, SIZE_GATE
from .audit_intel_mispredict_region_entry import EMPTY_KEY, INSTRUCTION_CHECK
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_mispredict_stages import PREFIX, RECORD_VTABLE
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profiled_mispredict_branches import HAS_JOIN, MAKE_TREE, NO_JOIN, ProfiledBranchProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, MC_INFO, VTABLE, map_ranges


DRIVER, CONSTRUCT, FINISHED = 0x369E20, 0x859CC0, 0x369F02
MAKE_NODE, MAKE_REGION = 0x859DB0, 0x8585B0
RANGES = {
    "per_function_driver_through_enumeration": (DRIVER, FINISHED),
    "initialize_region_manager_and_register_pool": (CONSTRUCT, 0x859D99),
    "allocate_node_and_record_its_postdominator": (MAKE_NODE, 0x85A034),
    "assess_instructions_in_an_arm": (INSTRUCTION_CHECK, 0x85BEDD),
    "count_intermediate_blocks_and_apply_limits": (0x85C6E1, 0x85C75A),
    "stage_region_members_and_insert_region": (0x85C75A, 0x85C91B),
    "construct_region_from_selected_head": (MAKE_REGION, 0x8587F1),
}
SUPPORT = (
    (0x5240, 0x53ED), (0x360F0, 0x361B9), (0x36200, 0x363B2), (0x13E9E0, 0x13EC35),
    (0x273C50, 0x273D21), (0x273D6C, 0x273D88), (0x274030, 0x2740CC), (0x27B000, 0x27B0A9),
    (0x2812A0, 0x281388), (0x30DE80, 0x30E0A3), (0x30EF10, 0x30EF36), (0x31FD20, 0x31FDE4),
    (0x352190, 0x35223B), (0x36B4D0, 0x36B54A), (0x39F590, 0x39F6EA), (0x39FCE0, 0x39FFB6),
    (0x3A01C0, 0x3A02B7), (0x3A0FA0, 0x3A104B), (0x4C4750, 0x4C47D4), (0x5010E0, 0x501189),
    (0x579140, 0x579183), (0x5792D0, 0x579362), (0x7CF080, 0x7CF161),
    (0x8577E0, 0x857B58), (0x857B60, 0x857C4D), (0x857C9F, 0x857D4B), (0x857D70, 0x857E39),
    (0x8580C0, 0x858146), (0x8587F1, 0x859193), (0x859DA0, 0x859DAC), (0x85A040, 0x85A157),
    (0x85A6E0, 0x85A740), (0x85A860, 0x85B352), (0x85B5A0, 0x85B689), (0x85B820, 0x85B904),
    (0x85BEE0, 0x85BFC3), (0x85BFE0, 0x85C5A1), (0x85C91B, 0x85C9AA),
    (0x85CB36, 0x85D7D1), (0x172D390, 0x172D438),
)
BUILDER_SLOTS = (0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x68, 0xE0, 0xE8, 0xF8,
                 0x120, 0x160, 0x180, 0x190, 0x438, 0x4D0, 0x4F0, 0x530, 0x538, 0x548,
                 0x608, 0x638, 0x668, 0x940)
REGISTER_CACHE = 0x7100000
CONDITIONS = ("jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg")


class ProfiledRegionProbe(ProfiledBranchProbe):
    def __init__(self, image):
        super().__init__(image)
        size_options = ("function_limit", "max_region_instructions", "max_region_blocks")
        stores = [(OPTIONS[name].store, OPTIONS[name].store + 10) for name in size_options]
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, *stores), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1F75000, 0x1F76000), (RECORD_VTABLE, RECORD_VTABLE + 0x18)),
                   UC_PROT_READ, reuse_pages=True)
        for table, slot in (*((VTABLE, off) for off in BUILDER_SLOTS), (RECORD_VTABLE, 0x10)):
            value, = struct.unpack("<Q", read_rva(image, table + slot, 8))
            self.put(table + slot, "Q", value - image.OPTIONAL_HEADER.ImageBase)
        for name in size_options:
            option = OPTIONS[name]
            if not any(a <= option.storage <= b for a, b, _ in self.machine.mem_regions()):
                self.machine.mem_map(option.storage & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            self.machine.emu_start(option.store, option.store + 10, count=1)
            assert self.get(option.storage, "I") == (getattr(DEFAULT_OPTIONS, name),)
        self.install_register_metadata(image)
        for site in (CONSTRUCT, MAKE_NODE, INSTRUCTION_CHECK, SIZE_GATE, PREFIX, MAKE_REGION):
            self.machine.hook_add(UC_HOOK_CODE, self.trace_region, begin=site, end=site)

    def install_register_metadata(self, image):
        _, uses, defines = decode_aliases(image)
        self.machine.mem_map(REGISTER_CACHE, 0x60000, UC_PROT_READ | UC_PROT_WRITE)
        for i, (offset, aliases) in enumerate(((0x1A8, uses), (0x1C0, defines))):
            base = REGISTER_CACHE + 0x30000 * i
            end = base + REGISTER_COUNT * 72
            self.put(BUILDER + offset, "3Q", base, end, end)
            for register, mask in aliases.items():
                LiveTransferProbe.put_mask(self, base + 72 * register, end + WORD_COUNT * 8 * register, mask)
        widths = bytearray(REGISTER_COUNT)
        for _, _, _, width, ids in register_classes(image):
            for register in ids:
                widths[register] = width & 0xFF
        start = REGISTER_CACHE + 0x5F000
        self.machine.mem_write(start, bytes(widths))
        self.put(BUILDER + 0x1D8, "3Q", start, start + len(widths), start + len(widths))
        self.register_info = start + 0x400
        self.put(self.register_info + 8, "I", REGISTER_COUNT)

    def observe_selection(self, vm, site, _size, _data):
        if site == MAKE_TREE:
            assert vm.reg_read(x86.UC_X86_REG_RCX) == self.region_owner
            self.tree_builds += 1
        if site in (NO_JOIN, HAS_JOIN):
            join = vm.reg_read(x86.UC_X86_REG_RAX)
            assert (site == HAS_JOIN) == bool(join)
            self.joins.append(self.owned.index(join) if join else None)

    def trace_region(self, vm, site, _size, _data):
        rcx, rdx = vm.reg_read(x86.UC_X86_REG_RCX), vm.reg_read(x86.UC_X86_REG_RDX)
        if site == CONSTRUCT:
            assert rdx == self.region_owner
            self.manager = rcx
        elif site == MAKE_NODE:
            assert rcx == self.manager
            self.new_nodes.append(self.owned.index(rdx))
        elif site == INSTRUCTION_CHECK:
            assert rcx == self.manager
            self.assessed.append(self.instruction_ids[rdx])
        elif site == SIZE_GATE:
            sp = vm.reg_read(x86.UC_X86_REG_RSP)
            self.sizes.append((self.get(sp + 0xE0, "I")[0], self.get(sp + 0xE8, "I")[0]))
        elif site == PREFIX:
            self.staged.append(self.owned.index(self.get(rcx, "Q")[0]))
        else:
            assert self.get(rdx, "Q") == (self.owned[0],)
            self.constructions += 1

    def map_cells(self, header, width):
        table, count, tombstones, capacity = self.get(header, "Q3I")
        assert not tombstones
        result = {}
        for at in range(table, table + capacity * width, width):
            key, = self.get(at, "Q")
            if key != EMPTY_KEY:
                result[self.owned.index(key)] = at
        assert count == len(result)
        return result

    def regions(self, owner, max_instructions, max_blocks):
        self.region_owner, self.owned = owner, self.vector(owner + 0x3E0)
        graph = self.describe_graph(self.owned, (self.call_symbol,))
        self.instruction_ids = {}
        for i, block in enumerate(self.owned):
            begin, end = self.get(block, "2Q")
            for j, row in enumerate(range(begin, end, 32)):
                self.instruction_ids[row] = i, j, self.instruction(row)[0]
        self.put(BC + 0x3C8, "Q", MC_INFO)
        self.put(BC + 0x3F0, "Q", self.register_info)
        self.put(OPTIONS["max_region_instructions"].storage, "I", max_instructions)
        self.put(OPTIONS["max_region_blocks"].storage, "I", max_blocks)
        callback, result, analysis, stats = (self.reserve(n) for n in (0x28, 8, 0x180, 0x40))
        self.put(callback + 8, "4Q", owner, analysis, 0, stats)
        self.manager = self.tree_builds = self.constructions = 0
        self.joins, self.new_nodes, self.assessed, self.sizes, self.staged = [], [], [], [], []
        assert self.get(owner + 0xB8, "Q") == (0,)
        self.put(self.stack_pointer, "Q", RETURN)
        vm = self.machine
        for reg, value in ((x86.UC_X86_REG_RCX, callback), (x86.UC_X86_REG_RDX, result), (x86.UC_X86_REG_RSP, self.stack_pointer)):
            vm.reg_write(reg, value)
        vm.emu_start(DRIVER, FINISHED, count=300_000)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == FINISHED and self.tree_builds == 1
        assert self.manager == vm.reg_read(x86.UC_X86_REG_RBP) - 0x40
        region, count, capacity = self.get(self.manager + 0x70, "Q2I")
        assert self.constructions == count <= 1 and capacity == 2
        assert self.describe_graph(self.owned, (self.call_symbol,)) == graph
        checks = {i: self.get(cell + 8, "B")[0] for i, cell in self.map_cells(self.manager + 0x18, 16).items()}
        cache = {i: self.get(cell + 8, "B")[0] for i, cell in self.map_cells(self.manager + 0x30, 16).items()}
        members = {i: sorted(self.map_cells(cell + 8, 8)) for i, cell in self.map_cells(self.manager + 0x48, 32).items()}
        endpoints, staged_rows, condition = [], [], None
        if count:
            nodes = {i: self.get(cell + 8, "Q")[0] for i, cell in self.map_cells(self.manager, 16).items()}
            condition, = self.get(nodes[0] + 0x14, "I")
            endpoints = [self.owned.index(self.get(n, "Q")[0]) for n in self.get(region + 0x30, "2Q")]
            assert self.get(region + 0x78, "B") == (1,) and set(nodes) == set(self.new_nodes)
            for i in members[0]:
                end = nodes[i] + 0x50
                link, = self.get(end + 8, "Q")
                for ordinal in range(len(graph[i][1])):
                    record = link - 8
                    assert link != end and self.get(record, "Q") == (RECORD_VTABLE,)
                    assert self.get(record + 0x28, "Q") == (nodes[i],)
                    row = self.instruction_ids[self.get(record + 0x30, "Q")[0]]
                    assert row == (i, ordinal, graph[i][1][ordinal].opcode)
                    staged_rows.append(row)
                    link, = self.get(link + 8, "Q")
                assert link == end
        return dict(joins=self.joins, created_nodes=self.new_nodes, instruction_checks=self.assessed, sizes=self.sizes,
                    block_checks=checks, cached_heads=cache, members=members, stage_blocks=self.staged,
                    regions=count, endpoints=endpoints, condition=condition, staged_rows=staged_rows)


def verify_condition_codes(decoder, regs, cs):
    observed = {}
    for condition, mnemonic in enumerate(CONDITIONS):
        for near, delta in product((False, True), (-9, 24)):
            data = (bytes((0x0F, 0x80 + condition)) + struct.pack("<i", delta) if near else
                    bytes((0x70 + condition,)) + struct.pack("<b", delta))
            decoder.load(data)
            status, decoded = decoder.decode(0, len(data), CALLEE)
            disassembled, = cs.disasm(data, CALLEE)
            assert status == 0 and decoded.kind == 3 and disassembled.mnemonic == mnemonic
            assert disassembled.operands[0].imm == decoded.target == CALLEE + len(data) + delta
            lifted = lift_instruction(decoded, regs)
            assert lifted.opcode == ("JCC_4" if near else "JCC_1") and lifted.operands[1][1] == condition
            assert observed.setdefault(mnemonic, decoded.opcode) == decoded.opcode
    return observed


def compare(image):
    probe, decoder = ProfiledRegionProbe(image), NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    opcodes = verify_condition_codes(decoder, regs, cs)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    arm_pairs = ((b"\x48\x89\xc8", b"\x48\x89\xd0"), (b"\x90" * 3, b"\x48\x89\xd0"), (b"\x90" * 3, b"\x90" * 3))
    for condition, arms, registered, limits in product(range(len(CONDITIONS)), arm_pairs, ((), (6,)), ((10, 2), (2, 2), (1, 2), (10, 1))):
        code = bytes((0x70 + condition, 4)) + arms[0] + b"\xc3" + arms[1] + b"\xc3"
        source, _, _, _ = probe.profile(decoder, regs, cs, 1, 0, "missing", 200_000, False,
                                        caller_entries=100_000, registered=registered, taken_profile=(200_000, 20_001),
                                        callee_body=code)
        probe.inline(False)
        assert bool(probe.clone_count) == (not registered)
        original = probe.regions(probe.functions[CALLEE], *limits)
        after = probe.regions(probe.functions[CALLER], *limits)
        assert original["joins"] == [None] and original["cached_heads"] == {0: 0}
        assert not original["regions"] and not original["instruction_checks"] and not original["created_nodes"]
        if registered:
            assert not any(after.values())
        else:
            assert after["joins"] == [1] and after["block_checks"] == {2: 1, 3: 1}
            assert after["cached_heads"] == {0: 1} and after["members"] == {0: [2, 3]}
            assert sorted(after["created_nodes"]) == [0, 1, 2, 3]
            size = sum(3 if arm.startswith(b"\x90") else 1 for arm in arms)
            assert after["sizes"] == [(size, 2)] and len(after["instruction_checks"]) == size, (code.hex(), after)
            expected = size <= limits[0] and 2 <= limits[1]
            assert after["regions"] == int(expected)
            if expected:
                assert after["endpoints"] == [0, 1] and after["condition"] == condition
                assert sorted(after["stage_blocks"]) == [2, 3] and sorted(after["staged_rows"]) == sorted(after["instruction_checks"])
            else:
                assert not after["stage_blocks"] and not after["staged_rows"]
        record = dict(callee_hex=source[CALLEE].hex(), condition=condition, registered=registered, limits=limits, source=original, caller=after)
        totals.update(modules=1, native_drivers=2, virtual_exits=1, inlined=int(not registered), regions=after["regions"],
                      size_rejections=int(not registered and not after["regions"]), assessed_instructions=len(after["instruction_checks"]),
                      staged_instructions=len(after["staged_rows"]))
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if condition == 5 and (not registered or limits == (10, 2) and arms == arm_pairs[0]):
            examples.append(record)
    return dict(totals=dict(totals), decoder_opcodes=opcodes, result_sha256=digest.hexdigest(), witnesses=examples)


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
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, target in ((0x369EF4, CONSTRUCT), (0x369EFD, 0x85C5B0), (0x85C72F, 0x85D0B0), (0x85C804, PREFIX)):
        assert code[site].op_str == hex(target)
    result = dict(sha256=digest, ranges=ranges, components=["profiled-mispredict-branches.json", "mispredict-stages.json"],
                  fixtures=["constructed native caller and callee using a shared finalized BTF0 profile",
                            "register masks and widths supplied from the pinned x86 metadata, original instruction checks and region construction",
                            "driver observed through the return from region enumeration, before the conversion pipeline"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
