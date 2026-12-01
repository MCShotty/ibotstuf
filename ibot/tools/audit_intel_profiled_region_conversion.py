"""Follow Intel's selected inlined branch through native liveness, nine stages and CFG installation."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.mispredict import CONVERSION_STAGES, DEFAULT_OPTIONS
from . import audit_intel_devector_native_liveness as live
from . import audit_intel_icp_live_solver as solver
from . import audit_intel_icp_live_successors as successors
from . import audit_intel_icp_live_transfer as transfer
from . import audit_intel_liveness_refinement as refinement
from . import audit_intel_mispredict_flags_lowering as flags
from . import audit_intel_mispredict_legality as legality
from . import audit_intel_mispredict_predicates as predicates
from . import audit_intel_mispredict_scratch as scratch
from . import audit_intel_mispredict_spills as spills
from . import audit_intel_mispredict_stages as stages
from . import audit_intel_x86_register_aliases as aliases
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_annotations import ALLOCATOR
from .audit_intel_icp_jump_registers import REG_CLASS, REG_CLASS_TABLE
from .audit_intel_icp_jump_validation import ENTRY_SP
from .audit_intel_icp_live_state import STATE_TAG
from .audit_intel_mispredict_admission import OPTIONS, REWRITE, STACK_GATE
from .audit_intel_mispredict_memory_gep import OPTION_DEFAULT, USE_GEP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profiled_mispredict_regions import FINISHED, ProfiledRegionProbe
from .audit_intel_secondary_entry_layout import CODE, REGISTERS, STACK, STOP
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


AFTER_REFINE, AFTER_REGION = 0x369F19, 0x36A125
RANGES = {
    "driver_after_building_regions": (FINISHED, AFTER_REGION),
    "forward_dominator_tree": (0x29A280, 0x29A344),
    "lower_each_record_and_test_result": (0x859C20, 0x859CB5),
    "classify_flag_predicate": (0x1161890, 0x11618F3),
    "decline_unsupported_predicate": (0x1161DD7, 0x1161DE9),
    "install_region_in_original_cfg": (REWRITE, 0x36A581),
}
SUPPORT = (
    (0x292080, 0x292104), (0x2B1810, 0x2B1DC1), (0x2B4590, 0x2B4B72),
    (0x30F5C0, 0x30F7CC), (0x30FB20, 0x30FFB4), (0x311170, 0x311341), (0x311760, 0x311824),
    (0x379AE0, 0x379B96), (0x3990E0, 0x3991D1), (0x39E3F0, 0x39E45F), (0x3A1060, 0x3A1066),
    (0x3A28B0, 0x3A2AB7), (0x3A9BC0, 0x3AA25D), (0x3AA260, 0x3AA4F2), (0x3AB0B0, 0x3AB1C0),
    (0x784180, 0x7841EF), (0x8321D0, 0x8322B4), (0x8323B9, 0x832403),
    (0x855F00, 0x855FD8), (0x856090, 0x856406), (0x856430, 0x85666C),
    (0x856710, 0x856BA9), (0x856CE0, 0x8577D4), (0x857E40, 0x857F49),
    (0x8591A0, 0x859CB5), (0x85A160, 0x85A6C1), (0x85B4D0, 0x85B579),
    (0x85D930, 0x85DA79), (0x85DB60, 0x85DBD2), (0x85E0B0, 0x85E0F0),
    (0x85E180, 0x85EC7F), (0x85ECA0, 0x85ED8F), (0x85EF9F, 0x85F022),
    (0x85F2B0, 0x86066A), (0x860690, 0x860BAF), (0x860BD0, 0x861E68),
    (0x862360, 0x862373), (0x8623A0, 0x862926), (0x863B40, 0x864280),
    (0x1160500, 0x11605D4), (0x11605E0, 0x116074D), (0x1161150, 0x116138C),
    (0x1706DD0, 0x1706E9A),
)
STATE_SERVICES = (0x16D9A0, 0x172950, 0x281FF0, solver.RECORD_OWNER)


class ProfiledConversionProbe(ProfiledRegionProbe):
    transfer_sets = live.DevectorNativeLivenessProbe.transfer_sets
    bits = refinement.LivenessRefinementProbe.bits
    model = refinement.LivenessRefinementProbe.model

    def fill(self, vm, _site, _size, _data):
        destination, value, length = (vm.reg_read(r) for r in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        assert length < 0x20000
        vm.mem_write(destination, bytes((value & 0xFF,)) * length)
        vm.reg_write(x86.UC_X86_REG_RAX, destination)

    def state_service(self, vm, site, _size, _data):
        rcx, rdx, r8 = (vm.reg_read(r) for r in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        if site == STATE_SERVICES[0]:
            assert rcx == BUILDER and self.get(rdx, "2Q") == (live.LIVENESS_NAME[0], len("LivenessAnalysis"))
            vm.reg_write(x86.UC_X86_REG_RAX, STATE_TAG)
        elif site == STATE_SERVICES[1]:
            assert rcx == BUILDER and rdx == 0
            vm.reg_write(x86.UC_X86_REG_RAX, ALLOCATOR)
        elif site == STATE_SERVICES[2]:
            assert rcx == ALLOCATOR and (rdx, r8) == (0x50, 8)
            vm.reg_write(x86.UC_X86_REG_RAX, self.reserve(0x50))
        else:
            assert rcx == ALLOCATOR + 0x68
            owner, = self.get(r8, "Q")
            assert self.allocations[owner] == 0x50
            self.owners.append(owner)

    def setup_conversion(self, *, dry_run, stack_limit):
        image, vm = self.image, self.machine
        modules = (live, solver, successors, transfer, refinement, stages, predicates, legality, spills, flags)
        code = [span for module in modules for span in module.RANGES.values()]
        stores = tuple((at, target) for at, _, target, _ in scratch.OPTIONS) + ((OPTION_DEFAULT, USE_GEP),)
        map_ranges(vm, image, (*code, *SUPPORT, *RANGES.values(), *live.SUPPORT, *((at, at + 7) for at, _ in stores)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        class_mask, mask = refinement.class_mask(image)
        data = (*aliases.DATA.values(), transfer.IMPLICIT_REGISTERS, live.LIVENESS_NAME, flags.SUBREGISTER_TABLE,
                (REG_CLASS, REG_CLASS + 0x20), (class_mask, class_mask + len(mask)),
                *((table, table + 40) for table in successors.CALLBACKS),
                (0x2C27A0, 0x2C27D8), (0x1EE2B70, 0x1EE2B76), (0x1753750, 0x1753760),
                (0x1EC5B58, 0x1EC5B60), (0x1F06B10, 0x1F06B18), (0x1D9E000, 0x1DA0000))
        map_ranges(vm, image, data, UC_PROT_READ, reuse_pages=True)
        base = image.OPTIONAL_HEADER.ImageBase
        for group in image.DIRECTORY_ENTRY_BASERELOC:
            for fixup in group.entries:
                if fixup.type == 10 and 0x1D9E000 <= fixup.rva < 0x1DA0000:
                    self.put(fixup.rva, "Q", self.get(fixup.rva, "Q")[0] - base)
        for table, (_, visit) in successors.CALLBACKS.items():
            self.put(table + 0x10, "Q", visit)
            self.put(table + 0x20, "Q", successors.CALLBACK_DELETE)
        self.put(0x1EC5B58, "Q", 0x2C1E10)
        self.put(REG_CLASS + 8, "Q", class_mask)
        self.put(ANALYSIS_VTABLE + 0x38, "Q", transfer.RANGES["descriptor_is_call"][0])
        for off in range(0, 0x948, 8):
            slot = VTABLE + off
            va, = struct.unpack("<Q", read_rva(image, slot, 8))
            section = image.get_section_by_rva(va - base) if va >= base else None
            if section and section.Characteristics & 0x20000000 and self.get(slot, "Q")[0] in (0, va):
                self.put(slot, "Q", va - base)
        self.names, self.use_aliases, self.def_aliases = aliases.decode_aliases(image)
        self.full_width = frozenset(i for i in range(len(mask) * 8) if mask[i // 8] & (1 << (i % 8)))
        self.subregisters = {i: group - {i} for i, group in self.def_aliases.items()}
        self.put(BUILDER + 0x60, "Q", self.register_info)
        self.put(self.register_info, "Q", aliases.REGISTER_DESCS)
        self.put(self.register_info + 0x18, "Q", REG_CLASS_TABLE)
        self.put(self.register_info + 0x28, "2Q", aliases.REG_UNIT_ROOTS, aliases.SUPER_REGISTERS)
        self.put(self.register_info + 0x40, "Q", aliases.REGISTER_TEXT)
        rows = 0x7180000
        vm.mem_map(rows, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        cursor = rows + 24 * transfer.REGISTER_COUNT
        self.put(self.register_info + 0xC8, "3Q", rows, cursor, cursor)
        for reg, group in self.use_aliases.items():
            order = (*sorted(group - {reg}), reg)
            self.put(cursor, f"{len(order)}H", *order)
            end = cursor + 2 * len(order)
            self.put(rows + 24 * reg, "3Q", cursor, end, end)
            cursor = (end + 7) & -8
        assert cursor <= rows + 0x20000
        self.owners, self.checks, self.state_hooks = [], [], []
        for site in STATE_SERVICES:
            if not any(start <= site <= end for start, end, _ in vm.mem_regions()):
                map_ranges(vm, image, [(site, site + 1)], UC_PROT_READ | UC_PROT_EXEC)
            original = bytes(vm.mem_read(site, 1))
            vm.mem_write(site, b"\xc3")
            hook = vm.hook_add(UC_HOOK_CODE, self.state_service, begin=site, end=site)
            self.state_hooks.append((site, original, hook))
        saved = vm.context_save()
        for at, target in stores:
            vm.emu_start(at, at + 7, count=1)
            assert self.get(target, "B") == (1,)
        if not any(a <= transfer.ABI_OPTION <= b for a, b, _ in vm.mem_regions()):
            vm.mem_map(transfer.ABI_OPTION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(transfer.ABI_OPTION, "B", 0)
        self.put(OPTIONS["max_stack_instructions"].storage, "I", stack_limit)
        self.put(OPTIONS["region_start"].storage, "I", DEFAULT_OPTIONS.region_start)
        self.put(OPTIONS["dry_run"].storage, "B", dry_run)
        self.pipeline = self.reserve(0x100)
        original_stack = self.stack_pointer
        self.stack_pointer = ENTRY_SP
        self.call(stages.CREATE, ((x86.UC_X86_REG_RCX, self.pipeline),), count=30_000)
        self.stack_pointer = original_stack
        vm.context_restore(saved)
        context = vm.reg_read(x86.UC_X86_REG_R14)
        self.put(context + 0x18, "Q", self.pipeline)
        self.stats, = self.get(context + 0x20, "Q")
        self.function = self.region_owner
        self.stage_names = {worker: name for name, (_, _, worker) in zip(CONVERSION_STAGES, stages.METHODS, strict=True)}
        self.steps, self.stage_results, self.stack_results, self.lowered = [], [], [], []
        self.formulas, self.unsupported, self.rewritten, self.rewrite_input = [], 0, 0, ()
        for site in (*self.stage_names, AFTER_REFINE, 0x369F6F, STACK_GATE, 0x859BE6, 0x369FB8, flags.COMPUTE,
                     0x1161DD7, 0x36A00E, REWRITE):
            vm.hook_add(UC_HOOK_CODE, self.trace_conversion, begin=site, end=site)
        vm.ctl_flush_tb()

    def restore_state_services(self):
        for site, original, hook in self.state_hooks:
            self.machine.hook_del(hook)
            self.machine.mem_write(site, original)
        self.state_hooks.clear()
        self.machine.ctl_flush_tb()

    def trace_conversion(self, vm, site, _size, _data):
        if site == AFTER_REFINE:
            self.analysis, = self.get(self.get(self.manager + 0x68, "Q")[0] + 0x30, "Q")
            assert self.get(self.analysis + 0x18, "Q") == (self.function,)
            live.DevectorNativeLivenessProbe.record_refined(self, vm, site, 0, None)
            _, terminal_end = self.get(self.owned[1], "2Q")
            opcode, _, _, operands = self.instruction(terminal_end - 32)
            assert opcode == "RET64" and operands[-1][1] >> 56 == STATE_TAG
            live_mask = self.bits((operands[-1][1] & ((1 << 56) - 1)) + 8)
            self.return_flags_live = self.names.index("EFLAGS") in live_mask
            assert not self.return_flags_live
        elif site in self.stage_names:
            self.steps.append(self.stage_names[site])
        elif site == STACK_GATE:
            region = vm.reg_read(x86.UC_X86_REG_RCX)
            members = self.pointer_vector(region + 0x50)
            boundaries = self.get(region + 0x40, "2Q")
            assert not set(members).intersection(boundaries)

            def spill_count(node):
                end = node + 0x50
                link, = self.get(end + 8, "Q")
                n = 0
                while link != end:
                    n += self.get(link - 8 + 0x20, "I") == (5,)
                    link, = self.get(link + 8, "Q")
                return n

            self.member_spills = sum(map(spill_count, members))
            self.boundary_spills = tuple(map(spill_count, boundaries))
        elif site == 0x859BE6:
            assert vm.reg_read(x86.UC_X86_REG_R8D) == self.member_spills
        elif site == flags.COMPUTE:
            record = vm.reg_read(x86.UC_X86_REG_RCX)
            node, = self.get(record + 0x28, "Q")
            predicate, = self.get(node + 0xA8, "Q")
            kind, = self.get(predicate + 8, "B")
            if kind == 2:
                conjunction, vector, count = self.get(predicate + 0x10, "B7xQI")
                assert not conjunction and count == 1
                predicate, = self.get(vector, "Q")
            assert self.get(predicate + 8, "B") == (0,)
            head_node, = self.get(predicate + 0x10, "Q")
            assert self.get(head_node, "Q") == (self.owned[0],)
            self.formulas.append("negated_jcc" if kind == 2 else "jcc")
        elif site == 0x1161DD7:
            self.unsupported += 1
        elif site == REWRITE:
            out = vm.reg_read(x86.UC_X86_REG_RDX)
            begin, length = self.get(out, "QI")
            self.rewrite_input = tuple(self.instruction(begin + 32 * n) for n in range(length))
            self.rewritten += 1
        else:
            received = {0x369F6F: self.stage_results, 0x369FB8: self.stack_results, 0x36A00E: self.lowered}
            received[site].append(bool(vm.reg_read(x86.UC_X86_REG_RAX) & 0xFF))

    def run_conversion(self, shape, condition, control, *, head_prefix=("MOV64rr",)):
        stack_low, dry = control == "zero_stack_limit", control == "dry_run"
        head = self.owned[0]
        if shape == "triangle":
            arm, = self.staged
            arm_nops = [row.opcode for row in self.read_block_code(self.owned[arm]) if row.opcode == "NOOP"]
        original_edges = tuple(self.owned.index(b) for b in self.pointer_vector(head + 0x28))
        execution_count, = self.get(head + 0x98, "Q")
        assert len(original_edges) == 2
        self.setup_conversion(dry_run=dry, stack_limit=0 if stack_low else DEFAULT_OPTIONS.max_stack_instructions)
        self.machine.emu_start(FINISHED, AFTER_REGION, count=3_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == AFTER_REGION
        assert self.steps == list(CONVERSION_STAGES) and self.stage_results == [True] * len(CONVERSION_STAGES)
        assert self.member_spills == 0 and self.boundary_spills == (2, 2)
        assert self.stack_results == [True]
        triangle = shape == "triangle"
        assert self.lowered == [triangle]
        assert self.formulas == ["negated_jcc" if triangle else "jcc"]
        assert self.unsupported == int(not triangle)
        eligible = triangle
        installed = eligible and not dry
        assert self.rewritten == int(installed) and self.get(self.stats, "I") == (int(eligible),)
        start, end = self.get(head, "2Q")
        output = tuple(self.instruction(row) for row in range(start, end, 32))
        opcodes = [row[0] for row in output]
        edges = tuple(self.owned.index(b) for b in self.pointer_vector(head + 0x28))
        assert tuple(opcodes[:len(head_prefix)]) == head_prefix
        region_output = output[len(head_prefix):]
        if installed:
            expected = ["LEA64r", "MOV64mr", "MOV64mr", "SETCCm", "ADD8mi", "SETCCm", "CMOV64rr",
                        *arm_nops, "MOV64rm", "MOV64rm", "LEA64r"]
            assert [row[0] for row in region_output] == expected and region_output == self.rewrite_input and edges == original_edges[:1]
            assert region_output[3][3][-1][1] == condition and region_output[6][3][2][1] == self.names.index("RDX")
            assert [row[3][4][1] for row in (region_output[0], region_output[-1])] == [-24, 24]
            prof, length = self.get(head + 0x38, "QI")
            assert length == 1 and self.get(prof, "2Q") == (execution_count, 0)
        else:
            assert [row[0] for row in region_output] == ["JCC_1"] and edges == original_edges and not self.rewrite_input
        assert len(self.checks) == 1 and len(self.owners) == self.checks[0][1]
        return dict(stages=self.steps, stack_gate=self.stack_results[0], counted_stack_records=self.member_spills,
                    prologue_epilogue_stack_records=self.boundary_spills, lowering=self.lowered, flag_formulas=self.formulas,
                    direct_leaf_rejections=self.unsupported, selected_for_rewrite=eligible, installed=installed,
                    head=opcodes, successors=edges, checked_live_masks=self.checks[0], return_flags_live=self.return_flags_live)


def encode_reachable(probe, encoder):
    body = bytearray()
    block = probe.owned[0]
    visited = []
    while block:
        assert block not in visited
        visited.append(block)
        first, last = probe.get(block, "2Q")
        for row in range(first, last, 32):
            _, _, _, operands = probe.instruction(row)
            if (live.MARKER, 0) in operands:
                operands = operands[:operands.index((live.MARKER, 0))]
            encoder.set_instruction(probe.get(row, "I")[0], operands)
            data, fixup = encoder.encode()
            assert fixup is None
            body.extend(data)
        targets = probe.pointer_vector(block + 0x28)
        assert len(targets) <= 1
        block = targets[0] if targets else 0
    assert [probe.owned.index(b) for b in visited] == [0, 3, 1] and body[-1] == 0xC3
    return bytes(body)


def compare_execution(source, translated, condition, cs):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(CODE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_map(STACK - 0x1000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(CODE, source[CALLEE])
    vm.mem_write(CODE + CALLER - CALLEE, source[CALLER])
    vm.mem_write(CODE + 0x100, translated)
    instructions = list(cs.disasm(translated, CODE + 0x100))
    assert sum(row.size for row in instructions) == len(translated)
    assert any(row.mnemonic.startswith("cmov") for row in instructions)
    assert all(not row.group(capstone.CS_GRP_JUMP) for row in instructions)
    initial_stack = bytes(range(32)) + struct.pack("<Q", STOP) + bytes(range(40, 72))
    mask = (1 << 64) - 1
    comparisons = flags_changed = 0
    for seed, (cf, pf, zf, sf, of) in product(range(4), product((0, 1), repeat=5)):
        flags_word = 2 | cf | (pf << 2) | (zf << 6) | (sf << 7) | (of << 11)
        positive = (of, cf, zf, cf or zf, sf, pf, sf != of, zf or sf != of)[condition // 2]
        taken = bool(positive) != bool(condition & 1)
        values = [((seed + 1) * 0x9E3779B97F4A7C15 ^ n * 0x8D58AC26AFE12E47) & mask for n in range(len(REGISTERS))]
        expected = dict(zip(REGISTERS, values, strict=True))
        expected[x86.UC_X86_REG_RAX] = expected[x86.UC_X86_REG_RCX if taken else x86.UC_X86_REG_RDX]
        for entry in (CODE + CALLER - CALLEE, CODE + 0x100):
            vm.mem_write(STACK - 32, initial_stack)
            for r, value in zip(REGISTERS, values, strict=True):
                vm.reg_write(r, value)
            vm.reg_write(x86.UC_X86_REG_RSP, STACK)
            vm.reg_write(x86.UC_X86_REG_EFLAGS, flags_word)
            vm.emu_start(entry, STOP, count=32)
            assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == STACK + 8
            assert all(vm.reg_read(r) == value for r, value in expected.items())
            stack = bytes(vm.mem_read(STACK - 32, len(initial_stack)))
            assert stack[:8] == initial_stack[:8] and stack[32:] == initial_stack[32:]
            result_flags = vm.reg_read(x86.UC_X86_REG_EFLAGS)
            if entry == CODE + 0x100:
                flags_changed += result_flags != flags_word
                assert (result_flags ^ flags_word) & ~0x8D5 == 0
            else:
                assert result_flags == flags_word and stack[8:24] == initial_stack[8:24]
        comparisons += 1
    return comparisons, flags_changed


def compare(image):
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {name: n for n, name in enumerate(aliases.decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    encoded_functions = []
    for condition, shape, control in product(range(16), ("diamond", "triangle"), ("default", "zero_stack_limit", "dry_run")):
        probe = ProfiledConversionProbe(image)
        body = bytes((0x70 + condition, 4)) + bytes.fromhex("4889c8c34889d0c3" if shape == "diamond" else "4889d090c3")
        source, _, _, _ = probe.profile(decoder, regs, cs, 1, 0, "missing", 200_000, False, caller_entries=100_000,
                                        registered=(), taken_profile=(200_000, 20_001), callee_body=body)
        probe.inline(False)
        assert probe.clone_count == 1
        selected = probe.regions(probe.functions[CALLER], DEFAULT_OPTIONS.max_region_instructions, DEFAULT_OPTIONS.max_region_blocks)
        assert selected["regions"] == 1 and selected["condition"] == condition
        result = probe.run_conversion(shape, condition, control)
        record = dict(input=body.hex(), shape=shape, condition=condition, control=control, selected=selected["endpoints"], **result)
        if result["installed"]:
            code = encode_reachable(probe, encoder)
            count, changed = compare_execution(source, code, condition, cs)
            record.update(reachable_x64=code.hex(), executions=count, differing_return_status_flags=changed)
            totals.update(execution_comparisons=count, differing_return_status_flags=changed)
            if control == "default":
                encoded_functions.append(dict(condition=condition, callee=body.hex(), caller=source[CALLER].hex(),
                                              caller_offset=CALLER - CALLEE, converted=code.hex()))
            else:
                assert encoded_functions[-1]["condition"] == condition and encoded_functions[-1]["converted"] == code.hex()
        totals.update(functions=1, native_stages=len(result["stages"]), stack_rejections=not result["stack_gate"],
                      lowering_attempts=len(result["lowering"]), direct_leaf_rejections=result["direct_leaf_rejections"],
                      cfg_rewrites=result["installed"], selected=result["selected_for_rewrite"],
                      block_live_masks=probe.checks[0][0], instruction_live_masks=probe.checks[0][1])
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if condition == 5:
            examples.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=examples, encoded_functions=encoded_functions)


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
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, target in ((0x369F0C, 0x823440), (0x369F14, refinement.REFINE), (0x369F1D, 0x29A280),
                         (0x36A009, 0x859C20), (0x36A0BF, REWRITE), (0x11618C6, 0x1161DD7)):
        assert code[site].op_str == hex(target)
    result = dict(sha256=digest, ranges=ranges, components=["profiled-mispredict-regions.json", "devector-native-liveness.json",
                                                            "mispredict-integrated.json"],
                  fixtures=["original driver resumed on the same inlined graph and constructed region",
                            "native register liveness, real nine-stage pipeline and native CFG rewrite",
                            "fixed register metadata, supplied liveness annotation name and allocation services",
                            "observed after per-region cleanup, original encoder used on the reachable rewritten blocks",
                            "paired emulation of original source and encoded region with independent flags, GPR and stack checks"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
