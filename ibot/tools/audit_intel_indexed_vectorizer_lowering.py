"""Trace the linked indexed PE through loop-access analysis and the clone's lowering return."""

import argparse
from collections import Counter
from itertools import combinations, product
import json
from math import comb
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_compiled_vectorizer_filter import CompiledFilter, profile
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_helper_registration import NESTED_RETURN, RegistrationProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges
from .llvm19_mc import build_encoder


COMPARE, COMPARED = 0xB5B240, 0xB5B243
SYMBOLIC, CHECKED = 0x83B0E5, 0xB5B3D2
SLOT, METHOD, METHOD_END = 0x1D9EE50, 0x83ACA0, 0x83B12C
INITIALIZER, LIMIT = 0x23CE7D, 0x222CAB0
RANGES = {
    "dependence_option": (0x23CE4B, 0x23CEB6),
    "dispatch_by_index": (0xB5B232, 0xB5B25E),
    "symbolic_address_check": (0x83AD1E, 0x83AD2B),
    "no_dependence": (SYMBOLIC, SYMBOLIC + 2),
    "detail_threshold": (0xB5B2FE, 0xB5B322),
    "return_safety_result": (0xB5B3BB, 0xB5B3D5),
}


def observe(path, image):
    rows, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(rows[0x23CE4B], 1)) == b"max-dependences"
    assert image.get_string_at_rva(rip_target(rows[0x23CE99], 1)) == (
        b"Maximum number of dependences collected by loop-access analysis (default = 100)")
    assert rip_target(rows[INITIALIZER], 0) == rip_target(rows[0xB5B2FE], 1) == LIMIT
    assert rows[INITIALIZER].operands[1].imm == 100
    assert rows[COMPARE].op_str == "qword ptr [rax + 8]"
    assert rows[0x83AD1E].op_str == "qword ptr [rax + 0x1e0], rsi"
    assert rows[0x83AD25].operands[0].imm == SYMBOLIC and rows[SYMBOLIC].op_str == "eax, eax"
    image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
                                  pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    assert any(p.struct.BeginAddress == METHOD and p.struct.EndAddress == METHOD_END for p in image.DIRECTORY_ENTRY_EXCEPTION)
    assert any(e.type == 10 and e.rva == SLOT for b in image.DIRECTORY_ENTRY_BASERELOC for e in b.entries)
    assert image.get_qword_at_rva(SLOT) == image.OPTIONAL_HEADER.ImageBase + METHOD
    assert image.get_section_by_rva(METHOD).IMAGE_SCN_MEM_EXECUTE
    bss = image.get_section_by_rva(LIMIT)
    assert bss.SizeOfRawData <= LIMIT - bss.VirtualAddress <= bss.Misc_VirtualSize - 4
    return dict(ranges=ranges, method_slot=SLOT, method_rva=METHOD, method_end=METHOD_END,
                method_sha256=digest(read_rva(image, METHOD, METHOD_END - METHOD)),
                max_dependences=dict(storage=LIMIT, initializer=INITIALIZER, default=100))


class IndexedLowering(RegistrationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((INITIALIZER, INITIALIZER + 10), (METHOD, METHOD_END)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(SLOT, "Q", METHOD)
        self.machine.mem_map(LIMIT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.emu_start(INITIALIZER, INITIALIZER + 10, count=1)
        assert self.get(LIMIT, "I") == (100,)
        self.pairs, self.comparison_results, self.access_results = Counter(), Counter(), []
        self.symbolic_exits = 0
        for pc, callback in ((COMPARE, self.compare_accesses), (SYMBOLIC, self.symbolic_exit),
                             (COMPARED, self.compared), (CHECKED, self.access_result)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=pc, end=pc)

    def source_location(self, value):
        decoded, = self.get(value + 0x38, "Q")
        return self.instruction(decoded)[2]

    def compare_accesses(self, machine, ip, size, data):
        assert machine.reg_read(reg.UC_X86_REG_RAX) + 8 == SLOT and self.get(SLOT, "Q") == (METHOD,)
        checker = machine.reg_read(reg.UC_X86_REG_RCX)
        call_sequence, = self.get(checker + 0x38, "Q")
        later, = self.get(machine.reg_read(reg.UC_X86_REG_RSP) + 0x20, "I")
        indexes = machine.reg_read(reg.UC_X86_REG_R8D), later
        values = []
        for argument, index in zip((reg.UC_X86_REG_RDX, reg.UC_X86_REG_R9), indexes, strict=True):
            tagged, = self.get(machine.reg_read(argument), "Q")
            address = tagged & ~7
            assert self.get(address, "B") == (0x1D,) and self.get(address + 0x188, "B") == (1,)
            assert self.get(address + 0x1E0, "Q")[0]
            original, = self.get(address + 0x1F0, "Q")
            call, = self.get(call_sequence + 8 * index, "Q")
            values.append((self.source_location(original), self.source_location(call)))
        self.pairs[tuple(sorted(values))] += 1

    def symbolic_exit(self, machine, ip, size, data):
        self.symbolic_exits += 1

    def compared(self, machine, ip, size, data):
        self.comparison_results[machine.reg_read(reg.UC_X86_REG_EAX)] += 1

    def access_result(self, machine, ip, size, data):
        self.access_results.append(machine.reg_read(reg.UC_X86_REG_BL))

    def trace(self, caller, helper, image, rvas, sizes):
        self.nested = self.supply_type = self.admitted = False
        self.requests = self.fixture_relinks = 0
        self.lift_order, self.differences, self.visited, self.selected = [], [], [], []
        self.publications, self.nested_results, self.unknown_recurrences, self.matches = [], [], [], []
        self.materializations = []
        self.load = "VMOVSSrm"
        self.seed_arithmetic_defaults()
        self.function, _, head = CompiledFilter.prepare(self, caller, helper, rvas)
        calls = sorted(r.address for block in caller.blocks for r in block if r.direct_target() == rvas["twice"])
        visits, _ = profile(caller, head)
        leaf, = self.pointer_vector(self.helper + 0x3E0)
        self.put(leaf + 0x98, "Q", len(calls) * visits[head])
        self.put(self.helper + 0x58, "3Q", sizes["twice"], rvas["twice"], sizes["twice"])
        section = image.get_section_by_rva(rvas["twice"])
        self.prepare_registration(section_rva=section.VirtualAddress, section_bytes=section.get_data()[:section.Misc_VirtualSize])
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, _, self.main = self.setup_native_module(self.context, self.stack_pointer, state=self.state, output=output)
        sources = self.source_graph(self.function), self.source_graph(self.helper)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=8_000_000)
        assert self.machine.reg_read(reg.UC_X86_REG_RIP) == NESTED_LOWER and self.requests == 1 and self.admitted
        assert self.visited == self.selected == [rvas["indexed_base"]]
        assert self.lift_order == [self.helper, self.function, self.clone]
        count = "add", (MASK64, ("extend", 64, ("register", "ESI")))
        assert self.counts == self.derived == [count] and self.predicates == [33]
        assert len(calls) == 3 and len(helper.loads) == 16
        expected = {((x, a), (y, b)) for x, y in combinations(sorted(helper.loads), 2) for a, b in product(calls, repeat=2)}
        assert self.pairs == Counter(expected) and self.symbolic_exits == len(expected)
        assert self.comparison_results == {0: len(expected)} and self.access_results == [1]
        self.nested = True
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        self.counter_phi, = (p for p in self.read_vector(lifted + 0xD0) if self.get(p + 0x110, "I") == (400,))
        entry, step = (self.get(slot, "Q")[0] for slot in self.operand_slots(self.counter_phi))
        definitions = [self.opcode_name(self.get(self.get(v + 0x38, "Q")[0], "I")[0]) for v in (entry, step)]
        assert definitions == ["XOR32rr", "ADD32ri"] and self.get(self.operand_slots(step)[0], "Q") == (entry,)
        assert not self.uses(self.counter_phi)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(NESTED_LOWER, NESTED_RETURN, count=8_000_000)
        assert self.machine.reg_read(reg.UC_X86_REG_RIP) == NESTED_RETURN
        returned = self.machine.reg_read(reg.UC_X86_REG_AL)
        self.machine.hook_del(self.output_hook)
        assert returned == 0 and self.counts == [count, None] and self.matches == [False, False]
        assert self.fixture_relinks == 0 and not self.publications and self.get(self.body_slot, "Q") == (self.output_before,)
        blocks = self.pointer_vector(self.clone + 0x3E0)
        assert len(blocks) == 4 and self.output_before not in blocks and not self.locked
        assert sources == (self.source_graph(self.function), self.source_graph(self.helper))
        _, name = self.registered_symbol(self.clone)
        assert name == f"VectorFUNCat0x{rvas['twice'] + 1:x}"
        return dict(caller_rva=rvas["indexed_base"], helper_rva=rvas["twice"], scalar_calls=calls,
                    helper_constant_references=sorted(helper.loads.items()), caller_backedge_count=count,
                    profile=dict(caller_entries=visits[0], loop_iterations=visits[head], helper_entries=len(calls) * visits[head]),
                    dependence_comparisons=len(expected), distinct_constant_pairs=comb(len(helper.loads), 2),
                    call_site_pairs_per_constant_pair=len(calls) ** 2, symbolic_exits=self.symbolic_exits,
                    dependence_results=dict(self.comparison_results), access_checker_results=self.access_results,
                    clone_name=name, clone_requests=self.requests, clone_blocks=len(blocks), counter_definitions=definitions,
                    update_reads="entry", counter_phi_uses=0, latch_matches=self.matches, clone_backedge_count=self.counts[-1],
                    nested_return=returned, return_rva=NESTED_RETURN, body_output_writes=len(self.publications),
                    source_graphs_unchanged=True)


def audit(dll, work, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    original = observe(dll, vendor)
    intel = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    raw, image, rvas, sizes = link(work)
    caller, helper = (decode_graph(tool, intel, cs, image, rvas[n], sizes[n]) for n in ("indexed_base", "twice"))
    return dict(sha256=REFERENCE_SHA256, pe_sha256=digest(raw), **original,
                case=IndexedLowering(vendor).trace(caller, helper, image, rvas, sizes))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
