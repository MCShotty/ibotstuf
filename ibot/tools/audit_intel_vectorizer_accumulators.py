"""Compare implicit EAX destinations with Intel's published eight-lane arithmetic helpers."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_integer_recipes import has_packed_accumulator_result
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_initial_plan import HelperPlanProbe
from .audit_intel_vectorizer_integer_masks import assembly, encode_case, execute
from .audit_intel_vectorizer_integer_recipes import RecipeProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import MASK64, OPCODE_COUNT, RETURN, VTABLE, map_ranges
from .check_profiled_scalar_image import require_avx_host


CLASSIFY = 0x3a6d60
PREFIX_ADDRESS, CELL_STRIDE = 864, 1280
OPCODES = {"ADD32i32": 0x05, "AND32i32": 0x25, "OR32i32": 0x0d}
RANGES = {
    "classify_implicit_accumulator_results": (CLASSIFY, 0x3a6d7c),
    "give_explicit_destinations_and_selected_accumulators_a_result": (0x8425a9, 0x8425ee),
    "return_from_the_caller_counter_use_check": (0x347abc, 0x347ac5),
}


def install_accumulator_classifier(probe, image):
    assert image.get_qword_at_rva(VTABLE + 0x2b8) == image.OPTIONAL_HEADER.ImageBase + CLASSIFY
    map_ranges(probe.machine, image, ((CLASSIFY, 0x3a6d7c),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    probe.put(VTABLE + 0x2b8, "Q", CLASSIFY)


class AccumulatorProbe(RecipeProbe):
    def __init__(self, image):
        super().__init__(image)
        install_accumulator_classifier(self, image)
        self.counter_checks = []
        self.machine.hook_add(UC_HOOK_CODE, self.counter_result, begin=0x347ac1, end=0x347ac1)

    def counter_result(self, vm, address, size, data):
        if not self.nested:
            self.counter_checks.append(vm.reg_read(x86.UC_X86_REG_AL))

    def prepare_source(self, shape, flags, condition, taken_exit):
        HelperPlanProbe.prepare_source(self, shape, flags, condition, taken_exit)
        header = self.pointer_vector(self.helper + 0x3e0)[0]
        rows = self.read_block_code(header)
        compare = rows[-2]
        assert compare.opcode == "CMP64rr"
        copy = self.row("VMOVPDI2DIrr", compare.location - 4, "EAX", "XMM0")
        operation = Row(self.form, compare.location, ((IMMEDIATE, self.immediate),))
        self.write_block_code(header, (*rows[:-2], copy, operation, rows[-1]), 0)
        self.source_helper = self.source_graph(self.helper)
        if self.counter != "RAX":
            old, new = ((REGISTER, self.register_ids[name]) for name in ("RAX", self.counter))
            for block in self.pointer_vector(self.function + 0x3e0):
                before = self.read_block_code(block)
                after = [row._replace(operands=tuple(new if x == old else x for x in row.operands)) for row in before]
                self.write_block_code(block, after, 0)
        self.source_caller = self.source_graph(self.function)

    def rejected_caller(self, form):
        # Run the module driver to its ordinary return. The topology audit's declined case
        # expects a later loop-output rejection, so use its module setup directly for this earlier exit.
        self.form, self.immediate, self.counter = form, 7, "RAX"
        self.nested = self.supply_type = self.admitted = False
        self.clone = self.nested_loop = self.requests = self.fixture_relinks = 0
        self.lift_order, self.differences, self.visited, self.selected = [], [], [], []
        self.gates.clear()
        self.used_outputs.clear()
        self.publications, self.nested_results, self.counter_checks = [], [], []
        self.seed_arithmetic_defaults()
        self.prepare_source("head_6", "branch_and_returns", 5, False)
        self.prepare_registration()
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, _, self.main = self.setup_native_module(self.context, self.stack_pointer, state=self.state, output=output)
        self.advance(VISIT, RETURN)
        assert self.source_graph(self.function) == self.source_caller and self.source_graph(self.helper) == self.source_helper
        assert self.selected == [0x500] and not self.admitted and not self.requests and not self.publications
        gates = [gate for _, gate in self.gates]
        assert gates == ["memory_bases", "counter_uses"] and self.counter_checks == [0]
        return dict(form=form, caller_counter=self.counter, gates=gates, clone_requests=self.requests)

    def opcodes_with_implicit_results(self):
        row = self.reserve(32)
        accepted = {}
        for opcode in range(OPCODE_COUNT):
            self.put(row, "I", opcode)
            name = self.opcode_name(opcode)
            result = self.call(CLASSIFY, ((x86.UC_X86_REG_RDX, row),)) & 255
            assert result in (0, 1) and bool(result) == has_packed_accumulator_result(name)
            if result:
                accepted[name] = opcode
        assert set(accepted) == OPCODES.keys()
        return accepted

    def case(self, encoder, decoder, form, immediate, loads, counter):
        self.header_loads, self.counter, self.events = loads, counter, []
        self.pending = self.expected = None
        self.counter_checks.clear()
        leaf = encode_case(self, encoder, decoder, form, immediate, 5, True, prefix_address=PREFIX_ADDRESS)
        assert self.counter_checks == [1] and self.pending is None
        assert [event["scalar_recipe"] for event in self.events] == ["VMOVPDI2DIrr", form]
        encoder.set_instruction(self.opcodes[form], ((IMMEDIATE, immediate),))
        raw, fixup = encoder.encode()
        assert fixup is None and raw == bytes((OPCODES[form],)) + (immediate & 0xffffffff).to_bytes(4, "little")
        operation, = decoder.disasm(raw, 0)
        assert operation.reg_name(operation.operands[0].reg) == "eax"
        assert operation.operands[1].imm & 0xffffffff == immediate & 0xffffffff
        assert raw in bytes.fromhex(leaf["flags_prefix"]) and leaf["redirected_calls"] == 3
        leaf.update(caller_counter=counter, header_loads=loads, scalar_accumulator_bytes=raw.hex(),
                    allocation_start=self.start_ordinal, allocation_end=self.registers.next_ordinal,
                    emitted_rows=[row for ev in self.events for row in ev["instructions"]])
        return leaf


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert instructions[0x8425cb].op_str == "qword ptr [rax + 0x2b8]"
    p, encoder = AccumulatorProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    declines = [p.rejected_caller(form) for form in OPCODES]
    accepted = p.opcodes_with_implicit_results()
    cases = [p.case(encoder, decoder, form, imm, loads, counter)
             for form, imm, (loads, counter) in product(OPCODES, (-1, 1, 0x55555555), ((2, "RSI"), (10, "R13")))]
    with TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "helpers.S").write_text(assembly(cases, prefix_address=PREFIX_ADDRESS, stride=CELL_STRIDE))
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "helpers.S", "-o", "helpers.so"], cwd=path, check=True)
        library = ctypes.CDLL(str(path / "helpers.so"))
        totals = Counter()
        for i, case in enumerate(cases):
            totals.update(execute(library, i, case))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, checked_opcodes=OPCODE_COUNT, implicit_accumulator_ids=accepted,
                declined_callers=declines, published_helpers=len(cases), redirected_calls=sum(c["redirected_calls"] for c in cases),
                matched_rows=sum(len(c["emitted_rows"]) for c in cases), hardware=dict(totals), cases=cases,
                scope="The accumulator is defined inside the helper. The tested conditional branch is JNE.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
