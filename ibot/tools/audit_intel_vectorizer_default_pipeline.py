"""Follow the selected signature, generated helper, caller and metadata with Intel's addition default."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN
from .audit_intel_vectorizer_caller_emission import CALL_LOCATIONS, PACKED_OPCODES
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_vectorizer_preheader_saves import balanced_stack
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_vectorizer_translation_metadata import VectorizerTranslationMetadataProbe, check_buffers
from .audit_intel_vectorizer_writer_layout import measure_blocks
from .audit_intel_x86_emission import EmissionProbe


RANGES = {
    "submit_the_generated_helper_for_lowering": (0x34464C, NESTED_RETURN),
    "publish_its_selected_body": (0x346CCA, 0x346CF3),
    "save_registers_on_the_other_incoming_path": (0x8522C3, 0x8522D0),
    "release_the_plan_after_success": (0x347D7D, 0x347D90),
}
EXPECTED_EDGES = ((1,), (7, 8), (2, 3), (), (6, 5), (3,), (2,), (6,), (9,), (4, 9))


class DefaultPipelineProbe(VectorizerDriverReturnProbe):
    def relink_latch(self, latch, entry, slot):
        super().relink_latch(latch, entry, slot)
        self.fixture_relinks += 1

    def check_nested(self, taken_exit, mode):
        result = super().check_nested(taken_exit, mode)
        assert self.get(ADDOPS_INLINE_THRESHOLD, "I") == (500,) and not self.supply_type
        assert not self.builder_calls
        self.helper_count = result
        return result

    def check_final_helper(self, taken_exit, load, *, count_mode):
        result = super().check_final_helper(taken_exit, load, count_mode=count_mode)
        self.helper_report = result
        return result

    def original(self, taken_exit, load):
        self.fixture_relinks = 0
        self.visited, self.selected = [], []
        self.body_rows, self.final_helper, self.cache_hits = (), 0, 0
        self.helper_load = load
        result = self.check_nested(taken_exit, "original")
        assert self.fixture_relinks == 0 and self.visited == self.selected == [0x500]
        assert result["stop_rva"] == NESTED_RETURN and result["blocks"] == 4 and result["backedge_count"] is None
        return result

    def with_latch_control(self, encoder, writer, decoder, taken_exit, load):
        self.fixture_relinks = 0
        returned = self.check_return(taken_exit, load, count_mode="relinked_default")
        assert self.fixture_relinks == 1 and not self.supply_type and not self.builder_calls
        assert self.helper_count["guard"] == dict(register=404, width=8, compare_opcode="CMP32ri", branch_condition=6)
        assert self.helper_count["latch_matches"] == [True] and self.helper_count["recurrence_registers"] == [400]
        assert self.materializations == [(self.register_ids["R10"], False), (self.register_ids["R10"], True)]
        blocks = self.pointer_vector(self.function + 0x3E0)
        assert tuple(row.opcode for row in self.read_block_code(blocks[-1])) == PACKED_OPCODES
        measures = measure_blocks(self, encoder)
        assert blocks == self.pointer_vector(self.function + 0x410)
        indices = {block: i for i, block in enumerate(blocks)}
        edges = tuple(tuple(indices[dest] for dest in self.pointer_vector(block + 0x28)) for block in blocks)
        assert edges == EXPECTED_EDGES
        assert sum(len(block.branches) for block in measures) == 9
        helper_symbols = (self.calls(self.read_block_code(blocks[2])), self.registered_symbol(self.final_helper)[0])
        assert balanced_stack(self.describe_graph(blocks, helper_symbols))
        buffer_rows = []
        if load == "VMOVSSrm":
            buffer_rows = check_buffers(self, encoder, writer, decoder, measures, taken_exit)
            assert len(buffer_rows) == 4
            assert all((r["new_image_rows"], r["original_image_rows"]) == (15, 32) for r in buffer_rows)
        return dict(fixture_relinks=self.fixture_relinks, helper_count=self.helper_count, final_helper=self.helper_report,
                    caller_count_register="R10", caller_count_builders=self.builder_calls.copy(),
                    caller_saved_registers=["RCX", "RDI", "RDX", "RSI"],
                    caller_save_sites=[0x85240F, 0x8522D0], caller_restore_sites=[0x852D21, 0x852780],
                    caller_successors=edges, direct_call_offsets=CALL_LOCATIONS, driver=returned, buffers=buffer_rows)


def compare(image):
    probe = DefaultPipelineProbe(image)
    encoder, writer = EmissionProbe(image), VectorizerTranslationMetadataProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    totals, pairs = Counter(), []
    for taken_exit, load in product((False, True), LOADS):
        natural = probe.original(taken_exit, load)
        control = probe.with_latch_control(encoder, writer, decoder, taken_exit, load)
        totals.update(source_fixtures=1, original_nested_rejections=1, completed_controlled_passes=1,
                      explicit_latch_relinks=control["fixture_relinks"], supplied_types=0,
                      buffers=len(control["buffers"]), relocation_records=sum(
                          r["new_image_rows"] + r["original_image_rows"] for r in control["buffers"]))
        pairs.append(dict(taken_exit=taken_exit, source_helper_opcode=load, original=natural, latch_control=control))
    return dict(totals=dict(totals), pairs=pairs)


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
    result = dict(sha256=digest, ranges=ranges, fixtures=[
        "decoded self-loop satisfying the native signature with three source calls and 16 literal loads",
        "paired native helper construction with original latch or one component relink of its ADD operand",
        "Intel arithmetic defaults and native type selection throughout the caller and helper",
        "two output alignments and both directions of placement for the floating-point helper's literals",
    ], **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
