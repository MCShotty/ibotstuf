"""Run Intel's profile exclusion and original-image call fixups on private PE fixtures."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile

from ibot.reference.function_order import ProfiledFunction, function_emission_order
from ibot.reference.profile_records import BRANCH
from .audit_intel_filtered_function_removal import FunctionRemovalProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_late_cfg import encode_rows
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, write_linked_image
from .audit_intel_native_decoded_module import decode_function
from .audit_intel_optimized_static_execution import BASES, CALLEE, execute
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe, XDATA_RVA, exception_image
from .audit_intel_profiled_module_execution import TEXT_RVA
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT
from .audit_package_translation_handoff import DEFAULT_FREQUENCY


CALLER_HITS, UNPROFILED = 300, 0xB0
RANGES = {
    "find_source_symbol_during_layout": (0x15636C, 0x156407),
    "resolve_call_to_original_image": (0x158854, 0x15887F),
    "resolve_call_to_translated_image": (0x1589F9, 0x158A38),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in ((0x1563A2, "0x32ed20"), (0x1563BE, "0x32eae0"), (0x1563F7, "rax, qword ptr [rax + 0x30]"),
                          (0x158866, "rdx, qword ptr [rcx + 0x90]"), (0x158878, "edi, edi"),
                          (0x158A0B, "rdx, qword ptr [rcx + 0x2b8]"), (0x158A1D, "edi, 1")):
        assert code[site].op_str == operands, hex(site)
    return ranges


def fixture(caller, callee, prefix, hits):
    call = caller + prefix + 2
    fn = b"\x90" * prefix + b"\xeb\x00\xe8" + struct.pack("<i", callee - call - 5) + b"\xc3"
    code = bytearray(b"\xcc" * (UNPROFILED + 1))
    code[caller:caller + len(fn)] = fn
    code[callee:callee + len(CALLEE)] = CALLEE
    code[UNPROFILED] = 0xC3
    offsets = tuple(sorted(((caller, caller + len(fn)), (callee, callee + len(CALLEE)), (UNPROFILED, UNPROFILED + 1))))
    rows = tuple((lo + TEXT_RVA, hi + TEXT_RVA, XDATA_RVA) for lo, hi in offsets)
    records = (
        (0, 0, TEXT_RVA + caller + prefix, TEXT_RVA + call, CALLER_HITS, 1),
        (0, 0, TEXT_RVA + call, TEXT_RVA + callee, CALLER_HITS, 0),
        (0, 0, TEXT_RVA + callee + 1, TEXT_RVA + callee + 4, hits, 2),
    )
    return bytes(code), rows, b"".join(BRANCH.pack(*row) for row in records)


def select_functions(probe, graphs, branches, caller, callee, hits, restriction):
    specs = []
    for (start, end), graph in graphs.items():
        addresses = tuple(block.address for block in graph)
        layout = tuple((block.address, finish, block.rows[-1].location)
                       for block, finish in zip(graph, (*addresses[1:], end), strict=True))
        successors = tuple(tuple(addresses.index(target) for target in block.successors) for block in graph)
        specs.append((start, end, layout, successors))
    only = dict(all=(), caller=(caller,), unprofiled=(TEXT_RVA + UNPROFILED,))[restriction]
    text = " ".join(f"{BASES[0] + rva:x}" for rva in only)
    expected_hot = (caller, callee) if hits > DEFAULT_FREQUENCY else (caller,)
    return probe.replay(TEXT_RVA, text, only, specs, branches, expected_hot)


def write_functions(writer, encoder, opcodes, graphs, counts, translated_rva, reorder, *, placement_indices=None):
    retained = {start: graph for (start, _), graph in graphs.items() if start in counts}
    indices = ({rva: i for i, rva in enumerate(reversed(retained))} if placement_indices is None else placement_indices)
    assert indices.keys() == retained.keys()
    rows = tuple(ProfiledFunction(BASES[0] + rva, index, counts[rva], 1.0) for rva, index in indices.items())
    writer.cursor, writer.allocations = HEAP, {}
    writer.put(FRAGMENT_MODE, "I", 1)
    emission = writer.emit(writer.seed_functions(rows), (), reorder)
    expected = function_emission_order(indices, (), reorder=reorder).emitted
    if placement_indices is None:
        assert expected == tuple(sorted(retained, reverse=reorder))
    assert emission.emitted == tuple(BASES[0] + rva for rva in expected)
    if not retained:
        return None
    fragments = {BASES[0] + start: (0,) * len(graph) for start, graph in retained.items()}
    layout, diagnostics = writer.flatten(fragments)
    assert not diagnostics
    labels = {block.address: (BASES[0] + start, i) for start, graph in retained.items() for i, block in enumerate(graph)}
    bodies, transfers, originals = {}, {}, {}
    by_key = {labels[block.address]: block.rows for graph in retained.values() for block in graph}
    for key in layout:
        body = []
        for row, opcode, code, fixup in encode_rows(by_key[key], encoder, opcodes):
            if fixup is not None:
                target, = (value for kind, value in row.operands if kind == SYMBOL)
                destination = labels.get(target)
                if destination is None:
                    assert row.opcode == "CALL64pcrel32" and target not in retained
                    assert any(start == target for start, _ in graphs)
                    destination = BASES[0] + target, 0
                    originals[destination] = target
                condition = next((value for kind, value in row.operands if kind == IMMEDIATE), None)
                transfers[key, len(body)] = destination, opcode, code, fixup, condition
            body.append((opcode, code))
        bodies[key] = 1, tuple(body)
    return writer.write_with_fixups(layout, fragments, bodies, transfers, original_targets=originals,
                                    translated_rva=translated_rva)


def compare(image, *, preserve_source_call=None):
    discovery, decoder, admission = FunctionDiscoveryProbe(image), NativeX86Decoder(image), FunctionRemovalProbe(image)
    encoder, pe_writer = EmissionProbe(image), StaticEmissionProbe(image)
    opcodes = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    writer = ModuleRelocationWriter(image, opcodes["CALL64pcrel32"])
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for (caller, callee), prefix, hits, restriction, reorder in product(
            ((0, 0x80), (0x80, 0)), (1, 9), (0, 19, 20, 21, 300), ("all", "caller", "unprofiled"), (False, True)):
        source, rows, branches = fixture(caller, callee, prefix, hits)
        caller_rva, callee_rva = TEXT_RVA + caller, TEXT_RVA + callee
        source_layout = exception_image(source, rows)
        data, rva, _, _ = source_layout
        extents, indexed = discovery.discover(data, BASES[0], True)
        assert indexed == 12 * len(rows)
        pe = pefile.PE(data=bytes(data), fast_load=True)
        decoder.load(bytes(pe.sections[0].get_data()))
        graphs = {(lo, hi): decode_function(decoder, lo - TEXT_RVA, hi - TEXT_RVA, registers) for lo, hi in extents}
        selected = select_functions(admission, graphs, branches, caller_rva, callee_rva, hits, restriction)
        observed_counts = admission.observations[-1]
        counts = {start: max(actual["block_counts"]) for (start, _), actual in zip(graphs, observed_counts, strict=True)
                  if start in selected["retained"]}
        assert counts == {start: CALLER_HITS if start == caller_rva else hits for start in selected["retained"]}
        expected = set() if restriction == "unprofiled" else {caller_rva}
        if restriction == "all" and hits > DEFAULT_FREQUENCY:
            expected.add(callee_rva)
        assert set(counts) == expected
        if preserve_source_call is not None and caller_rva in counts and callee_rva not in counts:
            for extent, observed in zip(graphs, observed_counts, strict=True):
                if extent[0] == caller_rva:
                    graphs[extent] = preserve_source_call(graphs[extent], observed, branches, callee_rva, reorder)
                    break
        translated = write_functions(writer, encoder, opcodes, graphs, counts, rva, reorder)
        totals.update(controls=1, exclusions=len(selected["excluded"]), kept_functions=len(counts))
        totals["removed_allocations"] += selected["freed_allocations"] - selected["freed_filter_allocations"]
        digest.update(repr((selected, counts)).encode("ascii"))
        if translated is None:
            assert not counts
            totals["empty_translations"] += 1
            continue
        native_extents = tuple((lo - TEXT_RVA, hi - TEXT_RVA) for lo, hi in extents if lo in counts)
        output, _, static, image_hash = write_linked_image(
            pe_writer, disassembly, translated, source, native_extents, sections=2, entry_offset=caller, source_layout=source_layout,
        )
        assert (len(translated.fixups), len(translated.original_fixups)) == ((3, 0) if callee_rva in counts else (1, 1))
        assert set(translated.metadata) == {(BASES[0] + entry, 0) for entry in counts}
        for base, zero, entry in product(BASES, (False, True), counts):
            inputs = dict(zero_flag=zero, accumulator=0x123456789ABCDEF, argument=19)
            original = execute(source, base + TEXT_RVA, entry_offset=entry - TEXT_RVA, **inputs)
            start, _ = translated.metadata[BASES[0] + entry, 0]
            actual = execute(output, base + static, entry_offset=start,
                             additional_sections=((base + TEXT_RVA, source),), **inputs)
            assert actual == original == (inputs["accumulator"], inputs["argument"] if zero else inputs["accumulator"])
            totals["execution_pairs"] += 1
        totals.update(images=1, translated_fixups=len(translated.fixups), calls_into_source=len(translated.original_fixups))
        digest.update(bytes.fromhex(image_hash))
        if caller == 0 and prefix == 9 and hits in (20, 21) and restriction != "unprofiled":
            witnesses.append(dict(forced_order=reorder, helper_hits=hits, restriction=restriction, retained=selected["retained"],
                                  translated_fixups=translated.fixups, original_fixups=translated.original_fixups,
                                  file_sha256=image_hash))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["pe-function-discovery.json", "filtered-function-removal.json", "module-writer-relocations.json"],
                  fixtures=["constructed profiling records at decoded branch sites",
                            "surviving CFGs copied into the writer state with supplied function-order indices",
                            "same-fragment assembler callback and synthetic definitions for source symbols",
                            "private two-section PE output with an added .static section"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
