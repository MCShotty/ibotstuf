"""Follow measured calls from two linked numerical PE fixtures into Intel's static code and exception directories."""

from collections import Counter
from functools import partial
import json

import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.windows_unwind import append_plain_unwind
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_independent_call_placement import (
    FIXTURE as REGISTER_LEAF, compile_call_profile, measure_workloads, order_and_finish, run_cli,
)
from .audit_intel_independent_pe_inlining import check_numeric_entries, trace_caller, write_callers
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_unwind_emission import Writer
from .audit_intel_retained_unwind_intake import Intake, U32X3, source_records
from .audit_intel_static_exception_directory import IMAGE_STATE, StaticExceptionDirectoryProbe
from .audit_intel_surviving_call_placement import FIXTURE as STACK_LEAF
from .audit_package_btf0 import TRACE_AGENT_SHA256


FIXTURES = {
    "register_leaf": (REGISTER_LEAF, "independent-call-placement.json", ((11, 4), (21, 17), (21, 18))),
    "stack_leaf": (STACK_LEAF, "surviving-call-placement.json", ((12, 4), (12, 114), (12, 115))),
}


def directory_rows(image):
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    return list(U32X3.iter_unpack(image.get_data(directory.VirtualAddress, directory.Size)))


def write_fixture_sections(translator, image, metadata, local_fixups, original_fixups):
    original = bytes(image.__data__)
    source_rows = directory_rows(image)
    assert len(source_rows) == 5 and len(image.sections) == 7
    rva = image.OPTIONAL_HEADER.SizeOfImage
    raw_end = max(section.PointerToRawData + section.SizeOfRawData for section in image.sections)
    assert raw_end == len(original)
    file_alignment = image.OPTIONAL_HEADER.FileAlignment
    section_alignment = image.OPTIONAL_HEADER.SectionAlignment
    writer = StaticExceptionDirectoryProbe(translator)
    assert writer.size_check([row[:2] for row in source_rows], len(metadata.payload))["accepted"]
    code_section = writer.write_image(original, metadata.payload, rva, raw_end, file_alignment, section_alignment, True,
                                      fixups=(local_fixups, original_fixups), exception_words=metadata.word_offsets,
                                      exception_ranges=metadata.metadata_ranges)
    assert code_section["status"] == "appended"
    translated_rows = []
    for start, end, cold, cold_end in metadata.metadata_ranges:
        assert start < end and cold == cold_end
        translated_rows.append(tuple(rva + word for word in U32X3.unpack_from(metadata.payload, start)))
    result = writer.collect_directory(source_rows, b"", translated_rows, metadata.metadata_ranges, active=True, rva=rva,
                                      payload_size=len(metadata.payload), file_alignment=file_alignment, section_alignment=section_alignment)
    state, = writer.get(IMAGE_STATE, "Q")
    _, saved = writer.get_current_image(state)
    assert digest(saved) == result["file_sha256"] and result["emitted_rows"] == len(source_rows) + len(translated_rows)
    output = pefile.PE(data=saved)
    assert directory_rows(output) == sorted(source_rows + translated_rows)
    assert output.OPTIONAL_HEADER.AddressOfEntryPoint == image.OPTIONAL_HEADER.AddressOfEntryPoint
    for before, after in zip(image.sections, output.sections[:-2], strict=True):
        assert before.VirtualAddress == after.VirtualAddress and before.get_data() == after.get_data()
        original_name = before.Name.rstrip(b"\0")
        assert after.Name.rstrip(b"\0") == (b".pdata0" if original_name == b".pdata" else original_name)
    text, pdata = output.sections[-2:]
    assert (text.Name.rstrip(b"\0"), text.VirtualAddress, text.Misc_VirtualSize) == (b".static", rva, len(metadata.payload))
    assert pdata.Name.rstrip(b"\0") == b".pdata" and pdata.VirtualAddress == result["emitted_directory_rva"]
    return output, dict(section_rva=rva, directory_rva=pdata.VirtualAddress, source_rows=source_rows, translated_rows=translated_rows,
                        code_section_file_sha256=code_section["file_sha256"], file_sha256=digest(saved), file_bytes=len(saved))


def check_image_entries(directory, image, entries, home_writers):
    # The Linux assembler preserves all distances in this linked numerical image, including calls from .aux.
    mapped = directory / "numeric-image.bin"
    mapped.write_bytes(image.get_memory_mapped_image())
    lines = [".text", ".p2align 4", "numeric_image:", f'.incbin "{mapped}"']
    return check_numeric_entries(directory, lines, [f"numeric_image+{entry}" for entry in entries],
                                 [int(entry in home_writers) for entry in entries])


def emit_profile(translator, image, worker, public, graphs, modeled, describe, functions, source, module, tool, directory,
                 *, fixture, prior):
    outer, leaf = functions
    final, placed, _ = order_and_finish(translator, image, worker, public, graphs, modeled, describe, functions, module)
    for key, value in placed.items():
        assert json.loads(json.dumps(value)) == prior["placement"][key]
    order = placed["writer_order"]
    rva = image.OPTIONAL_HEADER.SizeOfImage
    written = write_callers(translator, tool, worker.opcodes, modeled, final, source, functions, module, rva,
                            placement_indices=placed["indices"])
    for earlier in prior["placement"]["outputs"]:
        previous = bytearray(written.unrelocated)
        assert apply_runtime_relocations(previous, written.local_fixups, written.original_fixups, BASES[0], BASES[0] + earlier["placement"])
        assert previous.hex() == earlier["code"]
    rows = directory_rows(image)
    records = source_records(image, rows, {begin: end for begin, end, _ in rows if begin in module})
    intake = Intake(translator, BASES[0], image.get_memory_mapped_image(), rows, order, records, source_image=image)
    indexed = intake.run()
    assert set(indexed) == set(order) and all(record["kind"] == 0 for record in indexed.values())
    headers = {addr: bytes.fromhex(records[addr][0]["header"]) for addr in order}
    native = Writer(intake, order, {a: (written.extents[a], None) for a in order}, rva, written.unrelocated)
    metadata = native.emit()
    assert metadata == append_plain_unwind(written.unrelocated, written.extents, headers)
    saved, proof = write_fixture_sections(translator, image, metadata, written.local_fixups, written.original_fixups)
    output_file = directory / "profiled-calls.exe"
    output_file.write_bytes(saved.__data__)
    saved = pefile.PE(str(output_file))
    assert digest(saved.__data__) == proof["file_sha256"]
    assert saved.get_data(rva, len(written.code)) == written.code
    for address, (start, end, header) in zip(order, proof["translated_rows"], strict=True):
        assert (start - rva, end - rva) == written.extents[address]
        assert saved.get_data(header, len(headers[address])) == headers[address]

    source_starts = [row[0] for row in rows]
    translated = {a: rva + written.extents[a][0] for a in order}
    entries = [*source_starts, *translated.values()]
    traces = {entry: trace_caller(saved, entry, leaf) for entry in entries}
    normal = saved.OPTIONAL_HEADER.AddressOfEntryPoint
    assert [pc for pc, _ in traces[normal]["trace"] if pc in entries] == [normal, outer, leaf]
    outer_path = [pc for pc, _ in traces[translated[outer]]["trace"] if pc in entries]
    expected = [translated[outer]]
    if traces[translated[outer]]["calls"]:
        expected.append(translated.get(leaf, leaf))
    assert outer_path == expected and len(expected) == (1 if prior["inlining"]["clones"] else 2)
    home_writers = {leaf, translated.get(leaf, leaf)} if fixture == "stack_leaf" else set()
    return dict(**proof, writer_order=order, extents=written.extents, indexed=indexed, input_code=written.unrelocated.hex(),
                local_fixups=written.local_fixups, original_fixups=written.original_fixups,
                metadata=metadata.payload.hex(), word_offsets=metadata.word_offsets, metadata_ranges=metadata.metadata_ranges,
                linked_code=written.code.hex(), image_entry=normal, entries=entries, tracks_home=sorted(home_writers),
                traces=traces, hardware=check_image_entries(directory, saved, entries, home_writers))


def run_profile(outer_calls, independent_calls, dll, agent, directory, tool, *, fixture):
    assembly, name, _ = FIXTURES[fixture]
    historical = json.loads((EVIDENCE / name).read_bytes())
    assert historical["sha256"] == REFERENCE_SHA256 and historical["trace_agent_sha256"] == TRACE_AGENT_SHA256
    prior, = (case for case in historical["cases"] if (case["outer_calls"], case["independent_leaf_calls"]) == (outer_calls, independent_calls))
    _, case = compile_call_profile(outer_calls, independent_calls, dll, agent, directory, tool, fixture=assembly,
                                   placement_check=partial(emit_profile, fixture=fixture, prior=prior))
    for key in ("source_pe_sha256", "profile", "inlining"):
        assert json.loads(json.dumps(case[key])) == prior[key]
    return dict(fixture=fixture, outer_calls=outer_calls, independent_calls=independent_calls, source_pe_sha256=case["source_pe_sha256"],
                profile=case["profile"], inlined=bool(case["inlining"]["clones"]), **case["placement"])


def audit(dll, agent, directory, tool):
    cases, totals = [], Counter()
    for name, (_, _, workloads) in FIXTURES.items():
        group = directory / name
        group.mkdir()
        cases.extend(measure_workloads(dll, agent, group, tool, workloads, partial(run_profile, fixture=name)))
    for case in cases:
        totals.update(profiles=1, hardware_returns=case["hardware"]["result_checks"], home_slot_checks=case["hardware"]["home_slot_checks"],
                      translated_rows=len(case["translated_rows"]), source_rows=len(case["source_rows"]),
                      statically_linked_bytes=len(bytes.fromhex(case["linked_code"])), file_bytes=case["file_bytes"])
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, cases=cases, totals=dict(totals))


if __name__ == "__main__":
    run_cli(audit, __doc__)
