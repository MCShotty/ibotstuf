"""Compare raw-PE relative switch discovery, profile ordering and final bytes with the original Intel passes."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.raw_pic_layout import lay_out_relative_switch, read_relative_switch
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_compiled_pic_output import bind_switch, build_pic, write_translation
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_layout_modes import DEFAULT_SMALL_THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profiled_pic_output import decode_pic, hardware_returns, place, repair_pic
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach, workloads
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_package_profile_records import RecordAttachmentProbe
from .intel_switch_cfg import NativeSwitchCFG
from .llvm19_mc import build_encoder


PRIOR = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-pic-output.json"


@dataclass
class SwitchBuild:
    index_bits: int
    scheduled: bool
    source_text: str
    table_slots: int
    profiles: tuple
    prior: dict | None = None
    case_actions: tuple | None = None


def distributions():
    for name, weights in workloads():
        yield name, weights, 1.0
    for left, right in ((0, 1), (0, 7), (1, 8)):
        for extra in (left, right, None):
            counts = [1] * 9
            counts[left] = counts[right] = 32
            if extra is not None:
                counts[extra] += 1
            yield f"pair_{left}_{right}_extra_{extra}", counts, 1.0
    for name, counts in workloads():
        if name in ("case_0", "default"):
            yield name + "_partial", counts, 0.75


def audit(dll, directory, builds=None):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    tool = build_encoder(directory)
    assert subprocess.check_output([tool, "--version"], text=True).strip() == "19.1.7"
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    regs = {int(index): name for index, name in map(str.split, names)}
    intel, binder = DecodedJumpTables(image), DecodedJumpLabels(image)
    layout, reader = SwitchLayout(image), RecordAttachmentProbe(image)
    tables, normal, static = NativePicTableLowerer(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    alignment = BlockAlignmentProbe(image)
    if builds is None:
        profiles = tuple((*case, DEFAULT_SMALL_THRESHOLD) for case in distributions())
        builds = [SwitchBuild(v["index_bits"], v["scheduler_enabled"], SOURCE, 8, profiles, v)
                  for v in json.loads(PRIOR.read_bytes())["variants"]]
    else:
        builds = tuple(builds)
    cfg = NativeSwitchCFG(intel.decoder) if any(build.prior is None for build in builds) else None
    variants, hardware, actions = [], [], []
    for build in builds:
        bits, scheduled = build.index_bits, build.scheduled
        pe, original, assembly, ranges = build_pic(directory, bits, scheduled, source_text=build.source_text,
                                                   table_slots=build.table_slots)
        source_hash = hashlib.sha256(original).hexdigest()
        if build.prior is not None:
            assert source_hash == build.prior["source_sha256"]
        base = pe.OPTIONAL_HEADER.ImageBase
        start = ranges["choose"]["start_rva"]
        size = ranges["choose"]["end_rva"] - start
        body = pe.get_data(start, size)
        source = read_relative_switch(tool, body, base + start, lambda va, length: pe.get_data(va - base, length), regs)
        bound = bind_switch(intel, binder, pe, assembly, size)
        switch = decode_pic(intel, pe, assembly, bound)
        assert (source.case_offsets, source.default, source.dispatch, source.jump, source.table) == (
            switch.case_offsets, switch.default, switch.dispatch, switch.jump, base + switch.table)
        assert tuple(source.blocks) == switch.heads
        assert {k: tuple(r.address for r in v) for k, v in source.blocks.items()} == {
            k: tuple(r.location for r in v) for k, v in switch.blocks.items()}
        successors, original_cfg = (None, None) if build.prior is not None else cfg.build(switch, bound["taken_pairs"])
        emulator = SourceExecution(switch, pe, case_actions=build.case_actions)
        prior = {p["workload"]: p for p in build.prior["profiles"]} if build.prior is not None else {}
        outputs, profiles = [], []
        for name, weights, quality, threshold in build.profiles:
            visits, arcs = emulator.measure(weights)
            order, positions, staged, predicted = lay_out_relative_switch(
                source, visits, arcs, quality=quality, precise_max_blocks=threshold, table_order_cfg=build.prior is not None)
            # The original profile reader, reorder pass and PE writer start from the independently decoded Intel switch.
            selected = layout.apply(switch, visits, arcs, attach(reader, switch, arcs), quality,
                                    precise_max_blocks=threshold, dispatch_successors=successors)
            graph, native_order = repair_pic(layout, binder, switch, bound)
            assert tuple(selected["order"]) == native_order == order
            moved, native_positions, branch = place(intel, graph, native_order, bound)
            assert positions == native_positions
            emitted, result = write_translation(intel, tables, normal, static, alignment, pe, original, moved)
            actual = emitted.get_data(result["added_rva"], result["normal_relocated_bytes"])
            assert predicted == actual and staged.table_offsets == ((source.table, result["table_offset"]),)
            array = tuple(w for w, in struct.iter_unpack("<i", predicted[result["table_offset"]:]))
            assert array == tuple(result["emitted_words"])
            if name in prior:
                assert result["static_sha256"] == prior[name]["static_sha256"]
            profiles.append(dict(workload=name, quality=quality, source_calls=visits[0],
                                 visits=sorted(visits.items()), edges=sorted((a, b, n) for (a, b), n in arcs.items()),
                                 order=order, guard=branch, table_offset=result["table_offset"], signed_table_words=array,
                                 section=predicted.hex(), original_pe_sha256=result["static_sha256"]))
            if build.prior is None:
                previous_order = lay_out_relative_switch(source, visits, arcs, quality=quality, precise_max_blocks=threshold,
                                                         table_order_cfg=True)[0]
                profiles[-1].update(tsp_threshold=threshold, solver=selected["solver"], table_order_changes_layout=previous_order != order)
            outputs.append(predicted)
        raw_table = pe.get_data(source.table - base, len(source.case_offsets) * 4)
        hardware.append((bits, body, raw_table, outputs))
        actions.append(build.case_actions)
        data_section = pe.get_section_by_rva(source.table - base)
        variants.append(dict(index_bits=bits, scheduled=scheduled, source_pe_sha256=source_hash, address=source.start,
                             function=body.hex(), data_address=base + data_section.VirtualAddress,
                             data_section=pe.get_data(data_section.VirtualAddress, data_section.Misc_VirtualSize).hex(),
                             source_case_offsets=source.case_offsets, profiles=profiles))
        if original_cfg is not None:
            variants[-1].update(cfg_edge_order="source-target", native_cfg=original_cfg,
                                source_blocks=len(source.blocks), source_default=source.default, case_actions=list(emulator.actions))
    # Only the raw function, data section and profile are available in the second interpreter.
    isolated = directory / "standalone"
    shutil.copytree(Path(__file__).resolve().parents[1] / "reference", isolated / "ibot/reference",
                    ignore=shutil.ignore_patterns("__pycache__"))
    inputs = []
    for v in variants:
        raw = {key: v[key] for key in ("address", "function", "data_address", "data_section")}
        if "cfg_edge_order" in v:
            raw["cfg_edge_order"] = v["cfg_edge_order"]
        raw["profiles"] = [{key: p[key] for key in ("visits", "edges", "quality", "tsp_threshold") if key in p} for p in v["profiles"]]
        inputs.append(raw)
    (isolated / "input.json").write_text(json.dumps(dict(variants=inputs)))
    repeated = subprocess.check_output([sys.executable, "-ES", "-m", "ibot.reference.raw_pic_layout", "input.json",
                                        "--encoder", tool], cwd=isolated)
    expected = [[{key: p[key] for key in ("order", "table_offset", "section")} for p in v["profiles"]] for v in variants]
    assert json.loads(repeated) == json.loads(json.dumps(expected))
    return dict(sha256=REFERENCE_SHA256, llvm="19.1.7", variants=variants,
                hardware_pairs=hardware_returns(directory, hardware, case_actions=actions), standalone_sha256=hashlib.sha256(repeated).hexdigest(),
                scope=["function bytes and extent, PE data at the discovered address, entry counts and observed branch traffic",
                       "unsigned guard, signed four-byte table-relative slots, load and add into the target register",
                       "all output sections compared with Intel's static writer before testing them on x86-64"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + "\n")
