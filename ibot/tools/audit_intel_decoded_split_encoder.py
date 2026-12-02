"""Capture decoded inputs and reproduce Intel's split sections using upstream LLVM's x86 MC backend."""

import argparse
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.function_order import CallSample
from ibot.reference.guarded_block_layout import JCC, JMP
from ibot.reference.llvm_split_replay import replay
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_competing_scalar_fragments import padding
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_decoded_cold_split import decoded_input
from .audit_intel_decoded_split_image import on_host
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_region_image import emit_image
from .audit_intel_profiled_scalar_image import adopt_split, link_split_module
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_split_direct_call_image import object_call, prepare_call
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


CALL_SYMBOL = 1_000_000
PRIOR = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/decoded-split-image.json"


def build_encoder(directory):
    source = Path(__file__).with_name("encode_llvm19_x86.cpp")
    include = os.environ.get("LLVM19_INCLUDE_DIR")
    if include is None:
        config = shutil.which("llvm-config-19")
        include = subprocess.check_output([config, "--includedir"], text=True).strip() if config else "/usr/include/llvm-19"
    include = Path(include)
    executable = directory / "encode-mc"
    subprocess.run(["c++", "-O2", "-std=c++17", "-I", include, "-I", include.parent / "llvm-c-19",
                    source, "-lLLVM-19", "-o", executable], check=True)
    return executable


def save_function(vm, address):
    fn, movable, symbols, _ = decoded_input(vm, address)
    local = {symbol: label for label, symbol in symbols.items()}
    blocks = []
    for b in fn.blocks:
        code = []
        for row in b.code:
            operands = []
            for kind, value in row.operands[:prime_operand_count(row.operands)]:
                if kind == SYMBOL:
                    if row.opcode == "CALL64pcrel32":
                        assert value == vm.call_symbol
                        value = CALL_SYMBOL
                    else:
                        assert row.opcode in JCC or row.opcode in JMP
                        value = local[value]
                operands.append((kind, value))
            code.append((row.opcode, row.flags, row.location, operands))
        blocks.append(dict(label=b.label, count=b.count, code=code,
                           edges=[(e.target, e.kind, e.samples, e.misses) for e in b.successors]))
    return dict(address=address, count=fn.count, quality=fn.profile_quality, layout=fn.layout, movable=sorted(movable),
                blocks=blocks)


def collect(image, decoder, encoder, regs, cs, prior):
    condition = prior["condition"]
    if prior["kind"] == "direct":
        secondary = prior["calls_secondary"]
        vm, raw, profile = prepare_call(image, decoder, regs, cs, condition, bytes.fromhex(prior["prefix"]), "sampled",
                                        prior["external_count"], entry=6 if secondary else 0)
    else:
        secondary = False
        vm, info = counted_module(image, decoder, regs, cs, condition, 10_000, bytes.fromhex(PAIRS[0][0]), "default",
                                  sampled_misses=prior["misses"], loop_code=padding(prior["hot"]),
                                  exit_code=padding(prior["cold"]), exit_nops=prior.get("exit_nops", 0))
        raw = {CALLEE: bytes.fromhex(info["callee_bytes"]), CALLER: bytes.fromhex(info["caller_bytes"])}
    dependency_pass(vm)
    source = [save_function(vm, fn) for fn in (CALLEE, CALLER)]
    split = ProfiledSplitProbe(image)
    split.import_functions(vm, (CALLEE, CALLER))
    trials = [split.run(fn) for fn in (CALLEE, CALLER)]
    adopt_split(vm, split)
    targets, samples = [], ()
    if prior["kind"] == "direct":
        targets.append((CALL_SYMBOL, CALLEE, int(secondary)))
        call_at, = {object_call(m) for m in trials[1]["measured"]}
        samples = (CallSample(1, 0, profile["caller_head_count"], call_at),)
    writer = ModuleRelocationWriter(image, vm.opcodes["CALL64pcrel32"])
    output, sizes, _, order, _ = link_split_module(vm, encoder, writer, samples)
    for fn in source:
        _, _, _, selected = decoded_input(vm, fn["address"])
        fn["alignments"] = [(label, *selected[label]) for label in fn["layout"]]
    owned = vm.vector(vm.functions[CALLEE] + 0x3e0)
    label, = (i for i, b in enumerate(owned) if vm.get(b + 0x80, "I")[0] == 6)
    entries = [(CALL_SYMBOL, label)] if secondary else []
    pe, linked, digest, _ = emit_image(vm, StaticExceptionDirectoryProbe(image), output, raw, cs)
    source_text = pe.get_data(CALLEE - pe.OPTIONAL_HEADER.ImageBase, CALLER - CALLEE + len(raw[CALLER]))
    host = dict(condition=condition, calls_secondary=secondary, source_text=source_text.hex(), source_entry=CALLER - CALLEE,
                source_callee_entry=0, source_secondary_entry=6, output_entry=output.positions[CALLER, 0],
                output_callee_entry=output.positions[CALLEE, 0], output_secondary_entry=output.positions[CALLEE, source[0]["layout"].index(label)])
    if "pe_sha256" in prior:
        assert digest == prior["pe_sha256"] and linked.hex() == prior["output_text"]
        assert all(prior[key] == value for key, value in host.items())
        assert list(output.fixups) == list(map(tuple, prior["transfers"]))
    observed = dict(plans=[dict(retained=t["retained"], fragments=t["final_fragments"],
                                measured=[(m["hot"], m["cold"], m["block_ranges"]) for m in t["measured"]]) for t in trials],
                    order=order, node_sizes=[sizes[fn] for fn in (CALLEE, CALLER)], unrelocated=output.code.hex(),
                    code=linked.hex(), relocations=output.fixups, extents=[(*key, *span) for key, span in output.metadata.items()])
    return dict(functions=source, calls=targets, secondary_entries=entries), observed, host


def audit(dll, directory):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[5])
    upstream = build_encoder(directory)
    version = subprocess.check_output([upstream, "--version"], text=True).strip()
    assert version == "19.1.7"
    register_lines = subprocess.check_output([upstream, "--registers"], text=True).splitlines()
    names = decode_aliases(image)[0]
    assert register_lines == [f"{i} {name}" for i, name in enumerate(names) if i]
    regs = {n: i for i, n in enumerate(names)}
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    prior_bytes = PRIOR.read_bytes()
    prior = json.loads(prior_bytes)
    extra = [dict(condition=cc, kind="inlined", misses=misses, hot=0, cold=0, exit_nops=nops)
             for cc in (4, 5) for misses, nops in ((0, 0), (0, 3), (0, 4), (22_224, 0), (22_224, 5), (22_224, 6))]
    inputs, expected, host_cases = [], [], []
    for case in (*prior["cases"], *extra):
        item, observed, host = collect(image, decoder, encoder, regs, cs, case)
        inputs.append(item)
        expected.append(observed)
        host_cases.append(host)
        gc.collect()
    recovered = replay(inputs, upstream)
    # The native writer's map iterates by function. The emitted spans compare by address.
    for got, want in zip(recovered["results"], expected, strict=True):
        want["extents"].sort(key=lambda x: x[2])
        assert got == want

    # A separate interpreter in a directory containing only the reference package
    # repeats every decision and byte comparison from the saved inputs.
    isolated = directory / "standalone"
    package = isolated / "ibot/reference"
    shutil.copytree(Path(__file__).resolve().parents[1] / "reference", package, ignore=shutil.ignore_patterns("__pycache__"))
    inputs_only, repeated = isolated / "inputs.json", isolated / "result.json"
    inputs_only.write_text(json.dumps(dict(inputs=inputs)))
    subprocess.run([sys.executable, "-ES", "-m", "ibot.reference.llvm_split_replay", inputs_only, "--encoder", upstream,
                    "--out", repeated], cwd=isolated, check=True)
    assert json.loads(repeated.read_bytes()) == json.loads(json.dumps(recovered))
    cases = [dict(case, output_text=result["code"]) for case, result in zip(host_cases, recovered["results"], strict=True)]
    host = on_host(cases)
    decisions = [p for case in expected for p in case["plans"]]
    rollbacks = sum(len(p["measured"]) == 2 and not p["retained"] for p in decisions)
    assert rollbacks and all(n == 192 * len(cases) for n in host.values())
    return dict(sha256=REFERENCE_SHA256, native_receipt_sha256=hashlib.sha256(prior_bytes).hexdigest(), llvm_version=version,
                matched_register_slots=len(names), fixed_encodings=recovered["fixed_encodings"], fixed_opcodes=recovered["opcodes"],
                reproduced_sections=len(cases), retained_splits=sum(p["retained"] for p in decisions),
                rolled_back_splits=rollbacks, paired_entries=host, standalone_result_sha256=hashlib.sha256(repeated.read_bytes()).hexdigest(),
                inputs=inputs, scope=["source MC instructions and profiles before splitting, registered direct entries and selected final alignment requests",
                                       "separate replay imports only the portable reference and uses upstream LLVM for fixed instruction bytes",
                                       "original splitter, HFSort node sizes, pre-relocation sections, all local fields and final PE code matched"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + "\n")
