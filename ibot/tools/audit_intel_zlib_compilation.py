"""Compare Intel's default compiler with the reconstruction on an independently profiled Windows zlib."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_package_mono_image_writer as writer
from .audit_intel_layout_modes import BLOCK_MODE, DEFAULT_BLOCK_MODE, SMALL_THRESHOLD
from .audit_package_btf0 import AgentProfileProbe, PROFILE, TRACE_AGENT_SHA256, read_profile
from .audit_package_mono_block_order import MINIMUM_COUNT, compared, native_order
from .audit_package_mono_module_discovery import BASES, EVIDENCE, REFERENCE_SHA256, independent_decode, replay
from .audit_package_mono_optimization_passes import run_passes
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_response import map_buffer
from .llvm19_mc import build_encoder
from .mono_block_order import capture_source, predict
from .zlib_workload import MODULE, MODULE_SHA256, PROFILE_BASES, check_translated_exports, measure_workload


def sha(data):
    return hashlib.sha256(data).hexdigest()


def profile_identity(image, agent, wire, raw):
    parsed, _ = read_profile(wire)
    target, = parsed['modules']
    digest = hashlib.sha512(raw).digest()
    assert target['file_name'] == MODULE and target['identity']['value'] == digest.hex()
    assert target['identity']['flags'] == [2, 3]
    verified, _ = AgentProfileProbe(agent).verify(wire)
    assert verified
    probe = IdentityProbe(image)
    size = map_buffer(probe.machine, wire)
    try:
        root = parsed['root']
        assert probe.lookup(root, MODULE) == (True, 0)
        different = bytes([digest[0] ^ 1]) + digest[1:]
        assert probe.match(root, MODULE, digest=digest) == (True, ('digest',))
        assert probe.match(root, MODULE, digest=different) == (False, ('digest',))
    finally:
        probe.machine.mem_unmap(PROFILE, size)
    return dict(sha512=digest.hex(), agent_verified=verified, translator_matched=True,
                changed_digest_rejected=True, branch_rows=parsed['vectors'][0]['rows'],
                branch_executions=parsed['vectors'][0]['count_total'], interval_rows=parsed['vectors'][1]['rows'],
                interval_executions=parsed['vectors'][1]['count_total'])


def initialize_compiler(image, module, raw, section, wire, decoded, loaded, *, filename=MODULE, before_replay=None):
    discovery = replay(image, module, section, wire, decoded, loaded, filename=filename)
    p = writer.ModuleCompiler(image, module, raw, loaded, filename=filename)
    writer.initialize_handler_cache(p, image)
    if before_replay is not None:
        before_replay(p)
    before = writer.replay_compiler(p, image, module, section, wire, decoded, discovery, loaded)
    return p, discovery, before


def verified_workload_profile(raw):
    workload, branches, intervals = measure_workload(raw, PROFILE_BASES[0])
    wire = write_file_hash_profile(MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    prior = json.loads((EVIDENCE / 'zlib-compilation.json').read_bytes())
    assert workload == prior['measured_workload'] and sha(wire) == prior['profile_sha256']
    return wire


def compare_measured_pass(dll, library, compare):
    image, module, raw, section, decoded = program_inputs(dll, library)
    wire = verified_workload_profile(raw)
    results = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for base in BASES:
            machine, _, _ = initialize_compiler(image, module, raw, section, wire, decoded, base)
            results.append(compare(machine, image, tool))
            del machine
            gc.collect()
    assert len(results) == 2 and results[0] == results[1]
    return image, sha(wire), version, results[0]


def compile_workload(image, module, raw, section, wire, decoded, loaded, encoder):
    p, discovery, before = initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    ctx, = p.get(writer.FRAME+0x820, 'Q')
    functions = writer.binary_functions(p, ctx)
    sites = json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(s) for s, row in sites.items() if row['name'] == 'ReorderBasicBlocks')
    end = sites[str(site)]['return_rva']
    ordering = {}

    def execute():
        p.run(writer.DISPATCH_START, site)
        assert p.get(p.base+BLOCK_MODE, 'B') == (DEFAULT_BLOCK_MODE,)
        floor, = p.get(p.base+MINIMUM_COUNT, 'I')
        cutoff, = p.get(p.base+SMALL_THRESHOLD, 'I')
        source = capture_source(p, image, functions)
        predicted = predict(source, encoder, floor, cutoff)
        observed = native_order(p, functions, site, end)
        ordering.update(compared(source, predicted, observed, floor, cutoff))
        p.run(end, writer.DISPATCH_RETURN)

    passes = run_passes(p, image, ctx, before['compiler']['dispatch_input'], execute=execute)
    assert all(not step['returned_error'] for step in passes['passes'])
    _, ranks = writer.layout_fields(p, functions)
    meta = p.output_metadata
    assert p.get(writer.FRAME+0x620, 'Q') == (meta,) and p.get(writer.FRAME+0x690, 'Q') == (loaded,)
    capacity = (section.Misc_VirtualSize+4095) & -4096
    p.vm.mem_map(p.output, capacity, UC_PROT_READ | UC_PROT_WRITE)
    p.run(writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    lo, hi = writer.vector_bounds(p, meta+0x20, 1)
    assert 0 < hi-lo <= capacity
    body = bytes(p.vm.mem_read(lo, hi-lo))
    records = writer.function_records(p, meta, len(body), ranks)
    layout, local_summary = writer.relocation_rows(p, meta, 0xf0)
    external, external_summary = writer.relocation_rows(p, meta, 0xd8)
    other, _ = writer.relocation_rows(p, meta, 0xc0)
    assert not other
    linked = writer.relocate(p, meta, body, layout, external)
    output_rva = p.output-loaded
    tables = writer.compare_table_output(module, discovery['compiler'], writer.bound_table_symbols(p, functions),
                                         records['rows'], body, linked, layout, external, output_rva)
    execution = check_translated_exports(raw, loaded, linked, output_rva, records['rows'])
    source_scan = dict(instruction_starts=discovery['scan']['intel_instruction_starts'],
                       intel_only_rvas=p.intel_only_starts, portable_only=discovery['scan']['independent_only'])
    result = dict(candidates=discovery['scan']['candidates'], filters=discovery['filters'],
                  discovery=discovery['compiler'], source_relocations=discovery['dir64_relocations'],
                  dispatch_input=passes['initial'], passes=passes['passes'], final_order=passes['final_rank_order'],
                  block_placement=ordering, regions=records['region_bytes'], function_records_sha256=records['sha256'],
                  layout_relocations=local_summary, external_relocations=external_summary,
                  switch_output=tables, private_output_rva=output_rva, output_bytes=len(body),
                  unlinked_sha256=sha(body), linked_sha256=sha(linked), execution=execution)
    return result, source_scan, body, linked


def program_inputs(dll, module_path):
    raw = module_path.read_bytes()
    assert sha(raw) == MODULE_SHA256 and sha(dll.read_bytes()) == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[1, 3, 5, 6])
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    assert module.OPTIONAL_HEADER.ImageBase == PROFILE_BASES[0]
    decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    return image, module, raw, section, decoded


def audit(dll, module_path, agent_path):
    image, module, raw, section, decoded = program_inputs(dll, module_path)
    assert sha(agent_path.read_bytes()) == TRACE_AGENT_SHA256
    agent = pefile.PE(str(agent_path), fast_load=True)
    low, high = (measure_workload(raw, base) for base in PROFILE_BASES)
    assert low == high
    workload, branches, intervals = low
    wire = write_file_hash_profile(MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    identity = profile_identity(image, agent, wire, raw)
    runs = []
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in BASES:
            runs.append(compile_workload(image, module, raw, section, wire, decoded, loaded, encoder))
            gc.collect()
    (first, low_scan, low_body, low_linked), (second, high_scan, high_body, high_linked) = runs
    assert first == second and low_body == high_body and low_linked == high_linked
    return dict(dll_sha256=REFERENCE_SHA256, module=MODULE, module_sha256=MODULE_SHA256,
                package='Debian libz-mingw-w64 1.3.1+dfsg-2', trace_agent_sha256=TRACE_AGENT_SHA256,
                workload_load_bases=PROFILE_BASES, compiler_load_bases=BASES, llvm_version=version,
                measured_workload=workload, profile_sha256=sha(wire), profile_bytes=len(wire), identity=identity,
                original_scan_at_each_placement=[low_scan, high_scan], result=first,
                scope=['The original Windows zlib exports run in a private machine with modeled C runtime imports. '
                       'The profile counts observed in-module taken branches and straight-line intervals. '
                       'Hardware misprediction counts are unavailable and set to zero.',
                       'Intel performs discovery, lifting, all default passes, writing and linking. The portable model '
                       'predicts block ordering from the original pass input, stages the switch table from placed '
                       'case symbols, and independently applies the original relocation vectors.',
                       'The original and translated checksum and inflate functions run directly at their own entries. '
                       'Compression, decompression and checksums are compared against host zlib.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--agent', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    vendor = args.dll.resolve().parent.parent
    module = args.module or vendor/MODULE_SHA256[:16]/MODULE
    agent = args.agent or vendor/TRACE_AGENT_SHA256[:16]/'trace-agent.exe'
    args.out.write_text(json.dumps(audit(args.dll, module, agent), indent=2)+'\n')


if __name__ == '__main__':
    main()
