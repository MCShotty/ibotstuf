"""Compare stock Intel discovery, translation and executed switch targets on matched arithmetic PEs."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.inline_module import InlineOptions
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_inline_policy_pe import InstructionPaths, compile_numerical_dll, hardware_paths, original_inline_dispatch
from .audit_intel_register_tail import execute, measure_profile
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build

BASES = (0x1800000, 0x2800000)
MODULE = 'profiled-table.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'profiled_table_addressing.S'
MODES = ('signed_relative', 'absolute_displacement', 'absolute_register_base',
         'absolute_biased_register_base', 'absolute_load_then_jump')
PROFILE_INPUTS = tuple(range(256))
CHECK_INPUTS = PROFILE_INPUTS + tuple(range(0x7ffffff0, 0x80000010)) + tuple(range(0xfffffff0, 0x100000000))
OFFSETS = (11, 23, 37, 53, 71, 91, 113, 137)


def expected(value):
    index = value & 15
    result = 13 * value + 7 + OFFSETS[index] if index < 8 else 0
    return (result ^ 0x10203) & 0xffffffff


def source_targets(module, relative):
    section, = (s for s in module.sections if s.Name.rstrip(b'\0') == b'.rdata')
    address = section.VirtualAddress
    if relative:
        targets = [address + n for n in struct.unpack('<8i', module.get_data(address, 32))]
    else:
        targets = [va - module.OPTIONAL_HEADER.ImageBase for va in struct.unpack('<8Q', module.get_data(address, 64))]
    assert len(set(targets)) == 8
    return address, targets


def case_visits(paths, inputs, targets):
    """Check the particular arm chosen on each invocation, including fallback inputs."""
    visits = Counter()
    target_set = set(targets)
    for n, path in zip(inputs, paths, strict=True):
        index = n & 15
        observed = [pc for pc in path if pc in target_set]
        assert observed == ([targets[index]] if index < 8 else [])
        visits.update(observed)
    return [visits[target] for target in targets]


def compare_placement(directory, vendor, module, raw, section, exports, decoded, wire, profile, tool, loaded, mode):
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded)
    args = [(n, 0, expected(n)) for n in CHECK_INPUTS]
    driver, choose = exports['driver'], exports['choose']
    trace = InstructionPaths(loaded)
    source_execution = execute(raw, loaded, driver, args, trace=trace)
    hardware, _ = hardware_paths(directory, mapped, driver, CHECK_INPUTS, expected, fixture_base=loaded)
    trace.compare(hardware)
    assert hardware.paths[:len(PROFILE_INPUTS)] == profile.paths
    table, targets = source_targets(module, mode == 0)
    source_visits = case_visits(hardware.paths, CHECK_INPUTS, targets)

    source = build(module, section, decoded, wire, tool, loaded)
    machine, native, intake = compiler.initialize_compiler(vendor, module, raw, section, wire, decoded, loaded,
                                                          filename=MODULE)
    assert source.evidence['candidates'] == native['scan']['candidates']
    assert source.evidence['admitted'] == native['workers']['admitted']
    assert source.evidence['selected'] == native['filters']['frequency_retained']
    assert set(source.functions) == set(exports.values())
    compare_entry(source, InlineGraph(machine, vendor), module, loaded)
    owner = source.functions[choose]
    dispatch, = (b for b in owner.blocks if b.dynamic_branch)
    jump = dispatch.code[-1]
    observed_tables = native['compiler']['tables_after_frequency']
    assert len(observed_tables) == (mode == 0)
    assert source.discovery['retained_table_jumps'] == native['compiler']['retained_table_jumps']
    assert intake['compiler']['table_jumps_with_owner_at_dispatch'] == source.discovery['retained_table_jumps']
    samples = [profile.branches[jump.location, target] for target in targets]
    assert samples == [16] * 8
    if mode == 0:
        desc, = observed_tables
        ours, = source.discovery['tables_after_frequency']
        assert all(desc[k] == value for k, value in ours.items())
        assert (desc['owner'], desc['table'], desc['kind'], desc['slots'], desc['sampled_targets']) == (choose, table, 0, 8, 8)
        assert [e.target for e in dispatch.successors] == targets
    else:
        assert not dispatch.successors

    predicted = predict(source, tool)
    blocks, forms, order, stages, decisions = predicted
    output = machine.output - loaded
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    settings, passes, inliner = original_inline_dispatch(machine, vendor, tool, stages[0]['shape'], InlineOptions())
    original = verify_native_prediction(machine, vendor, module, section, predicted, built, ranges,
                                        settings=settings, observed_passes=passes)
    assert len(stages[1:]) == 13
    layout, external, _, linked = built[4:]
    linked_entry = output + ranges[driver][0][0]
    executed = InstructionPaths(loaded)
    execution = execute(raw, loaded, linked_entry, args, trace=executed, linked=linked, output=output)
    hardware, reached = hardware_paths(directory, mapped.ljust(output, b'\0') + linked, linked_entry,
                                      CHECK_INPUTS, expected, fixture_base=loaded)
    executed.compare(hardware)
    assert execution['returns_sha256'] == source_execution['returns_sha256']
    table_rows = [r for r in layout if r[0] == 6]
    if mode == 0:
        assert len(table_rows) == 8 and not any(reached[pc] for pc in targets)
        for _, _, _, dest, slot, _, anchor in table_rows:
            assert anchor + struct.unpack_from('<i', linked, slot)[0] == dest
        linked_targets = [output + row[3] for row in table_rows]
    else:
        assert not table_rows
        linked_targets = targets
    assert case_visits(hardware.paths, CHECK_INPUTS, linked_targets) == source_visits
    tail = annotation_value(jump, 4) == 1
    assert tail == (mode == 1) and owner.translatable == (mode in (0, 1))
    assert decisions['inlined_sites'] == inliner['inlined_calls'] == int(tail)
    return dict(load_address=loaded, source_paths_sha256=trace.digest(), linked_paths_sha256=hardware.digest(),
                native_functions=len(source.functions), dispatch_rva=jump.location, dispatch_opcode=jump.opcode,
                tail_call=tail, complete_cfg=owner.translatable, case_edges=len(dispatch.successors),
                sampled_case_visits=samples, copied_table_slots=len(table_rows), inlined_calls=decisions['inlined_sites'],
                caller_size_before=inliner['before'][driver][0], caller_size_after=inliner['after'][driver][0],
                inliner_blocks_allocated=inliner['newly_allocated_blocks'],
                pass_names=[stage['name'] for stage in stages[1:]], functions_in_output=order,
                local_relocations=layout, source_relocations=external, linked_bytes=len(linked),
                linked_sha256=original['linked_sha256'], source_case_rvas=targets, executed_case_rvas=linked_targets,
                case_visits=source_visits, checked_calls=len(CHECK_INPUTS), source_steps=source_execution['instructions'],
                optimized_steps=execution['instructions'], returns_sha256=execution['returns_sha256'])


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    cases = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        for mode, name in enumerate(MODES):
            module, raw, section, exports = compile_numerical_dll(directory, cc, MODULE, FIXTURE, '',
                                                                  flags=(f'-DADDRESSING={mode}',), preferred_base=BASES[0])
            decoded = compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                  section.VirtualAddress)
            args = [(n, 0, expected(n)) for n in PROFILE_INPUTS]
            wire, profile, _ = measure_profile(raw, module, exports, args, filename=MODULE, trace_factory=InstructionPaths)
            relocations = [(entry.type, entry.rva) for block in module.DIRECTORY_ENTRY_BASERELOC
                           for entry in block.entries if entry.type]
            runs = []
            for loaded in BASES:
                runs.append(compare_placement(directory, vendor, module, raw, section, exports, decoded,
                                              wire, profile, tool, loaded, mode))
                gc.collect()
            first, second = runs
            varying = {'load_address', 'linked_sha256'}
            assert all(first[key] == second[key] for key in first.keys() - varying)
            assert (first['linked_sha256'] != second['linked_sha256']) == (mode == 1)
            cases[name] = dict(pe_sha256=compiler.sha(raw), profile_sha256=compiler.sha(wire),
                               pe_relocations=relocations, runs=runs)
    assert len({row['runs'][0]['returns_sha256'] for row in cases.values()}) == 1
    return dict(dll_sha256=compiler.REFERENCE_SHA256, llvm_version=llvm,
                compiler=subprocess.check_output([cc, '--version'], text=True).splitlines()[0],
                scope='Stock offline Intel compiler with modeled Windows services. Source and linked paths checked '
                      'on x86-64 hardware with the Windows calling convention and in emulation.', cases=cases)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
