"""Compare indexed Windows image-base dispatch tables through Intel's default compiler and linked execution."""

import argparse
from collections import Counter
from functools import cache
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as z
from .audit_intel_scalar_pe_dependency import compile_fixture
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace

NAME = 'indexed-switch.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'indexed_image_switch.S'
RETURNS = (11, 23, 37, 53, 0)
SCHEDULES = {'balanced': (100, 100, 100, 100, 100), 'skewed': (800, 40, 40, 40, 80)}


def run_entries(module, loaded, region, entries, schedule, *, linked=None):
    guest = Uc(UC_ARCH_X86, UC_MODE_64)
    guest.mem_map(loaded, module.OPTIONAL_HEADER.SizeOfImage)
    guest.mem_write(loaded, module.get_memory_mapped_image())
    first, limit = region
    if linked is not None:
        guest.mem_map(loaded + first, (len(linked) + 4095) & -4096)
        guest.mem_write(loaded + first, linked)
    stop = 0x33330000
    sp = stop + 0x8008
    guest.mem_map(stop, 0x10000)
    guest.mem_write(sp, struct.pack('<Q', stop))
    trace = BranchTrace(loaded)
    paths = []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    @cache
    def operation(pc, size):
        row, = decoder.disasm(linked[pc-loaded-first:pc-loaded-first+size], pc)
        if row.mnemonic == 'lea':
            return 'lea'
        if row.mnemonic == 'jmp' and row.operands[0].type == capstone.x86.X86_OP_REG:
            return 'indirect_jump'
        if row.mnemonic == 'movsxd' and row.operands[1].type == capstone.x86.X86_OP_MEM:
            return 'table_load'

    def visit(vm, pc, size, _):
        assert loaded + first <= pc < loaded + limit
        trace.observe(vm, pc, size)
        if linked is not None:
            kind = operation(pc, size)
            if kind:
                counts[kind] += 1

    guest.hook_add(UC_HOOK_CODE, visit)
    for entry in entries:
        for value, (expected, repeats) in enumerate(zip(RETURNS, schedule, strict=True)):
            for _ in range(repeats):
                counts = Counter()
                guest.reg_write(x.UC_X86_REG_RSP, sp)
                guest.reg_write(x.UC_X86_REG_ECX, value)
                guest.emu_start(loaded + entry, stop, count=100)
                assert (guest.reg_read(x.UC_X86_REG_EAX), guest.reg_read(x.UC_X86_REG_RSP),
                        guest.reg_read(x.UC_X86_REG_RIP)) == (expected, sp + 8, stop)
                trace.leave()
                if linked is not None:
                    paths.append(dict(entry_rva=entry, case=value, ops=dict(counts)))
    return trace, paths


def measure(module, raw, text, exports, schedule):
    start = text.VirtualAddress
    trace, _ = run_entries(module, module.OPTIONAL_HEADER.ImageBase, (start, start + text.Misc_VirtualSize),
                           (exports['driver'],), schedule)
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(NAME, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(instructions=trace.visits, branches=branches, intervals=intervals)


def compare(image, module, raw, text, decoded, exports, wire, tool, loaded):
    source = build(module, text, decoded, wire, tool, loaded)
    assert source.functions.keys() == set(exports.values())
    switch, = source.image_switches.values()
    assert switch.owner == exports['kernel'] and len(set(switch.targets)) == len(switch.targets) == 4
    predicted = predict(source, tool)
    blocks, forms, order, _, _ = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    machine, observed, _ = z.initialize_compiler(image, module, raw, text, wire, decoded, loaded, filename=NAME)
    native, = observed['compiler']['tables_after_frequency']
    ours, = source.evidence['switches']
    assert all(native[key] == value for key, value in ours.items())
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    result = verify_native_prediction(machine, image, module, text, predicted, built, ranges)
    entries = [output + ranges[rva][0][0] for rva in exports.values()]
    trace, paths = run_entries(module, loaded, (output, output + len(built[-1])), entries, (1,)*len(RETURNS),
                               linked=built[-1])
    section = module.get_section_by_rva(switch.address)
    return dict(table_section=section.Name.rstrip(b'\0').decode(), origin=switch.lea, load=switch.load,
                add=switch.add, jump=switch.jump, table=switch.address, source_targets=switch.targets,
                profiled_dispatches=native['profiled_executions'], native_stages=len(result['stages']) - 1,
                promotion=result['decisions']['indirect_transfers'], symbolic_sha256=result['symbolic_inputs_sha256'],
                unlinked_sha256=result['writer']['unlinked_sha256'], linked_sha256=result['linked_sha256'],
                image_bytes=len(built[-1]), ranges=ranges, executed_entries=entries, case_returns=RETURNS,
                executed_instructions=trace.visits, executed_paths=paths)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    cases = []
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        variants = [(embedded, signed, False) for embedded in (False, True) for signed in (False, True)]
        variants.append((False, False, True))
        for embedded, signed, base_used in variants:
            module, raw, text, exports = compile_fixture(
                directory, cc, False, False, fixture=FIXTURE, filename=NAME, export_prefix='switch',
                definitions=(f'-DSIGNED_LOAD={int(signed)}', f'-DEMBED_TABLE={int(embedded)}', f'-DUSE_BASE={int(base_used)}'))
            decoded = z.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
            policies = {}
            for name, schedule in SCHEDULES.items():
                wire, trace = measure(module, raw, text, exports, schedule)
                runs = []
                for loaded in z.BASES:
                    runs.append(compare(image, module, raw, text, decoded, exports, wire, tool, loaded))
                    gc.collect()
                assert runs[0] == runs[1]
                result = runs[0]
                skewed = name == 'skewed'
                assert result['table_section'] == ('.text' if embedded else '.rdata')
                assert result['profiled_dispatches'] == sum(schedule[:4])
                assert result['promotion']['rewritten_sites'] == int(skewed)
                for path in result['executed_paths']:
                    case = path['case']
                    uses_table = case < 4 and (case != 0 or not skewed)
                    expected = {'lea': 1, 'table_load': 1, 'indirect_jump': 1} if uses_table else {}
                    if case == 0 and base_used:
                        expected['lea'] = 1
                    assert path['ops'] == expected
                policies[name] = dict(profile_sha256=z.sha(wire), schedule=schedule, trace=trace, **result)
            cases.append(dict(signed_load=signed, embedded_table=embedded, base_used=base_used, module_sha256=z.sha(raw),
                              cases=policies))
    return dict(dll_sha256=z.REFERENCE_SHA256, placements=z.BASES, cases=cases,
                scope='Measured source calls and linked executions use x86-64 emulation with Windows x64 arguments.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
