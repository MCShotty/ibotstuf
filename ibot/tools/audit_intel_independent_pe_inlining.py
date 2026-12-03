"""Follow the independent Windows PE's measured call through native inlining, emission and execution."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as reg

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.decoded_call_promotion import SYMBOL
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.function_order import function_emission_order
from ibot.reference.inline_module import DirectTarget
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_admission_execution import write_functions
from .audit_intel_independent_pe_selection import NAME, build, native_extents, sample, select
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import native_blocks
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_native_decoded_module import DecodedBlock
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_module_inlining import ModuleInliner, compare_inline_module, read_source
from .audit_intel_retained_profile_exchange import codeview, exchange, match_image
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_wrapper_profile import decoded_call
from .audit_intel_x86_emission import EmissionProbe
from .audit_package_btf0 import TRACE_AGENT_SHA256
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe
from .llvm19_mc import build_encoder


PLACEMENTS = (0xa000, 0xc020)


def selected_module(translator, image, raw, extent_index, producer, client, identity, prior):
    base = BASES[0]
    branches, ranges, _, calls = sample(image, base, prior['runs'])
    wire = write_codeview_profile(NAME, *codeview(image), [(*e, n, 0) for e, n in sorted(branches.items())],
                                  [(*e, n) for e, n in sorted(ranges.items())])
    response, proof, _, digest = exchange(producer, client, wire)
    assert digest == prior['btf0_sha256'] and proof['sha256'] == prior['gtr0_sha256']
    root = proof['profile_root']
    assert match_image(identity, response, root, NAME)[0]
    module = {}
    (_, caller), (site, callee) = calls
    instruction_counts = []

    def collect(probe):
        for va, pointer in probe.read_index(FRAME + 0xc0):
            module[va - base] = (probe.get(pointer + 8, 'Q')[0], *native_blocks(probe, pointer, base))
            if va == base + caller:
                instruction_counts.append(decoded_call(probe, pointer, base, site, callee))

    sections = select(translator, raw, image, base, extent_index, response, root, observe_section=collect)
    assert json.loads(json.dumps(sections)) == prior['sections']
    assert instruction_counts == [prior['runs']]
    return module, calls, instruction_counts[0]


class WrittenCallers(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict
    local_fixups: tuple
    original_fixups: tuple


def write_callers(translator, tool, opcodes, modeled, graphs, source, callees, module, placement, *, placement_indices=None):
    # The fixture has one fallthrough-free block per retained function after inlining.
    symbols = (*sorted(module), *(a for a in callees if a not in module))
    order = tuple(sorted(module)) if placement_indices is None else function_emission_order(placement_indices, ()).emitted
    native_graphs = {}
    for addr in callees:
        size = sum(r.size for b in source[addr] for r in b.rows)
        blocks = []
        if addr in module:
            (count, rows, edges, preds), = graphs[addr]
            assert not edges and not preds and count == modeled.functions[addr].count
            native_rows = []
            for row in rows:
                ops = tuple((kind, symbols[v[1]]) if kind == SYMBOL and v[0] == 'source' else (kind, v)
                            for kind, v in row.operands)
                native_rows.append(row._replace(operands=ops))
            blocks.append(DecodedBlock(addr, tuple(native_rows), ()))
        native_graphs[addr, addr + size] = blocks

    writer = ModuleRelocationWriter(translator, opcodes['CALL64pcrel32'])
    native = write_functions(writer, EmissionProbe(translator), opcodes, native_graphs,
                             {a: modeled.functions[a].count for a in order}, placement, placement_indices is not None,
                             placement_indices=placement_indices)
    fixed = encode_fixed_rows([r for fn in modeled.functions.values() for b in fn.blocks for r in b.code], tool)
    rebuilt = emit_guarded_call_image(modeled.functions, order, {a: DirectTarget(a) for a in order},
                                      lambda r: fixed[encoding_key(r)], alignment=1,
                                      source_rvas={a: a for a in callees if a not in module},
                                      original_address_tag=None, translated_rva=placement)
    assert rebuilt.image.unrelocated == native.code and rebuilt.image.relocations == native.fixups
    assert rebuilt.original_relocations == native.original_fixups
    extents = {a: native.metadata[BASES[0] + a, 0] for a in order}
    assert extents == rebuilt.image.extents
    base = BASES[0]
    accepted, linked = RuntimeRelocationProbe(translator).apply(native.fixups, native.original_fixups, base, base + placement,
                                                                body=native.code)
    expected = bytearray(rebuilt.image.code)
    assert apply_runtime_relocations(expected, (), rebuilt.original_relocations, base, base + placement)
    assert accepted and linked == expected
    return WrittenCallers(native.code, linked, extents, native.fixups, native.original_fixups)


def trace_caller(image, caller, leaf, placement=0, translated=b'', offset=0):
    base = BASES[0]
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    vm.mem_write(base, image.get_memory_mapped_image())
    entry = caller
    if translated:
        vm.mem_map(base + (placement & -4096), 4096)
        vm.mem_write(base + placement, translated)
        entry = placement + offset
    stack, done = 0x7201008, 0x7203000
    vm.mem_map(stack - 0x1008, 0x4000)
    vm.mem_write(stack, struct.pack('<Q', done))
    vm.reg_write(reg.UC_X86_REG_RSP, stack)
    vm.reg_write(reg.UC_X86_REG_ECX, 0xfffffffc)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    trace = []

    def visit(machine, pc, size, _):
        ins, = decoder.disasm(bytes(machine.mem_read(pc, size)), pc)
        trace.append((pc - base, ins.mnemonic))

    vm.hook_add(UC_HOOK_CODE, visit)
    vm.emu_start(base + entry, done, count=32)
    assert vm.reg_read(reg.UC_X86_REG_RIP) == done and vm.reg_read(reg.UC_X86_REG_RSP) == stack + 8
    assert vm.reg_read(reg.UC_X86_REG_EAX) == 3
    counts = Counter(op for _, op in trace)
    return dict(instructions=len(trace), calls=counts['call'], returns=counts['ret'],
                source_leaf_entries=sum(rva == leaf for rva, _ in trace), trace=trace)


def host_checks(directory, image, callers, *, home_writers=None):
    section = image.get_section_by_rva(callers[0][0])
    src = section.get_data()[:section.Misc_VirtualSize]
    lines = ['.text']
    names, writes = [], []
    for i, (entry, placement, code, offset) in enumerate(callers):
        # Preserve the same distances between the source and translated code that the PE writer linked.
        label = f'group_{i}'
        lines.extend(('.p2align 4', label + ':', f'.zero {section.VirtualAddress}',
                      '.byte ' + ','.join(map(str, src)), f'.zero {placement - section.VirtualAddress - len(src)}',
                      '.byte ' + ','.join(map(str, code))))
        names.extend((f'{label}+{entry}', f'{label}+{placement + offset}'))
        if home_writers is not None:
            writes.extend([int(entry in home_writers)] * 2)
    return check_numeric_entries(directory, lines, names, writes if home_writers is not None else None)


def check_numeric_entries(directory, lines, names, writes=None):
    """Run the Win64 add-seven fixtures against the hardware oracle and optional home-slot markers."""
    lines.extend(('.section .data.rel.ro,"aw"', '.p2align 3', '.globl callers', 'callers:', '.quad ' + ','.join(names),
                  '.section .rodata', '.globl caller_count', 'caller_count:', f'.long {len(names)}',
                  '.section .note.GNU-stack,"",@progbits'))
    fixture = Path(__file__).with_name('fixtures')
    options = []
    if writes is not None:
        assert len(writes) == len(names)
        lines.extend(('.section .rodata', '.globl writes_argument_home', 'writes_argument_home:', '.byte ' + ','.join(map(str, writes))))
        options.extend(('-DCHECK_ARGUMENT_HOME', str(fixture / 'call_with_home.S')))
    asm, exe = directory / 'comparison.S', directory / 'check-callers'
    asm.write_text('\n'.join(lines) + '\n')
    subprocess.run(['cc', '-O2', *options, str(asm), str(fixture / 'check_cross_section_calls.c'), '-o', str(exe)], check=True)
    checked = int(subprocess.check_output([str(exe)], text=True))
    assert checked == 263 * len(names)
    result = dict(inputs=263, caller_entries=len(names), result_checks=checked)
    if writes is not None:
        result.update(home_slot_checks=4 * checked, observed_argument_stores=263 * sum(writes))
    return result


def audit(path, agent_path, directory, tool):
    dll, agent = path.read_bytes(), agent_path.read_bytes()
    if hashlib.sha256(dll).hexdigest() != REFERENCE_SHA256 or hashlib.sha256(agent).hexdigest() != TRACE_AGENT_SHA256:
        raise ValueError('Expected the pinned Intel compiler and trace agent')
    translator = pefile.PE(data=dll, fast_load=True)
    translator.parse_data_directories(directories=[1])
    raw, image = build(directory, 4)
    old = (EVIDENCE / 'independent-pe-selection.json').read_bytes()
    prior, = (r for r in json.loads(old)['fixtures'] if r['leaf_size'] == 8)
    assert hashlib.sha256(raw).hexdigest() == prior['pe_sha256']
    producer, client = AgentTraceResponseProbe(pefile.PE(data=agent, fast_load=True)), IntelTraceClientProbe(translator)
    identity = IdentityProbe(translator, file_view=0x30000000, file_size=len(raw))
    identity.machine.mem_write(identity.file_view, raw)
    extent_index = native_extents(translator, image, BASES[0])
    probe = ModuleInliner(translator)
    regions, instruction_counts = {}, {}
    for row in prior['cases']:
        if row['runs'] in (11, 21):
            count = row['runs']
            regions[count], calls, instruction_counts[count] = selected_module(
                translator, image, raw, extent_index, producer, client, identity, row)
    (_, outer), (site, inner) = calls
    assert tuple(regions[11]) == (outer,) and tuple(regions[21]) == (outer, inner)
    source, edge_order = {}, {}
    for a, (size, _, _) in regions[21].items():
        edge_order[a] = []
        source[a], _ = read_source(image, a, a + size, (), tool, probe.opcodes,
                                   translator=translator, edge_order=edge_order[a])
    baseline = trace_caller(image, outer, inner)
    baseline_ops = [op for _, op in baseline['trace']]
    assert baseline_ops == ['sub', 'call', 'lea', 'nop', 'nop', 'nop', 'nop', 'ret', 'add', 'ret']
    runs, callers = [], []
    for n, module in regions.items():
        placements = []

        def emit(worker, public, graphs, modeled, describe):
            for location in PLACEMENTS:
                written = write_callers(translator, tool, probe.opcodes, modeled, graphs, source, (outer, inner), module, location)
                offset, end = written.extents[outer]
                observed = trace_caller(image, outer, inner, location, written.code, offset)
                assert observed['calls'] == observed['source_leaf_entries'] == len(written.original_fixups) == (n == 11)
                assert observed['returns'] == observed['calls'] + 1
                assert [op for _, op in observed['trace']] == (baseline_ops if n == 11 else ['sub', 'lea', 'add', 'ret'])
                placements.append(dict(placement=location, caller_offset=offset, caller_size=end - offset, code=written.code.hex(),
                                       original_fixups=written.original_fixups, execution=observed))
                callers.append((outer, location, written.code, offset))

        summary = compare_inline_module(probe, {a: source[a] for a in module}, module, edge_order,
                                        image.OPTIONAL_HEADER.ImageBase, after_inline=emit)
        assert summary['clones'] == ([(site, 42, -2)] if n == 21 else [])
        runs.append(dict(observed_calls=n, decoded_call_instruction_count=instruction_counts[n],
                         caller_block_count=module[outer][1][0].initial_count, inliner=summary, placements=placements))
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, source_sha256=prior['pe_sha256'],
                selection_receipt_sha256=hashlib.sha256(old).hexdigest(), source_execution=baseline, cases=runs,
                host=host_checks(directory, image, callers))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--agent', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    agent = args.agent or args.dll.resolve().parent.parent / TRACE_AGENT_SHA256[:16] / 'trace-agent.exe'
    with TemporaryDirectory() as directory:
        path = Path(directory)
        result = audit(args.dll, agent, path, build_encoder(path))
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
