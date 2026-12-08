"""Compare miss-selected promotion through Intel's linked output on the shipped Windows Mono profile."""

import argparse
from collections import Counter
from dataclasses import replace
import gc
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.callsite_selection import CallSite
from ibot.reference.decoded_liveness import EFLAGS
from ibot.reference.indirect_call_module import SourceCall
from ibot.reference.profile_records import BRANCH, U64_MAX, profile_vectors
from ibot.reference.decoded_jump_promotion import rank_jump_table_targets
from ibot.reference.promotion import (JUMP_TABLE_SCRATCH_REGISTERS, PromotionOptions, TargetProfile, block_admits_promotion,
                                      mispredict_prefix, select_jump_table_register, trial_target_count)
from ibot.reference.x86_shortening import prime_operand_count
from . import audit_package_mono_image_writer as writer
from . import audit_package_mono_pe_dispatch as pe
from .audit_intel_promotion_misses_pe import OPTIONS, observe_selector
from .audit_intel_icp_jump_registers import register_candidates
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_promotion_options_pe import configure
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .audit_package_mono_optimization_passes import run_passes
from .audit_package_mono_symbolic_writer import input_digest
from .decoded_dispatch_pipeline import compare_pass_stages, verify_native_prediction
from .pe_profile_dispatch import bound_promotions, promotion_liveness


POLICY = dict(use_mispredicts=True, minimum_miss_percent=1)


def measured_rows(wire):
    branches, _ = profile_vectors(wire, struct.unpack_from('<I', wire)[0])
    rows = Counter()
    for _, _, _, _, _, misses in BRANCH.iter_unpack(branches):
        rows['unknown' if misses == U64_MAX else 'positive' if misses else 'zero'] += 1
    return dict(sorted(rows.items()))


def selector_summary(rows):
    result = {}
    for kind in ('call', 'switch'):
        transfers = [r for r in rows if r['transfer'] == kind]
        tried = [r for r in transfers if 'selector' in r]
        assert all(r['selector'] == 'miss' and 'observed_miss_percentage' in r for r in tried)
        assert all(not r['selected'] for r in transfers if 'selector' not in r)
        lengths = Counter(r['selected'] for r in tried)
        result[kind] = dict(visited=len(transfers), reached_miss_selector=len(tried),
                            prefix_lengths=sorted(lengths.items()), positive_prefixes=sum(n for k, n in lengths.items() if k))
    assert not result['call']['positive_prefixes'] and result['switch']['positive_prefixes']
    return result


def selected_switches(source, before, promotion, probe, options, tool):
    live_out = promotion_liveness(before, source, tool)
    bindings = bound_promotions(before, source)
    sites = []
    ordinal = 0
    for rva in sorted(before):
        function = before[rva]
        for block in function.blocks:
            ordinal += len(block.code)
            if not block.code:
                continue
            jump = block.code[-1]
            bound = bindings.get((rva, jump.location))
            if bound is None or not promotion.selection.admits(CallSite(rva, ordinal)):
                continue
            if not block_admits_promotion(block.count, options.minimum_block_count):
                continue
            edges = {e.target: (U64_MAX if e.samples is None else e.samples, U64_MAX if e.misses is None else e.misses)
                     for e in reversed(block.successors)}
            ranked = rank_jump_table_targets(bound.case_labels, edges, symbol_order=bound.symbol_order)
            total = sum(t.count for t in ranked) & U64_MAX
            trial = trial_target_count(len(ranked), options.general_limit, options.jump_table_limit)
            targets = tuple(TargetProfile(t.count, t.misses, len(t.indices)) for t in ranked[:trial])
            selected = probe.mispredict(targets, total, trial, options.minimum_miss_percent)
            assert selected == mispredict_prefix(targets, total, trial, options.minimum_miss_percent)
            if not selected.length:
                continue
            live = live_out(function, block.label)
            assert EFLAGS not in live
            used = [reg for kind, reg in jump.operands[:prime_operand_count(jump.operands)] if kind == 1]
            register, by_target = select_jump_table_register(bound.index_register, used, live, JUMP_TABLE_SCRATCH_REGISTERS,
                                                             by_target=False)
            site = SourceCall(rva, block.label, len(block.code) - 1)
            generated = promotion.generated.get(site, ())
            cases = [row.operands[1][1] for b in promotion.functions[rva].blocks for row in b.code
                     if row.location == jump.location and row.opcode in ('CMP64ri8', 'CMP64ri32')]
            expected = []
            if not by_target:
                for target in ranked[:selected.length]:
                    if len(expected) >= selected.length:
                        break
                    expected.extend(target.indices)
            assert expected == cases and len(cases) == len(generated)
            tested = [dict(case_indices=t.indices, samples=t.count, misses=t.misses) for t in ranked[:selected.length]]
            sites.append(dict(function_rva=rva, jump_rva=jump.location, block_offset=source.headers[block.label].offset,
                              block_count=block.count, site_count=total, index=bound.index_register, used=used,
                              index_live=bound.index_register in live, register_choice=register, target_mode=by_target,
                              native_prefix=selected.length, selected_destinations=tested, case_indices=cases))
    return sorted(sites, key=lambda r: r['jump_rva'])


def observe_register_gate(machine, context):
    owners = {b: r for r, f in binary_functions(machine, context).items() for b in block_vector(machine, f + 0x3e0)}
    rows = []

    def observe(vm, pc, size, site):
        if site == 0x35a9f6:
            sp, frame = vm.reg_read(x.UC_X86_REG_RSP), vm.reg_read(x.UC_X86_REG_RBP)
            index, = machine.get(sp + 0x60, 'H')
            state, = machine.get(frame + 0xd8, 'Q')
            missing, = machine.get(frame + 0xe8, 'B')
            bits = machine.get(state, 'Q')[0] if state and not missing & 1 else None
            block, = machine.get(frame - 0x60, 'Q')
            jump, = machine.get(sp + 0x70, 'Q')
            address, count = machine.get(jump + 0x10, 'QI')
            operands = tuple(struct.iter_unpack('<B7xq', vm.mem_read(address, 16 * count)))
            used = [reg for kind, reg in operands[:prime_operand_count(operands)] if kind == 1]
            live = bool(bits and machine.get(bits + 8 * (index // 64), 'Q')[0] & (1 << (index % 64)))
            flags = bool(bits and machine.get(bits, 'Q')[0] & (1 << EFLAGS))
            rows.append(dict(owner=owners.get(block), block_offset=machine.get(block + 0x80, 'I')[0], index=index,
                             used=used, index_live=live, flags_live=flags, path=[]))
        elif site == 0x35b0a8:
            rows[-1]['prefix'] = vm.reg_read(x.UC_X86_REG_RAX)
        elif site == 0x35ba7a:
            rows[-1]['path'].append(hex(site))

    machine.watch((0x35a9f6, 0x35b0a8, 0x35ba7a), observe)
    return rows


def compare_register_gates(switches, observations):
    accepted = {(s['owner'], s['block_offset']): s for s in observations if s.get('prefix')}
    assert len(accepted) == len(switches)
    for site in switches:
        native = accepted[site['function_rva'], site['block_offset']]
        assert native['prefix'] == site['native_prefix'] and not native['flags_live']
        assert all(native[k] == site[k] for k in ('index', 'index_live', 'used'))
        assert ('0x35ba7a' in native['path']) == site['target_mode']


def native_dispatch(vendor, module, raw, section, decoded, wire, prior, base, prediction, built, ranges):
    machine = writer.ModuleCompiler(vendor, module, raw, base)
    writer.initialize_handler_cache(machine, vendor)
    writer.replay_compiler(machine, vendor, module, section, wire, decoded, prior, base)
    configure(machine, POLICY, registered=OPTIONS)
    selectors = []
    observe_selector(machine, selectors)
    context, = machine.get(FRAME + 0x820, 'Q')
    gates = observe_register_gate(machine, context)
    observed = run_passes(machine, vendor, context, prediction[3][0]['shape'])
    original = verify_native_prediction(machine, vendor, module, section, prediction, built, ranges, observed_passes=observed)
    return original, selectors, gates


def placement(vendor, module, raw, section, decoded, wire, source, prior, tool, base, capture):
    options = replace(PromotionOptions(), **POLICY)
    switches = []
    probe = TargetSelectorProbe(vendor)
    prediction = pe.predict(source, tool, promotion_options=options,
                            observe_promotion=lambda before, result: switches.extend(
                                selected_switches(source, before, result, probe, options, tool)))
    blocks, forms, order, stages, decisions = prediction
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = pe.rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
    assert len(stages[1:]) == 13
    address = dict(load_address=base, independent_linked_sha256=pe.sha(built[-1]))
    if capture is None:
        native, selectors, gates = native_dispatch(vendor, module, raw, section, decoded, wire, prior, base,
                                                   prediction, built, ranges)
        assert native['fragment_ranges_compared'] == len(source.functions)
        address['original_linked_sha256'] = native['linked_sha256']
    else:
        compare_pass_stages(stages, order, capture['dispatch'])
        selectors, gates = capture['selectors'], capture['register_gates']
    _, _, _, _, local, external, body, linked = built
    compare_register_gates(switches, gates)
    summary = selector_summary(selectors)
    assert len(switches) == summary['switch']['positive_prefixes']
    assert sum(bool(s['case_indices']) for s in switches) == decisions['indirect_transfers']['rewritten_sites']
    return dict(selected_functions=len(source.functions), promotion=decisions['indirect_transfers'], switches=switches,
                native_selectors=summary, inlined_calls=decisions['inlined_sites'],
                stages=stages, function_order=pe.fingerprint(order), symbolic_inputs_sha256=input_digest(blocks, forms),
                layout_relocations=len(local), source_relocations=len(external), unlinked_sha256=pe.sha(body),
                linked_bytes=len(linked)), address


def audit(dll, source_path, tables, members, kit, *, capture=None):
    assert pe.sha(dll.read_bytes()) == pe.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    assert register_candidates(vendor)[1] == JUMP_TABLE_SCRATCH_REGISTERS
    raw = source_path.read_bytes()
    assert pe.sha(raw) == pe.MODULE_HASH
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[5, 6])
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    decoded = pe.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    prior = json.loads((pe.EVIDENCE / 'package-mono-module-discovery.json').read_bytes())
    stock = json.loads((pe.EVIDENCE / 'package-mono-pe-dispatch.json').read_bytes())
    assert stock['module_sha256'] == pe.MODULE_HASH and stock['dll_sha256'] == pe.REFERENCE_SHA256
    if capture is not None:
        assert tuple(capture['load_addresses']) == pe.BASES
        assert capture['dll_sha256'] == pe.REFERENCE_SHA256 and capture['module_sha256'] == pe.MODULE_HASH
        assert capture['profile_sha256'] == stock['shipped_sha256'] and capture['parsed_values'] == POLICY
    results, addresses = [], []
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = pe.build_encoder(directory)
        source_module, wire, scanned, layout, versions = pe.prepare_profiled_module(source_path, tables, members, kit, tool, directory)
        assert pe.sha(wire) == stock['shipped_sha256'] == prior['shipped_sha256']
        for base in pe.BASES:
            source = pe.build_graph(source_module, scanned, layout, base)
            result, address = placement(vendor, module, raw, section, decoded, wire, source, prior['result'], tool, base, capture)
            results.append(result)
            addresses.append(address)
            gc.collect()
    first, second = results
    assert first == second
    original = stock['result']
    assert first['selected_functions'] == original['selected']['count']
    baseline = json.loads((pe.EVIDENCE / 'package-mono-promotion.json').read_bytes())
    assert baseline['shipped_sha256'] == stock['shipped_sha256']
    rewrites = baseline['result']['rewrites']
    stock_switches = {r['site_rva'] for r in rewrites if r['opcode'] == 'JMP64r'}
    miss_switches = {r['jump_rva'] for r in first['switches'] if r['case_indices']}
    first_different = next(s['name'] for s, t in zip(first['stages'], original['stage_fingerprints'], strict=True) if s != t)
    assert first_different == 'IndirectCallPromotion'
    return dict(dll_sha256=pe.REFERENCE_SHA256, module_sha256=pe.MODULE_HASH, profile_sha256=pe.sha(wire),
                shipped_profile=pe.TRACE, branch_records_by_misses=measured_rows(wire),
                xed_version=versions[0], llvm_version=versions[1], parsed_values=POLICY,
                stock=dict(promotion=original['promotion'], inlined_calls=original['inline_sites'],
                           linked_bytes=original['image_bytes'], switch_sites=len(stock_switches),
                           call_sites=len(rewrites)-len(stock_switches)), first_different_pass=first_different,
                switches_added=sorted(miss_switches-stock_switches), switches_removed=sorted(stock_switches-miss_switches),
                original_linked_image_verified=capture is None, result=first, placements=addresses)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', type=Path, required=True)
    cli.add_argument('--xed-kit', type=Path, required=True)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--recorded-passes', type=Path, help='compare with a saved native dispatch and skip the native writer')
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    path = args.module or args.dll.resolve().parent.parent / pe.MODULE_HASH[:16] / pe.MODULE
    capture = json.loads(args.recorded_passes.read_bytes()) if args.recorded_passes else None
    result = audit(args.dll, path, args.tables, args.members, args.xed_kit, capture=capture)
    args.out.write_text(json.dumps(result, indent=2) + '\n')
