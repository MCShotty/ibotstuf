"""Follow nested Windows zlib branches from a measured profile through Intel's size and lowering decisions."""

import argparse
from dataclasses import replace
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference import mispredict as mp
from ibot.reference.decoded_liveness import decoded_live_registers
from ibot.reference.decoded_mispredict import arm_restore_registers, measured_region_size
from ibot.reference.guarded_block_layout import JCC
from ibot.reference.loop_analysis import block_postdominators
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_admission import OPTIONS, REWRITE, SIZE_GATE, STACK_GATE
from .audit_intel_mispredict_flags_lowering import COMPUTE
from .audit_intel_profiled_mispredict_branches import HAS_JOIN, NO_JOIN, REGION_CALL
from .audit_intel_zlib_combined_regions import check_absolute_fields, combined_profiles, exercise_regions
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_intel_zlib_taken_region import placed_source_blocks
from .audit_package_mono_compiler_intake import DISPATCH_START, block_vector
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import ModuleCompiler
from .decoded_dispatch_pipeline import branch_conversion_tables
from .decoded_region_observation import computed_predicate, member_stack_records, observe_regions
from .llvm19_mc import build_encoder


OUTERS = (0x105D4, 0x121BC)
INNER, NEIGHBOR = 0x105D8, 0x121AD
SITES = (*OUTERS, INNER, NEIGHBOR)
BLOCKS = {0x10010: (0x105B0, 0x105D6, 0x105DE, 0x106C0, 0x105F4),
          0x11A60: (0x12190, 0x121B5, 0x121BE, 0x121CF, 0x121D9, 0x121E7)}
COUNT_CALL, COUNT_WORKER, COUNT_INTERIOR = 0x85C72F, 0x85D0B0, 0x85D40A
SIZE_ACCEPT, SIZE_REJECT = 0x85C75A, 0x85C990


def compare_shared_visits(image, module, raw):
    machine = ModuleCompiler(image, module, raw, z.BASES[0])
    counts = (4, 3, 4, 3, 5)
    cases = []
    for split in ((2, 3), (3, 2)):
        edges = ((1, 4), split, (3,), (4,), ())
        nodes = [machine.reserve(0x100) for _ in edges]
        labels = {ptr: i for i, ptr in enumerate(nodes)}
        for node, children, length in zip(nodes, edges, counts, strict=True):
            block = machine.reserve(0xd0)
            rows = machine.reserve(length * 32)
            machine.put(block, '2Q', rows, rows + length*32)
            machine.put(node, 'Q', block)
            if len(children) == 1:
                machine.put(node+0x68, 'Q', nodes[children[0]])
            elif children:
                machine.put(node+0x68, '2Q', nodes[children[1]], nodes[children[0]])
        counters = machine.reserve(24)
        machine.put(counters+8, '2Q', counters, counters+4)
        visits = []

        def visit(vm, pc, size, site):
            visits.append(labels[vm.reg_read(x.UC_X86_REG_RBX)])

        hook, = machine.watch((COUNT_INTERIOR,), visit)
        machine.vm.reg_write(x.UC_X86_REG_R9, 0)
        machine.call(COUNT_WORKER, nodes[0], nodes[4], counters+8)
        machine.vm.hook_del(hook)
        measured = machine.get(counters, '2I')
        successors = dict(enumerate(edges))
        assert measured_region_size(0, 4, successors, dict(enumerate(counts))) == measured
        assert visits == [k for k in mp.walk_region_successors(0, 4, successors) if k not in (0, 4)]
        cases.append(dict(successors=edges, instruction_counts=counts, measured=measured, interior_visits=visits))
    assert [(c['interior_visits'], c['measured']) for c in cases] == [([1, 2, 3, 3], (13, 4)), ([1, 3, 2], (10, 3))]
    return cases


def observe_selection(machine, image, tool):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    start, = (int(k) for k, v in sites.items() if v['name'] == 'IBTMispredictOpt')
    by_pointer, by_head, records = {}, {}, []
    functions = current = visits = stack = None

    def observe(vm, pc, size, site):
        nonlocal functions, current, visits, stack
        if site == start:
            capture = EarlyBlocks(machine, image)
            functions = decoded(capture.snapshot(), capture.preserve_nops)
            for owner, labels in capture.labels.items():
                by_pointer.update((ptr, (owner, label)) for ptr, label in labels.items())
        elif site == REGION_CALL:
            owner, head = by_pointer[vm.reg_read(x.UC_X86_REG_RDX)]
            current = dict(owner=owner, head=head, lookups=[], suitability=[], cached=[])
            records.append(current)
            by_head[owner, head] = current
        elif site in (HAS_JOIN, NO_JOIN):
            owner, label = by_pointer[vm.reg_read(x.UC_X86_REG_RDI)]
            parent = vm.reg_read(x.UC_X86_REG_RAX)
            assert current['owner'] == owner and bool(parent) == (site == HAS_JOIN)
            current['lookups'].append((label, by_pointer[parent][1] if parent else None))
        elif site == 0x85BF8B:
            ptr = vm.reg_read(x.UC_X86_REG_RSI)
            owner, label = by_pointer[ptr]
            base, = machine.get(ptr, 'Q')
            index, remainder = divmod(vm.reg_read(x.UC_X86_REG_RBX) - base, 32)
            assert not remainder and owner == current['owner']
            fn = functions[owner][0]
            block = next(b for b in fn.blocks if b.label == label)
            current['suitability'].append((label, index, block.code[index].opcode, bool(vm.reg_read(x.UC_X86_REG_AL))))
        elif site == 0x85BF5B:
            owner, label = by_pointer[vm.reg_read(x.UC_X86_REG_RSI)]
            assert current['owner'] == owner
            current['cached'].append((label, bool(vm.reg_read(x.UC_X86_REG_AL))))
        elif site == COUNT_CALL:
            assert visits is None
            visits = []
        elif site == COUNT_INTERIOR and visits is not None:
            node = vm.reg_read(x.UC_X86_REG_RBX)
            owner, label = by_pointer[machine.get(node, 'Q')[0]]
            assert owner == current['owner']
            visits.append(label)
        elif site == SIZE_GATE:
            owner, head = current['owner'], current['head']
            fn, _, metadata = functions[owner]
            blocks = {b.label: b for b in fn.blocks}
            successors = {k: tuple(e.target for e in b.successors) for k, b in blocks.items()}
            conditions = {k: b.code[-1].operands[1][1] for k, b in blocks.items() if b.code and b.code[-1].opcode in JCC}
            joins = {k: v for k, v in block_postdominators(fn.blocks).items() if v is not None}
            join = joins[head]
            shape = mp.build_nested_regions(head, successors, joins, conditions, frozenset())
            assert shape.admitted and all(joins[k] == value for k, value in current['lookups'])
            assert visits == [k for k in mp.walk_region(head, join, shape.links) if k not in (head, join)]
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            actual = (machine.get(sp+0xe0, 'I')[0], machine.get(sp+0xe8, 'I')[0])
            assert actual == measured_region_size(head, join, successors, {k: len(b.code) for k, b in blocks.items()})
            assert actual == (sum(len(blocks[k].code) for k in visits), len(visits))
            current.update(head_rva=owner+metadata[head][2], join=join, count=actual, links=shape.links,
                           members=visits, member_instructions=[len(blocks[k].code) for k in visits])
            visits = None
        elif site in (SIZE_ACCEPT, SIZE_REJECT):
            passed = site == SIZE_ACCEPT
            assert mp.region_fits(*current['count']) == passed
            current['accepted'] = passed
        elif site == STACK_GATE:
            region = vm.reg_read(x.UC_X86_REG_RCX)
            node, = machine.get(region+0x30, 'Q')
            owner, head = by_pointer[machine.get(node, 'Q')[0]]
            selected = by_head[owner, head]
            fn = functions[owner][0]
            blocks = {b.label: b for b in fn.blocks}
            _, widths, desc, aliases, subregs, _, _ = branch_conversion_tables(tool)
            live = decoded_live_registers(fn, desc, aliases, subregs)
            at_join = live.before[selected['join']][0]
            slots, registers = {}, {}
            for member in block_vector(machine, region+0x50):
                source, label = by_pointer[machine.get(member, 'Q')[0]]
                assert source == owner
                actual = []
                for restore, reg, slot, mode in member_stack_records(machine, member):
                    assert slots.setdefault((label, reg), slot) == slot
                    actual.append((reg, restore, mode))
                if label in (head, selected['join']):
                    assert not actual
                    continue
                planned = arm_restore_registers(blocks[label].code, widths, desc, aliases, at_join)
                order = mp.register_slot_order(planned)
                assert actual == [(reg, 0, 0) for reg in reversed(order)] + [(reg, 1, 0x101) for reg in order]
                registers[label] = order
            assert len(set(slots.values())) == len(slots)
            limit, = machine.get(machine.base + OPTIONS['max_stack_instructions'].storage, 'I')
            stack = dict(limit=limit, registers=registers, records=2*len(slots), predicates=[], unsupported=0, installed=False)
            selected['stack'] = stack
        elif site == 0x859BE6:
            assert vm.reg_read(x.UC_X86_REG_R8D) == stack['records']
        elif site == 0x369FB8:
            stack['accepted'] = bool(vm.reg_read(x.UC_X86_REG_AL))
            options = replace(mp.DEFAULT_OPTIONS, max_stack_instructions=stack['limit'])
            assert stack['accepted'] == mp.stack_fits(stack['records'], options)
        elif site == COMPUTE:
            sources, predicate = computed_predicate(machine, vm.reg_read(x.UC_X86_REG_RCX))
            head, = sources
            assert by_head[by_pointer[head]]['stack'] is stack
            stack['predicates'].append(predicate)
        elif site == 0x1161DD7:
            stack['unsupported'] += 1
        elif site == 0x36A00E:
            stack['lowered'] = bool(vm.reg_read(x.UC_X86_REG_AL))
        elif site == REWRITE:
            assert stack['lowered']
            stack['installed'] = True

    machine.watch((start, REGION_CALL, HAS_JOIN, NO_JOIN, 0x85BF8B, 0x85BF5B,
                   COUNT_CALL, COUNT_INTERIOR, SIZE_GATE, SIZE_ACCEPT, SIZE_REJECT, STACK_GATE, 0x859BE6, 0x369FB8,
                   COMPUTE, 0x1161DD7, 0x36A00E, REWRITE), observe)
    return records


def compare_stack_limits(inputs, wire, tool):
    image, module, raw, section, decoded_image = inputs
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    start, end = next((int(k), s['return_rva']) for k, s in sites.items() if s['name'] == 'IBTMispredictOpt')
    controls = {}
    for limit in (7, 8):
        machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, decoded_image, z.BASES[0])
        machine.reuse_heap_blocks = True
        machine.run(DISPATCH_START, start)
        machine.put(machine.base + OPTIONS['max_stack_instructions'].storage, 'I', limit)
        observed = observe_selection(machine, image, tool)
        machine.run(start, end)
        stack, = (r['stack'] for r in observed if r['head_rva'] == 0x105d6)
        assert stack['records'] == 8 and stack['accepted'] == (limit == 8) and not stack['installed']
        assert stack['predicates'] == (['jcc'] if limit == 8 else [])
        assert stack['unsupported'] == int(limit == 8)
        controls[limit] = stack
        del machine
        gc.collect()
    return controls


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    shared = compare_shared_visits(image, module, raw)
    selections = {'outer': OUTERS, 'inner_and_neighbor': SITES}
    _, profile, wires = combined_profiles(raw, branches_to_control=SITES, repetitions=2048, selections=selections)
    heads = [head for group in BLOCKS.values() for head in group]
    results, placements = {}, {mode: [] for mode in wires}
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        for loaded in z.BASES:
            original = exercise_regions(raw, loaded, heads=heads)
            for mode, wire in wires.items():
                offsets = {}

                def layout(blocks, positions):
                    for owner, rvas in BLOCKS.items():
                        offsets.update(placed_source_blocks(blocks, positions, owner, rvas))

                def inspect(machine, built, ranges):
                    replay = exercise_regions(raw, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                              ranges=ranges, offsets=offsets, heads=heads)
                    assert replay == original
                    machine.reuse_heap_blocks = True
                    return dict(workload=replay, placed_blocks=offsets, selection=observe_selection(machine, image, tool),
                                conversion=observe_regions(machine, image, tool),
                                absolute_references=check_absolute_fields(built, loaded))

                result = compare_run(*inputs, wire, loaded, tool, inspect=inspect, observe_layout=layout)
                observed = {r['head_rva']: r for r in result['selection']}
                stages = {r['head_rva']: r for r in result['conversion']['regions']}
                assert observed.keys() == stages.keys()
                for head in (0x105b0, 0x121b5):
                    assert observed[head]['count'] == (10, 3) and not observed[head]['accepted']
                    assert len(observed[head]['lookups']) == 2 and not stages[head]['stages']
                active = mode == 'inner_and_neighbor'
                assert len(observed) == (4 if active else 2)
                assert result['conversion']['installed'] == result['decisions']['misprediction_regions'] == int(active)
                if active:
                    inner, neighbor = observed[0x105d6], observed[0x12190]
                    assert inner['count'] == (8, 2) and inner['accepted']
                    assert not inner['suitability']
                    assert stages[0x105d6]['stages'] == list(mp.CONVERSION_STAGES) and not stages[0x105d6]['installed']
                    assert inner['stack']['records'] == stages[0x105d6]['stack_records'] == 8
                    assert not inner['stack']['accepted'] and not stages[0x105d6]['stack_accepted']
                    assert neighbor['count'] == (2, 1) and neighbor['accepted'] and stages[0x12190]['installed']
                placements[mode].append(dict(loaded=loaded, sha256=result.pop('linked_sha256')))
                if mode in results:
                    assert results[mode] == result
                results[mode] = result
                gc.collect()
        stack_controls = compare_stack_limits(inputs, wires['inner_and_neighbor'], tool)
    assert all(a['sha256'] != b['sha256'] for a, b in zip(*placements.values(), strict=True))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, load_addresses=z.BASES,
                shared_visits=shared, stack_limit_controls=stack_controls, profile=profile, profile_sha256={k: z.sha(w) for k, w in wires.items()},
                results=results, linked_images=placements)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
