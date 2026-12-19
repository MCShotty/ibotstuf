"""Compare all branch-conversion regions in one initialized Intel compiler pass."""

from dataclasses import asdict
import json

from unicorn import x86_const as x

from ibot.reference import mispredict as mp
from ibot.reference.inline_module import DirectTarget, TAIL_CALL_TAGS
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_admission import OPTIONS, REWRITE, SIZE_GATE, STACK_GATE
from .audit_intel_mispredict_flags_lowering import COMPUTE
from .audit_intel_mispredict_stages import METHODS
from .audit_intel_profiled_mispredict_branches import REGION_CALL
from .audit_package_mono_compiler_intake import block_vector
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import FRAME
from .decoded_dispatch_pipeline import convert_mispredictions
from .mono_decoded_order_inputs import profile_symbols


def snapshot_with_tail_sites(capture):
    tails = {}

    def annotations(owner, label, index, operands):
        if any(kind == 2 and ((value >> 56) & 255) in TAIL_CALL_TAGS for kind, value in operands):
            tails.setdefault(owner, set()).add((label, index))

    state = capture.snapshot(observe_annotations=annotations)
    return decoded(state, capture.preserve_nops), tails


def member_stack_records(machine, node):
    sentinel = node + 0x50
    link, = machine.get(sentinel+8, 'Q')
    records = []
    while link != sentinel:
        if machine.get(link+0x18, 'I') == (5,):
            records.append(machine.get(link+0x28, 'BxH4xQH'))
        link, = machine.get(link+8, 'Q')
    return records


def computed_predicate(machine, record):
    node, = machine.get(record+0x28, 'Q')
    predicate, = machine.get(node+0xa8, 'Q')
    sources = []

    def expression(ptr):
        kind, = machine.get(ptr+8, 'B')
        if kind < 2:
            member, = machine.get(ptr+0x10, 'Q')
            sources.append(machine.get(member, 'Q')[0])
            return ('jcc', 'predicate')[kind]
        assert kind == 2
        conjunction, vector, count, capacity = machine.get(ptr+0x10, 'B7xQII')
        assert conjunction in (0, 1) and count <= capacity and (conjunction or count == 1)
        children = machine.get(vector, f'{count}Q') if count else ()
        op = 'and' if conjunction else 'not'
        return f"{op}({','.join(expression(child) for child in children)})"

    display = expression(predicate)
    return tuple(sources), display


def observe_regions(machine, image, tool, *, inspect_input=None, admission_details=False, compare=True):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    (entry, end), = ((int(k), s['return_rva']) for k, s in sites.items() if s['name'] == 'IBTMispredictOpt')
    workers = {row[2]: name for row, name in zip(METHODS, mp.CONVERSION_STAGES, strict=True)}
    options = {k: machine.get(machine.base + opt.storage, 'B' if opt.width == 1 else 'I')[0]
               for k, opt in OPTIONS.items()}
    assert options == asdict(mp.DEFAULT_OPTIONS)
    report = dict(options=options, regions=[])
    pending, locations, originals = {}, {}, {}
    capture = current = tails = members = None

    def region_key(region):
        node, = machine.get(region+0x30, 'Q')
        return locations[machine.get(node, 'Q')[0]]

    def observe(vm, pc, size, site):
        nonlocal capture, current, tails, members
        if site == entry:
            capture = EarlyBlocks(machine, image)
            functions, tails = snapshot_with_tail_sites(capture)
            originals.update(functions)
            if inspect_input is not None:
                report['input'] = inspect_input(originals)
            for owner, labels in capture.labels.items():
                for ptr, label in labels.items():
                    locations[ptr] = owner, label
        elif site == end:
            if not compare:
                report['installed'] = sum(rec['installed'] for rec in pending.values())
                return
            capture.register_blocks()
            after = decoded(capture.snapshot(), capture.preserve_nops)
            context, = machine.get(FRAME + 0x820, 'Q')
            symbols = {capture.symbol_id(symbol): DirectTarget(owner)
                       for symbol, owner in profile_symbols(machine, context, capture.functions).items()
                       if owner is not None and (symbol in capture.external or symbol in capture.primary_symbols)}
            predicted, conditionals, installed = convert_mispredictions(
                {r: f for r, (f, _, _) in originals.items()}, tool, tail_sites=tails, symbols=symbols)
            assert predicted.keys() == after.keys()
            for owner, fn in predicted.items():
                assert fn == after[owner][0], hex(owner)
            assert installed == sum(rec['installed'] for rec in pending.values())
            report.update(compared_functions=len(predicted), conditional_blocks=conditionals, installed=installed)
        elif site == REGION_CALL:
            owner, label = locations[vm.reg_read(x.UC_X86_REG_RDX)]
            fn, _, metadata = originals[owner]

            def source_rva(block):
                offset = metadata[block][2]
                return None if offset == 0xffffffff else owner + offset

            head = next(b for b in fn.blocks if b.label == label)
            edges = [[source_rva(e.target), e.samples, e.misses] for e in head.successors]
            assert mp.branch_is_eligible(len(edges), True, head.count, edges[0][1], edges[1][1], edges[0][2])
            current = dict(function_rva=owner, head_rva=source_rva(label), head_count=head.count,
                           edges=edges, stages=[], stage_results=[], predicates=[], unsupported=0, installed=False)
            if admission_details:
                current.update(head_ordinal=label, size=None)
            if current['head_rva'] is None:
                current.update(head_ordinal=label, successor_ordinals=[e.target for e in head.successors])
            assert (owner, label) not in pending
            pending[owner, label] = current
            report['regions'].append(current)
        elif site == SIZE_GATE:
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            current['size'] = (machine.get(sp+0xe0, 'I')[0], machine.get(sp+0xe8, 'I')[0])
        elif site in workers:
            current = pending[region_key(vm.reg_read(x.UC_X86_REG_RDX))]
            current['stages'].append(workers[site])
        elif site == 0x369F6F:
            current['stage_results'].append(bool(vm.reg_read(x.UC_X86_REG_AL)))
        elif site == STACK_GATE:
            region = vm.reg_read(x.UC_X86_REG_RCX)
            current = pending[region_key(region)]
            nodes = block_vector(machine, region+0x50)
            members = {machine.get(node, 'Q')[0] for node in nodes}
            if admission_details:
                current['member_ordinals'] = [locations[machine.get(node, 'Q')[0]][1] for node in nodes]
            current['stack_records'] = sum(len(member_stack_records(machine, node)) for node in nodes)
        elif site == 0x859BE6:
            assert vm.reg_read(x.UC_X86_REG_R8D) == current['stack_records']
        elif site == 0x369FB8:
            current['stack_accepted'] = bool(vm.reg_read(x.UC_X86_REG_AL))
        elif site == COMPUTE:
            sources, predicate = computed_predicate(machine, vm.reg_read(x.UC_X86_REG_RCX))
            assert all(source in members for source in sources)
            current['predicates'].append(predicate)
        elif site == 0x1161DD7:
            current['unsupported'] += 1
        elif site == 0x36A00E:
            current['lowered'] = bool(vm.reg_read(x.UC_X86_REG_AL))
        elif site == REWRITE:
            assert current['lowered'] and not current['installed']
            current['installed'] = True

    size_sites = (SIZE_GATE,) if admission_details else ()
    machine.watch((entry, end, REGION_CALL, *size_sites, *workers, 0x369F6F, STACK_GATE, 0x859BE6, 0x369FB8,
                   COMPUTE, 0x1161DD7, 0x36A00E, REWRITE), observe)
    return report
