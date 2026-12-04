"""Reproduce every hot/cold trial and the graph returned by the default Windows zlib split pass."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from unicorn import x86_const as x

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_split import apply_decoded_split
from . import audit_intel_zlib_compilation as z
from .audit_intel_cold_function_split import ALIGNMENT, MEASURE, REORDER, SPLIT, THRESHOLD
from .audit_intel_split_exception_layout import SPLIT_EH
from .audit_intel_zlib_inlining import encoder_key
from .audit_package_mono_block_order import MINIMUM_COUNT
from .audit_package_mono_compiler_intake import DISPATCH_START, block_vector
from .audit_package_mono_early_cfg import EarlyBlocks, decoded, digest
from .audit_package_mono_optimization_passes import FRAME
from .llvm19_mc import encode_symbolic_forms


ORIGINAL_MEASURED, PROPOSAL_MEASURED = 0x37a31b, 0x37a7ba


def placement(capture, address):
    machine = capture.machine
    rows = []
    for block in block_vector(machine, capture.functions[address] + 0x410):
        fragment, movable, valid = machine.get(block + 0xbc, 'I2B')
        boundary, limit = machine.get(block + 0x90, '2I')
        rows.append((capture.labels[address][block], fragment, movable, valid, boundary, limit))
    return rows


def guarded_blocks(capture, dynamic):
    """Compute the Windows worker's eligibility exclusions from its input metadata."""
    machine = capture.machine
    context, = machine.get(FRAME + 0x820, 'Q')
    binary_format, = machine.get(context + 0x380, 'Q')
    assert machine.get(binary_format + 0x20, 'I')[0] in (0x25, 0x26)
    split_eh, = machine.get(machine.base + SPLIT_EH, 'B')
    dynamic_enabled, = machine.get(context + 0x420, 'B')
    result = {}
    for r, function in capture.functions.items():
        protected = set(dynamic[r]) if dynamic_enabled else set()
        if machine.get(function + 0xff, 'B')[0] and not split_eh:
            for block, label in capture.labels[r].items():
                if (machine.get(block + 0x50, 'I')[0] or machine.get(block + 0xb0, 'B')[0]
                        or machine.get(block + 0x60, 'I')[0]):
                    protected.add(label)
        result[r] = protected
    return result


def predict(snapshot, headers, protected, floor, alignment, threshold, tool):
    functions = decoded(snapshot, set())
    forms = dict.fromkeys(encoder_key(row) for f, _, _ in functions.values() for block in f.blocks for row in block.code)
    sizes = dict(zip(forms, map(int, encode_symbolic_forms(tool, forms, '--measure')), strict=True))
    workers, models = [], {}
    for r, (function, symbols, _) in functions.items():
        count = 0 if function.count == UNKNOWN_COUNT else function.count
        if not function.has_optimizable_cfg or count < floor:
            continue
        workers.append(r)
        header = headers[r]
        movable = {label for label, _, flag, *_ in header if flag} - protected[r] - {function.layout[0]}
        alignments = {label: (boundary, budget) for label, _, _, _, boundary, budget in header}
        model = apply_decoded_split(function, lambda row: sizes[encoder_key(row)], splittable=movable,
                                    existing=[row[1] for row in header], symbols=symbols, block_alignments=alignments,
                                    alignment=alignment, threshold=threshold)
        models[r] = model, movable
    return functions, models, workers


def observe(capture, site, end):
    machine = capture.machine
    owners = {fn: r for r, fn in capture.functions.items()}
    workers, trials = [], defaultdict(list)
    current = None

    def hook(vm, pc, size, at):
        nonlocal current
        reg = vm.reg_read
        if at == SPLIT:
            workers.append(owners[reg(x.UC_X86_REG_RDX)])
        elif at == MEASURE:
            r = owners[reg(x.UC_X86_REG_R8)]
            ret = machine.get(reg(x.UC_X86_REG_RSP), 'Q')[0] - machine.base
            assert ret in (ORIGINAL_MEASURED, PROPOSAL_MEASURED) and current is None
            current = r, reg(x.UC_X86_REG_RDX), ret, placement(capture, r)
        else:
            r, output, ret, header = current
            assert ret == at and output == reg(x.UC_X86_REG_RAX)
            trials[r].append((at, header, machine.get(output, '2Q')))
            current = None

    hooks = machine.watch((SPLIT, MEASURE, ORIGINAL_MEASURED, PROPOSAL_MEASURED), hook)
    machine.vm.ctl_flush_tb()
    machine.run(site, end)
    for handle in hooks:
        machine.vm.hook_del(handle)
    assert current is None
    return workers, trials


def edges(block):
    return [(edge.target, edge.samples, edge.misses) for edge in block.successors]


def compare_functions(functions, modeled, observed, headers, final_headers, trials):
    counts, rows = Counter(), []
    for address, (original, _, original_fields) in functions.items():
        native, _, fields = observed[address]
        start = headers[address]
        final = final_headers[address]
        native_trials = trials.get(address, ())
        model, movable = modeled.get(address, (None, ()))
        sizes = []
        changed_flags = bool(model and model.measured_fragments)
        if model is None:
            assert not native_trials
            graph, final_tags = original, tuple(h[1] for h in start)
        else:
            graph, final_tags = model.function, model.plan.fragments
            assert len(native_trials) == len(model.measured_fragments) == len(model.plan.measurements), hex(address)
            for index, ((ret, header, pair), tags, measured) in enumerate(zip(
                    native_trials, model.measured_fragments, model.plan.measurements, strict=True)):
                assert ret == (ORIGINAL_MEASURED, PROPOSAL_MEASURED)[index]
                assert tuple(h[0] for h in header) == original.layout
                assert tuple(h[1] for h in header) == tags, (hex(address), index)
                move_flags = [h[2] for h in start] if index == 0 else [int(h[0] in movable) for h in start]
                assert [h[2] for h in header] == move_flags
                assert pair == (measured.hot, measured.cold), (hex(address), index, pair, measured[:2])
                sizes.append(pair)
            counts['retained_splits'] += model.plan.retained
            counts['rollbacks'] += len(sizes) == 2 and not model.plan.retained
        assert tuple(h[1] for h in final) == tuple(final_tags)
        assert [h[2] for h in final] == ([int(h[0] in movable) for h in start] if changed_flags else [h[2] for h in start])
        assert [(h[0], *h[3:]) for h in start] == [(h[0], *h[3:]) for h in final]
        assert (graph.entry, graph.layout, graph.count, graph.profile_quality) == (native.entry, native.layout, native.count, native.profile_quality)
        assert original_fields == fields and graph.anchors == native.anchors
        before_by_label = {b.label: b for b in original.blocks}
        for ours, theirs in zip(graph.blocks, native.blocks, strict=True):
            assert (ours.label, ours.code, ours.count) == (theirs.label, theirs.code, theirs.count), (hex(address), ours.label)
            assert edges(ours) == edges(theirs), (hex(address), ours.label)
            prev = before_by_label[ours.label]
            counts.update(blocks=1, input_instructions=len(prev.code), output_instructions=len(ours.code), edges=len(ours.successors),
                          changed_bodies=prev.code != ours.code, changed_successor_vectors=edges(prev) != edges(ours))
        cold = sum(v != 0 for v in final_tags)
        counts.update(functions=1, cold_blocks=cold, trials=len(sizes), unmeasured=not sizes, baseline_only=len(sizes) == 1)
        if len(sizes) == 2:
            counts.update(trial_hot_bytes_before=sizes[0][0], trial_hot_bytes_after=sizes[1][0], trial_cold_bytes=sizes[1][1])
        rows.append(dict(rva=address, blocks=len(start), final_cold_blocks=cold, measured_hot_cold=sizes))
    return dict(totals=dict(counts), functions=rows)


def compare_pass(machine, image, tool):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(k) for k, v in sites.items() if v['name'] == 'SplitFunctions')
    machine.run(DISPATCH_START, site)
    capture = EarlyBlocks(machine, image)
    dynamic = defaultdict(set)

    def annotations(r, block, index, words):
        if any(kind == 2 and (value >> 56 & 255) == 9 for kind, value in words):
            dynamic[r].add(block)

    start = capture.snapshot(annotations)
    headers = {r: placement(capture, r) for r in capture.functions}
    alignment, threshold, floor = [machine.get(machine.base + at, 'I')[0] for at in (ALIGNMENT, THRESHOLD, MINIMUM_COUNT)]
    assert machine.get(machine.base + REORDER, 'B') == (0,)
    functions, models, predicted_workers = predict(start, headers, guarded_blocks(capture, dynamic), floor, alignment, threshold, tool)
    visited, trials = observe(capture, site, sites[str(site)]['return_rva'])
    assert visited == predicted_workers
    capture.register_blocks()
    final = capture.snapshot()
    finish = {r: placement(capture, r) for r in capture.functions}
    result = compare_functions(functions, models, decoded(final, set()), headers, finish, trials)
    return dict(minimum_function_count=floor, size_alignment=alignment, minimum_reduction=threshold,
                worker_visits=len(visited), before_sha256=digest(start), after_sha256=digest(final), **result)


def audit(dll, library):
    _, profile_hash, version, result = z.compare_measured_pass(dll, library, compare_pass)
    return dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256,
                profile_sha256=profile_hash, load_addresses=z.BASES, llvm_version=version, result=result,
                scope=['Before the original split pass, the model reads block order, decoded symbolic instructions, '
                       'raw function and block fields and profile counts. Upstream LLVM measures instruction sizes.',
                       'The comparison covers each trial fragment vector, both section sizes, final fragment and '
                       'eligibility flags, and all resulting instructions, symbolic prime operands and edge profile words.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
