"""Compare Intel's default optimization passes across the entire matched Mono module."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from unicorn import x86_const as x

from ibot.reference.decoded_module import X86_NOPS
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS, dispatch_passes
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_compiler_intake import (
    DISPATCH_START, binary_functions, block_vector, function_shapes, measure, replay_compiler, summarize_shapes,
)
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .intel_compiler_startup import InitializedCompiler


DISPATCH_RETURN = 0x18ac01
INVALID_RANK = 0xffffffff


class ModuleCompiler(InitializedCompiler):
    # The full pass sequence mixes C++ new with unsized delete and CRT free.
    # Execute all original C++ allocation routines against the same modeled Windows heap.
    model_cpp_allocations = False
    arena_size = 2 * 1024**3


def nop_ids(image):
    offsets = struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT))
    ids = {name: op for op, (offset,) in enumerate(offsets)
           if (name := image.get_string_at_rva(OPCODE_TEXT + offset).decode('ascii')) in X86_NOPS}
    assert ids.keys() == X86_NOPS
    return ids


def layout_fields(p, functions):
    """Read rank, fragment and alignment independently of the opcode/layout fingerprint."""
    h = hashlib.sha256()
    fragments, function_fragments, alignments = Counter(), Counter(), Counter()
    ranks = {}
    for addr, fn in functions.items():
        rank, = p.get(fn + 0x290, 'I')
        ranks[addr] = rank
        owned = block_vector(p, fn + 0x3e0)
        layout = block_vector(p, fn + 0x410)
        ordinals = {b: i for i, b in enumerate(owned)}
        h.update(struct.pack('<4I', addr, rank, len(owned), len(layout)))
        present = set()
        for block in layout:
            fragment, = p.get(block + 0xbc, 'I')
            alignment, limit = p.get(block + 0x90, '2I')
            fragments[fragment] += 1
            present.add(fragment)
            alignments[alignment, limit] += 1
            h.update(struct.pack('<4I', ordinals[block], fragment, alignment, limit))
        function_fragments[tuple(sorted(present))] += 1
    assigned = [rank for rank in ranks.values() if rank != INVALID_RANK]
    fields = dict(rank_fragment_alignment_sha256=h.hexdigest(), ranked_functions=len(assigned),
                  distinct_ranks=len(set(assigned)), fragment_blocks=sorted(fragments.items()),
                  function_fragment_sets=sorted((list(ids), n) for ids, n in function_fragments.items()),
                  block_alignments=sorted((a, limit, n) for (a, limit), n in alignments.items()))
    return fields, ranks


def run_passes(p, image, context, expected_input, *, execute=None, settings=DEFAULT_SETTINGS):
    sites = {int(k): v for k, v in json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites'].items()}
    returns = {v['return_rva']: site for site, v in sites.items()}
    opcodes = nop_ids(image)
    steps = []
    identities = list(binary_functions(p, context))

    def snapshot():
        functions = binary_functions(p, context)
        assert list(functions) == identities
        return function_shapes(p, functions), layout_fields(p, functions)

    previous, (fields, ranks) = snapshot()
    initial_fields = fields
    assert summarize_shapes(previous) == expected_input
    predicted = function_shapes(p, binary_functions(p, context), omit_opcodes=set(opcodes.values()))
    nop_comparison = None
    result_slot = None

    def observe(vm, pc, size, at):
        nonlocal result_slot, previous, fields, ranks, nop_comparison
        if at in sites:
            assert result_slot is None and vm.reg_read(x.UC_X86_REG_R8) == context
            before, (before_fields, _) = snapshot()
            assert previous == before and fields == before_fields
            result_slot = vm.reg_read(x.UC_X86_REG_RDX)
            steps.append(dict(site=at, name=sites[at]['name']))
            return
        step = steps[-1]
        assert returns[at] == step['site'] and vm.reg_read(x.UC_X86_REG_RAX) == result_slot
        step['returned_error'] = bool(p.get(result_slot, 'Q')[0])
        result_slot = None
        after, (fields, ranks) = snapshot()
        step['after'] = summarize_shapes(after)
        step['changed_function_rvas'] = [addr for addr in identities if previous[addr] != after[addr]]
        step['layout_fields'] = fields
        if step['name'] == 'RemoveNops':
            nop_comparison = dict(opcode_ids=opcodes, predicted=summarize_shapes(predicted),
                                  mismatched_function_rvas=[a for a in identities if predicted[a] != after[a]])
        previous = after

    hooks = p.watch((*sites, *returns), observe)
    if execute is None:
        p.run(DISPATCH_START, DISPATCH_RETURN)
    else:
        execute()
    for hook in hooks:
        p.vm.hook_del(hook)
    expected = dispatch_passes(lambda *_: None, settings).calls
    assert [(s['name'], s['site']) for s in steps] == list(expected)
    assert result_slot is None and nop_comparison is not None
    returned, (end_fields, end_ranks) = snapshot()
    assert previous == returned and fields == end_fields and ranks == end_ranks
    assert sorted(ranks.values()) == list(range(len(identities)))
    return dict(initial=expected_input, initial_layout_fields=initial_fields, passes=steps,
                nop_comparison=nop_comparison, final_rank_order=sorted(ranks, key=ranks.get))


def placed(image, module, raw, section, profile, decoded, previous, loaded):
    p = ModuleCompiler(image, module, raw, loaded)
    before = replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    lifting = json.loads((EVIDENCE/'package-mono-initialized-lifting.json').read_bytes())
    assert p.startup == lifting['startup'] and p.profile_at_handoff == lifting['expanded_profile']
    expected = before['compiler']['dispatch_input']
    assert expected == lifting['initialized_dispatch_input']
    assert p.get(FRAME + 0x620, 'Q') == (p.output_metadata,)
    assert p.get(FRAME + 0x690, 'Q') == (loaded,)
    context, = p.get(FRAME + 0x820, 'Q')
    return run_passes(p, image, context, expected)


def compare(prior, runs):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    result = runs[0]
    assert all(not step['returned_error'] for step in result['passes'])
    nops = result['nop_comparison']
    assert not nops['mismatched_function_rvas'] and nops['predicted'] == result['passes'][0]['after']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, result=result,
                scope=['The original compiler, C++ allocation routines and the thirteen default pass bodies execute '
                       'offline with modeled Windows heap, synchronization and redirected streams.',
                       'Function changes compare owned block order, physical block order and opcode sequences. Rank, '
                       'fragment and alignment fields are recorded separately. The final writer runs after this boundary.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    _, prior, runs = measure(args.dll, module, args.tables, args.members, placed)
    args.out.write_text(json.dumps(compare(prior, runs), indent=2)+'\n')


if __name__ == '__main__':
    main()
