"""Verify Intel's inlining gate, cascade and traversal order on measured Windows zlib code."""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from ibot.reference.inline_module import InlineOptions
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_inline_policy_pe import original_inline_dispatch
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import execute_translated_exports


OPTIONS = {'stock': InlineOptions(), 'cascade_disabled': InlineOptions(cascade=False),
           'reversed': InlineOptions(top_down=True), 'inlining_disabled': None}


def compare_case(image, module, raw, section, decoded, wire, loaded, source, tool, options):
    visits = []
    pred = predict(source, tool, inline_options=options, report_cold_sites=True, observe_inline_order=visits.extend)
    blocks, forms, order, stages, decisions = pred
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    execution = execute_translated_exports(raw, loaded, built[-1], output, ranges, report_entries=True)
    entry_visits = execution.pop('entry_visits')
    machine, native, _ = compiler.initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    assert native['filters']['frequency_retained'] == source.evidence['selected']
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    settings, passes, inline = original_inline_dispatch(machine, image, tool, stages[0]['shape'], options)
    checked = verify_native_prediction(machine, image, module, section, pred, built, ranges,
                                       settings=settings, observed_passes=passes)
    assert tuple(visits) == inline.get('visit_order', ())
    assert decisions['inlined_sites'] == len(inline.get('clone_sites', ()))
    return dict(settings=None if options is None else options._asdict(), pass_names=[s['name'] for s in stages[1:]],
                inliner=inline, cloned_sites=decisions['inlined_sites'], function_order=order, functions_compared=len(ranges),
                symbolic_program_sha256=checked['symbolic_inputs_sha256'], linked_sha256=checked['linked_sha256'],
                linked_bytes=len(built[-1]), layout_relocations=checked['writer']['layout_relocations'],
                source_relocations=checked['writer']['source_relocations'], entry_visits=entry_visits, execution=execution)


def audit(dll, library):
    image, module, raw, section, decoded = compiler.program_inputs(dll, library)
    wire = compiler.verified_workload_profile(raw)
    cases = {}
    with TemporaryDirectory() as temporary:
        tool = build_encoder(Path(temporary))
        for loaded in compiler.BASES:
            source = build(module, section, decoded, wire, tool, loaded)
            for name, options in OPTIONS.items():
                case = compare_case(image, module, raw, section, decoded, wire, loaded, source, tool, options)
                assert cases.setdefault(name, case) == case, (name, loaded)
                gc.collect()
    return verified_result(module, wire, cases)


def verified_result(module, wire, cases):
    stock, no_cascade, reversed_order, disabled = (cases[k] for k in OPTIONS)
    reference = json.loads((compiler.EVIDENCE / 'zlib-pe-dispatch-image.json').read_bytes())['result']
    prior = json.loads((compiler.EVIDENCE / 'zlib-inlining.json').read_bytes())['result']
    assert (stock['linked_sha256'], stock['execution']) == (reference['linked_sha256'], reference['execution'])
    assert stock['inliner']['clone_sites'] == [tuple(row) for row in prior['clone_sites']]
    assert stock['inliner'] == no_cascade['inliner'] and stock['linked_sha256'] == no_cascade['linked_sha256']
    assert stock['cloned_sites'] == 13 and reversed_order['cloned_sites'] == 10 and disabled['cloned_sites'] == 0
    assert reversed_order['inliner']['visit_order'] == tuple(reversed(stock['inliner']['visit_order']))
    module.parse_data_directories(directories=[0])
    exports = {symbol.name.decode(): symbol.address for symbol in module.DIRECTORY_ENTRY_EXPORT.symbols}
    wrapper = exports['adler32']

    def call_pairs(case):
        return Counter((r, target) for r, _, _, target in case['inliner']['clone_sites'])

    original, reverse = call_pairs(stock), call_pairs(reversed_order)
    assert original - reverse == {(exports['inflate'], wrapper): 2, (0x2bc0, wrapper): 1}
    assert not (reverse - original)
    for case, callers_first in ((stock, True), (reversed_order, False)):
        decision = case['inliner']
        assert decision['before'][wrapper] == (8, False) and decision['after'][wrapper] == (1585, True)
        assert call_pairs(case)[wrapper, exports['adler32_z']] == 1
        for caller in (exports['inflate'], 0x2bc0):
            caller_seen_first = decision['visit_order'].index(caller) < decision['visit_order'].index(wrapper)
            assert caller_seen_first == callers_first
    assert len(disabled['pass_names']) == 12 and all(case['functions_compared'] == 23 for case in cases.values())
    assert len({stock['linked_sha256'], reversed_order['linked_sha256'], disabled['linked_sha256']}) == 3
    assert all(case['execution']['cases'] == stock['execution']['cases'] for case in cases.values())
    assert tuple(cases[key]['entry_visits'][wrapper] for key in OPTIONS) == (69, 69, 93, 93)
    assert tuple(cases[key]['entry_visits'][exports['adler32_z']] for key in OPTIONS) == (93, 93, 69, 162)
    return dict(dll_sha256=compiler.REFERENCE_SHA256, module=compiler.MODULE, module_sha256=compiler.MODULE_SHA256,
                profile_sha256=compiler.sha(wire), load_addresses=compiler.BASES, cases=cases)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / compiler.MODULE_SHA256[:16] / compiler.MODULE
    args.out.write_text(json.dumps(audit(args.dll, module), indent=2) + '\n')
