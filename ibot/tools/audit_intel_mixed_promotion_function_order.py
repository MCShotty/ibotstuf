"""Trace partially resolved call traffic through Intel's HFSort and the writer's final block order."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.decoded_block_layout import place_profiled_blocks
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.function_order import ProfiledFunction, function_emission_order
from ibot.reference.inline_traversal import InlineInstruction
from .audit_intel_compiled_pic_output import bind_switch, build_pic
from .audit_intel_compiled_pic_promotion import executable_graph
from .audit_intel_compiled_switch_promotion import prime
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_order_pipeline import ASSIGNED, INVALID_INDEX, NORMALIZED, WRITER_HEAP, NativeFunctionOrderPipeline
from .audit_intel_guarded_block_layout import REORDER
from .audit_intel_guarded_function_order import FunctionOrderModule
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_mixed_promotion_budget import (
    HELPERS, MIXED_SOURCE, Execution, compare_promotion, helper_rvas, routes, source_profile, workloads,
)
from .audit_intel_mixed_promotion_inlining import InlinePromotion, decode_helpers, follow_inliner, install_helpers
from .audit_intel_module_writer_layout import FRAGMENT_MODE, ModuleBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import observe as observe_sequence
from .audit_intel_profiled_pic_output import decode_pic
from .audit_intel_x86_emission import EXPRESSION
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe
from .intel_switch_cfg import NativeSwitchCFG


class OrderedPromotion(InlinePromotion):
    order_functions = FunctionOrderModule.order_functions
    compare_order = FunctionOrderModule.compare_order

    def __init__(self, image):
        super().__init__(image)
        view = self.observation = NativeFunctionOrderPipeline()
        view.get = self.get
        for rva, hook in ((NORMALIZED, view.record_graph), (ASSIGNED, view.record_placement)):
            self.vm.hook_add(UC_HOOK_CODE, hook, begin=self.base + rva, end=self.base + rva)

    def index_compiled_functions(self):
        # The shared promotion fixture reserves a second caller. Retain only the four real PE functions.
        self.owners = (self.caller, *self.owners[2:])
        header, = self.get(self.context + 0xb0, 'Q')
        addresses = [self.get(owner + 0x60, 'Q')[0] for owner in self.owners]
        assert addresses == sorted(set(addresses))
        # Rebuild the address index in place. The mapped function objects and all instruction pointers survive.
        leftmost, left, root, right = (owner - 0x28 for owner in self.owners)
        links = ((leftmost, header, left, header, 0), (left, leftmost, root, header, 1),
                 (root, left, header, right, 1), (right, header, root, header, 1))
        for address, (node, smaller, parent, larger, black) in zip(addresses, links, strict=True):
            self.put(node, '3QB7xQ', smaller, parent, larger, black, address)
        self.put(header, '3QH', leftmost, root, right, 0x101)
        self.put(self.context + 0xb8, 'Q', len(links))
        for owner in self.owners:
            self.put(owner + 0x290, 'I', INVALID_INDEX)


def placement(module, intel, writer, layout_pass, inlined, profile_handle, records):
    def describe(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in prime(row))
        intel.encoder.set_instruction(module.opcodes[row.opcode], operands)
        return InlineInstruction(len(intel.encoder.encode()[0]))

    def indirect(row):
        handle = annotation_value(row, CALL_PROFILE_TAG)
        assert handle is None or handle == profile_handle
        return records if handle is not None else ()

    module.pass_entry(layout_pass['run_rva'], layout_pass['vtable_rva'])
    module.index_compiled_functions()
    graphs = module.snapshot()
    assert executable_graph(place_profiled_blocks(inlined, describe)) == executable_graph(graphs[module.caller])
    names = dict(zip(module.owners, ('caller', *HELPERS), strict=True))
    addresses = {f: module.get(f + 0x60, 'Q')[0] for f in module.owners}
    excluded = {f for f in module.owners if module.get(f + 0xf9, 'B')[0]}
    assert all(module.get(f + 0x2b, 'B') == (2,) and module.get(f + 0x1b0, 'f') == (1.0,) for f in module.owners)
    result = order_decoded_functions(graphs, module.symbols, describe, indirect_profiles=indirect, excluded_from_output=excluded)
    module.order_functions()
    module.compare_order(result)
    view = module.observation
    node_names = [names[module.owners[i]] for i in view.node_order]
    native_indices = {addresses[f]: index for f, index in module.placement.indices.items()}
    rows = [ProfiledFunction(addresses[f], native_indices[addresses[f]], graphs[f].count, graphs[f].profile_quality)
            for f in module.owners]
    blocks, ordinals, excluded_addresses = {}, {}, {addresses[f] for f in excluded}
    for owner in module.owners:
        ordered_blocks = module.vector(owner + 0x410)
        blocks[addresses[owner]] = tuple(module.get(b + 0xbc, 'I')[0] for b in ordered_blocks)
        assert set(blocks[addresses[owner]]) == {0}
        owned_blocks = module.vector(owner + 0x3e0)
        ordinals[addresses[owner]] = [owned_blocks.index(b) for b in ordered_blocks]
    names_by_address = {addresses[f]: name for f, name in names.items()}
    orders, flattened = {}, {}
    for reorder in (True, False):
        writer.cursor, writer.allocations = WRITER_HEAP, {}
        writer.put(FRAGMENT_MODE, 'I', 1)
        emitted = writer.emit(writer.seed_functions(rows), excluded_addresses, reorder)
        assert emitted == function_emission_order(native_indices, excluded_addresses, reorder=reorder)
        if reorder:
            assert emitted.entries == tuple((i, addresses[f]) for i, f in result.emission.entries)
            assert emitted.emitted == tuple(addresses[f] for f in result.emission.emitted)
        physical, warnings = writer.flatten(blocks)
        assert not warnings
        mode = 'profile_order' if reorder else 'address_order'
        orders[mode] = [names_by_address[a] for a in emitted.emitted]
        flattened[mode] = [(names_by_address[a], ordinals[a][i]) for a, i in physical]
    return dict(nodes={n: dict(bytes=row.size, entries=row.samples) for n, row in zip(node_names, view.graph.nodes, strict=True)},
                arcs=[dict(caller=node_names[e.caller], callee=node_names[e.callee], weight=e.weight,
                           probability=e.probability, offset=e.average_offset) for e in view.graph.arcs],
                clusters=[[node_names[i] for i in c.functions] for c in module.clusters],
                indices={names[f]: i for f, i in module.placement.indices.items()},
                excluded=sorted(names[f] for f in excluded), writer_order=orders, writer_blocks=flattened)


def audit(dll):
    dispatch = observe_dispatch(dll)
    assert dispatch['sha256'] == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, _ = observe_sequence(dll, image, dispatch)
    module, intel, binder = OrderedPromotion(image), DecodedJumpTables(image), DecodedJumpLabels(image)
    reader, matcher, writer = RecordAttachmentProbe(image), NativeTransferProbe(image), ModuleBlockOrderProbe(image)
    cfg = NativeSwitchCFG(intel.decoder)
    profiles = {name: (indices, counts, percentage, visible) for name, indices, counts, percentage, visible in workloads()}
    totals, variants = Counter(), []
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for bits, stack in ((32, False), (64, False), (32, True)):
            text = MIXED_SOURCE
            if stack:
                text = text.replace('return value + 3;', 'volatile unsigned local = value; return local + 3;')
            pe, raw, source, ranges = build_pic(directory, bits, True, source_text=text)
            region = ranges['choose']
            bound = bind_switch(intel, binder, pe, source, region['end_rva'] - region['start_rva'])
            switch = decode_pic(intel, pe, source, bound)
            cfg.build(switch, bound['taken_pairs'])
            helpers = helper_rvas(directory, pe)
            functions = decode_helpers(intel, directory, pe, helpers)
            call, = (r.location for r in switch.blocks[switch.default] if r.opcode == 'CALL64r')
            machine = Execution(pe, helpers, switch.base, switch.entry, switch.table)
            traces = [machine.run(i, h, 0xa1257d, bits) for i, h, _ in routes((1,) * 8, (1,) * 3)]
            modes = []
            for static in (False, True):
                cases = []

                def measure(profile, extra):
                    indices, counts, percentage, visible = profiles[profile]
                    visits, edges, records = source_profile(reader, matcher, switch, traces, helpers, call, indices, counts, visible)
                    module.prepare(switch, binder, visits, edges, bound=bound)
                    handle = module.add_call_profile(records)
                    install_helpers(module, functions, counts, (extra,) * 3, visible)
                    graph, _ = compare_promotion(module, switch, records, handle, call, percentage, static)
                    caller, accounting = follow_inliner(module, intel, functions, {handle: records}, graph, call, visible)
                    result = placement(module, intel, writer, sites[REORDER], caller, handle, records)
                    totals.update(compilations=1, assigned_indices=len(result['indices']), writer_runs=2,
                                  writer_block_visits=sum(map(len, result['writer_blocks'].values())))
                    cases.append(dict(profile=profile, independent_calls_per_helper=extra, accounting=accounting, order=result))
                    return result

                unresolved = 'even_call_one_unresolved'
                first = measure(unresolved, 0)
                extras = {1650, 1651, 2000}
                cutoffs = {}
                if stack:
                    extras.update((29700, 29701, 46200, 46201))
                else:
                    caller = first['nodes']['caller']
                    _, helper_calls, _, _ = profiles[unresolved]
                    for target, charge in cases[-1]['accounting']['requested_charges']:
                        name = HELPERS[target]
                        excess_charge = charge - helper_calls[target]
                        cutoff = excess_charge + caller['entries'] * first['nodes'][name]['bytes'] // caller['bytes']
                        cutoffs[name] = cutoff
                        extras.update((cutoff, cutoff + 1))
                    assert set(cutoffs) == set(HELPERS[:2])
                observed = {extra: measure(unresolved, extra) for extra in sorted(extras)}
                if stack:
                    assert ['caller', 'add3'] in observed[46200]['clusters']
                    assert ['add3'] in observed[46201]['clusters']
                else:
                    for name, cutoff in cutoffs.items():
                        before = observed[cutoff]['writer_order']['profile_order']
                        after = observed[cutoff + 1]['writer_order']['profile_order']
                        assert before.index('caller') < before.index(name) and after.index(name) < after.index('caller')
                control = measure('even_call_at_cutoff', 2000)
                assert {e['callee']: e['weight'] for e in control['arcs']} == dict.fromkeys(HELPERS, 3300)
                assert not control['excluded']
                modes.append(dict(mode='static' if static else 'runtime', cases=cases))
            variants.append(dict(index_bits=bits, stack_helper=stack, source_sha256=sha256(raw).hexdigest(), modes=modes))
    return dict(dll_sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2, allow_nan=False) + '\n')
