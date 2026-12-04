"""Compare the default inliner's decisions, cloned instructions and profiles on a measured Windows zlib."""

import argparse
from collections import Counter
from dataclasses import replace
from functools import lru_cache
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.inline_module import DirectTarget, _summary, inline_decoded_calls, is_tail_call
from ibot.reference.inline_traversal import INDIRECT_BRANCH_OPCODES, InlineInstruction
from ibot.reference.x86_shortening import prime_operand_count
from . import audit_intel_zlib_compilation as z
from .audit_intel_inline_candidates import FLAGS
from .audit_intel_inline_schedule import SCHEDULE, STOP
from .audit_intel_inline_traversal import CLONE, WORKER
from .audit_intel_x86_shortening import DESCRIPTORS, OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_compiler_intake import DISPATCH_START, block_vector
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import FRAME
from .llvm19_mc import build_encoder, encode_symbolic_forms, instruction_flags, register_aliases
from .mono_decoded_order_inputs import annotation_ids, profile_symbols


def prime(row):
    return row.operands[:prime_operand_count(row.operands)]


def encoder_key(row):
    return row.opcode, row.flags, tuple((k, 0 if k == 5 else v) for k, v in prime(row))


def check_trampoline_opcodes(image):
    names = struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT))
    table = image.get_data(DESCRIPTORS - 32 * (OPCODE_COUNT - 1), 32 * OPCODE_COUNT)
    indirect = []
    for i, (offset,) in enumerate(names):
        flags, = struct.unpack_from('<Q', table, 32 * (OPCODE_COUNT - 1 - i) + 16)
        if flags & (1 << 11):
            indirect.append(image.get_string_at_rva(OPCODE_TEXT + offset).decode('ascii'))
    assert frozenset(indirect) == INDIRECT_BRANCH_OPCODES
    return dict(opcodes=OPCODE_COUNT, indirect_branches=indirect)


def descriptors(tool, functions):
    flags = instruction_flags(tool)
    assert {name for name, value in flags.items() if value & (1 << 11)} == INDIRECT_BRANCH_OPCODES
    stack = register_aliases(tool)[1][61]
    forms = dict.fromkeys(encoder_key(row) for fn in functions.values() for b in fn.blocks for row in b.code)
    sizes = dict(zip(forms, map(int, encode_symbolic_forms(tool, forms, '--measure')), strict=True))

    @lru_cache(maxsize=None)
    def describe(row):
        key = encoder_key(row)
        if key not in sizes:
            sizes[key] = int(encode_symbolic_forms(tool, [key], '--measure')[0])
        native_size = sizes[key]
        length = annotation_value(row, 8)
        size = length if native_size and length is not None else native_size
        tail = is_tail_call(row)
        return InlineInstruction(size, pseudo=native_size == 0, returns=bool(flags[row.opcode] & (1 << 5)),
                                 tail=tail, calls=tail or bool(flags[row.opcode] & (1 << 7)),
                                 push_or_pop=row.opcode.startswith(('PUSH', 'POP')),
                                 accesses_stack_pointer=any(k == 1 and v in stack for k, v in prime(row)))
    return describe


class InlineGraph:
    def __init__(self, machine, image):
        self.capture = EarlyBlocks(machine, image)
        context, = machine.get(FRAME + 0x820, 'Q')
        self.tags = annotation_ids(machine, context)
        self.profiles = {}
        self.counts = {}
        self.symbols = {}
        primary = {r: set(block_vector(machine, f + 0x30)) for r, f in self.capture.functions.items()}
        for symbol, owner in profile_symbols(machine, context, self.capture.functions).items():
            if owner is not None:
                self.symbols[self.capture.symbol_id(symbol)] = DirectTarget(owner, int(symbol not in primary[owner]))

    def read(self):
        capture = self.capture
        machine = capture.machine
        capture.register_blocks()
        count_tag = self.tags.get('Count')
        profile_tag = self.tags.get('CallProfile')
        keep = {4, 5, 8, count_tag, profile_tag, self.tags.get('NeedOriginalAddress'), self.tags.get('InlineStack')}
        attributes = {}

        def observe(address, block, index, trailing):
            saved = []
            for kind, value in trailing:
                tag = (value >> 56) & 255
                if kind != 2 or tag not in keep:
                    continue
                handle = value & ((1 << 56) - 1)
                if tag == count_tag:
                    self.counts[handle], = machine.get(handle + 8, 'Q')
                elif tag == profile_tag:
                    ptr, size, capacity = machine.get(handle + 8, 'Q2I')
                    assert size <= capacity
                    data = machine.vm.mem_read(ptr, 32 * size) if size else b''
                    profile = tuple((capture.symbol_id(s), n) for s, _, n, _ in struct.iter_unpack('<4Q', data))
                    self.profiles[handle] = profile
                saved.append((kind, value))
            if saved:
                attributes[address, block, index] = ((6, 0), *saved)

        snapshot = capture.snapshot(observe)
        functions = {}
        for address, (function, symbols, _) in decoded(snapshot, capture.preserve_nops).items():
            flags = [machine.get(capture.functions[address] + offset, fmt)[0] for offset, fmt, _ in FLAGS]
            blocks = []
            for block in function.blocks:
                rows = []
                for i, row in enumerate(block.code):
                    suffix = attributes.get((address, block.label, i), ())
                    rows.append(row._replace(operands=(*row.operands, *suffix)) if suffix else row)
                edges = tuple(replace(e, target=symbols[e.target]) for e in block.successors)
                blocks.append(replace(block, label=symbols[block.label], code=tuple(rows), successors=edges))
            functions[address] = replace(function, blocks=tuple(blocks), entry=symbols[function.entry],
                                         layout=tuple(symbols[b] for b in function.layout),
                                         anchors=frozenset(symbols[a] for a in function.anchors),
                                         inline_candidate_allowed=not any(flags[:4]))
        return functions

    def profile(self, row):
        tag = self.tags.get('CallProfile')
        return self.profiles.get(annotation_value(row, tag), ()) if tag is not None else ()

    def instruction_count(self, row):
        tag = self.tags.get('Count')
        handle = annotation_value(row, tag) if tag is not None else None
        return self.counts[handle] if handle is not None else sum(n for _, n in self.profile(row))


def native_decisions(machine, graph, site, end):
    owners = {f: r for r, f in graph.capture.functions.items()}
    workers, clones, continuations, candidates = [], [], [], {}
    stats = ()
    registry = None
    clone_return = 0x367546

    def watch(vm, pc, size, at):
        nonlocal stats, registry
        reg = vm.reg_read
        if at == WORKER:
            workers.append(owners[reg(x.UC_X86_REG_RDX)])
        elif at == CLONE:
            caller = workers[-1]
            assert registry is None and machine.get(reg(x.UC_X86_REG_RSP), 'Q') == (machine.base + clone_return,)
            callee, registry = machine.get(reg(x.UC_X86_REG_RSP) + 0x28, '2Q')
            block = reg(x.UC_X86_REG_R8)
            lo, hi = machine.get(block, '2Q')
            inst = reg(x.UC_X86_REG_R9)
            assert lo <= inst < hi and (inst-lo) % 32 == 0
            owned = block_vector(machine, graph.capture.functions[caller] + 0x3e0)
            clones.append((caller, owned.index(block), (inst-lo)//32, owners[callee]))
        elif at == clone_return:
            returned, pos = machine.get(reg(x.UC_X86_REG_RAX), '2Q')
            lo, hi = machine.get(returned, '2Q')
            assert lo <= pos <= hi and (pos-lo) % 32 == 0 and registry is not None
            fn = graph.capture.functions[workers[-1]]
            ordinals = {b: i for i, b in enumerate(block_vector(machine, fn + 0x3e0))}
            queued = tuple(ordinals[b] for b in block_vector(machine, registry + 0x18))
            continuations.append((ordinals[returned], (pos-lo)//32, queued))
            registry = None
        else:
            state = reg(x.UC_X86_REG_R13)
            head, count = machine.get(state + 8, '2Q')
            node, = machine.get(head, 'Q')
            entries = {}
            while node != head:
                node, _, fn, active, length, tail = machine.get(node, '3QB3xIB')
                assert active == 1
                entries[owners[fn]] = (length, bool(tail))
            assert len(entries) == count
            candidates[at] = entries
            if at == STOP:
                stats = tuple(machine.get(state + i, 'Q')[0] for i in (0x100, 0x108, 0x110, 0x118, 0x120))

    hooks = machine.watch((SCHEDULE, STOP, WORKER, CLONE, clone_return), watch)
    machine.vm.ctl_flush_tb()
    machine.run(site, end)
    for h in hooks:
        machine.vm.hook_del(h)
    assert registry is None
    return candidates, tuple(workers), clones, continuations, stats


def check_outputs(functions, native):
    assert functions.keys() == native.keys()
    bindings = {}
    for address, predicted in functions.items():
        for ours, theirs in zip(predicted.blocks, native[address].blocks, strict=True):
            assert ours.label not in bindings
            bindings[ours.label] = theirs.label
    checked = Counter()
    for address, predicted in functions.items():
        target = native[address]
        assert predicted.count == target.count and predicted.profile_quality == target.profile_quality, hex(address)
        assert tuple(bindings[label] for label in predicted.layout) == target.layout, hex(address)
        for pos, (ours, theirs) in enumerate(zip(predicted.blocks, target.blocks, strict=True)):
            assert ours.count == theirs.count, (hex(address), pos)
            assert [(bindings[e.target], e.samples, e.misses) for e in ours.successors] == [
                (e.target, e.samples, e.misses) for e in theirs.successors], (hex(address), pos)
            assert len(ours.code) == len(theirs.code), (hex(address), pos)
            for index, (row, ref) in enumerate(zip(ours.code, theirs.code, strict=True)):
                effective = tuple((k, bindings.get(v, v) if k == 5 else v) for k, v in prime(row))
                assert (row.opcode, row.flags, effective, is_tail_call(row)) == (
                    ref.opcode, ref.flags, prime(ref), is_tail_call(ref)), (hex(address), pos, index, row, ref)
                checked['symbolic_operands'] += sum(k == 5 for k, _ in effective)
            checked.update(blocks=1, instructions=len(ours.code), edges=len(ours.successors))
    return dict(checked)


def compare_pass(machine, image, tool):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(k) for k, s in sites.items() if s['name'] == 'AngelFireInliner')
    machine.run(DISPATCH_START, site)
    graph = InlineGraph(machine, image)
    source = graph.read()
    describe = descriptors(tool, source)
    initial = {r: s for r, f in source.items() if (s := _summary(f, describe)) is not None}
    locations, resumes, counts = [], [], []

    def cloned(site, cursor, instruction, update):
        locations.append((site.caller, site.block, cursor, site.callee))
        resumes.append((site.caller, update.resume, update.cursor, update.registered))
        counts.append(graph.instruction_count(instruction))

    preserved = frozenset(graph.tags[name] for name in ('InlineStack', 'NeedOriginalAddress') if name in graph.tags)
    model = inline_decoded_calls(source, graph.symbols, describe, retained_named_tags=preserved, on_clone=cloned,
                                 indirect_symbols=lambda row: tuple(s for s, _ in graph.profile(row)))
    expected = {r: s for r, f in model.functions.items() if (s := _summary(f, describe)) is not None}
    ordinals = {r: {b.label: i for i, b in enumerate(f.blocks)} for r, f in model.functions.items()}
    predicted = [(r, ordinals[r][block], index, callee) for r, block, index, callee in locations]
    continuations = [(ordinals[r][b], i, tuple(ordinals[r][q] for q in queued)) for r, b, i, queued in resumes]
    observed, workers, sites_seen, resumed, counters = native_decisions(machine, graph, site, sites[str(site)]['return_rva'])
    assert model.order == workers and predicted == sites_seen and continuations == resumed
    assert initial == observed[SCHEDULE] and expected == observed[STOP]
    totals = (sum(c.charged_count for c in model.clones), sum(counts), len(model.clones),
              len({c.caller for c in model.clones}), sum(c.size_change for c in model.clones))
    assert totals == counters, (totals, counters)
    checked = check_outputs(model.functions, graph.read())
    return dict(functions=len(source), caller_visits=len(workers), initial_candidates=len(initial),
                initially_tail_only=sum(t for _, t in initial.values()), final_candidates=len(expected),
                candidate_changes=sum(expected.get(r) != initial.get(r) for r in set(initial) | set(expected)),
                inlined_calls=totals[2], changed_callers=totals[3], distinct_callees=len({c.callee for c in model.clones}),
                charged_block_executions=totals[0], profiled_call_executions=totals[1], estimated_code_growth=totals[4],
                cascade_registrations=sum(len(q) for _, _, q in continuations),
                newly_allocated_blocks=checked['blocks']-sum(len(f.blocks) for f in source.values()),
                output=checked, clone_sites=predicted)


def audit(dll, library):
    image, module, raw, section, decoded_program = z.program_inputs(dll, library)
    workload, branches, intervals = z.measure_workload(raw, z.PROFILE_BASES[0])
    wire = write_file_hash_profile(z.MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    prev = json.loads((z.EVIDENCE / 'zlib-compilation.json').read_bytes())
    assert workload == prev['measured_workload'] and z.sha(wire) == prev['profile_sha256']
    runs = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for base in z.BASES:
            machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, decoded_program, base)
            runs.append(compare_pass(machine, image, tool))
            del machine
            gc.collect()
    assert runs[0] == runs[1]
    return dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256,
                profile_sha256=z.sha(wire), load_addresses=z.BASES, llvm_version=version,
                x86_descriptors=check_trampoline_opcodes(image), result=runs[0],
                scope=['From decoded instructions and profile data at inliner entry, the portable model predicts '
                       'both candidate maps, the caller order, each cloned site, scan continuations, queue registrations, '
                       'all five counters and the final graph.',
                       'The original pass runs after the prediction. The comparison includes all ordered block and '
                       'edge counts, MC flags and prime operands, symbolic targets and individual tail-call decisions.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, module), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
