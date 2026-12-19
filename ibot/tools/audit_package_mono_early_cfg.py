"""Reproduce both early control-flow passes from the selected program's decoded instructions."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, X86_NOPS, normalize_decoded_function, remove_decoded_nops
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from . import audit_intel_zlib_compilation as zlib_compiler
from .audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector, measure, replay_compiler
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import FRAME, ModuleCompiler


class EarlyBlocks:
    """Retain the original block and symbol identities across both compiler passes."""

    def __init__(self, machine, image):
        self.machine = machine
        self.image = image
        context, = machine.get(FRAME + 0x820, 'Q')
        self.functions = binary_functions(machine, context)
        self.labels, self.primary_symbols = {}, {}
        self.external, self.terms = {}, {}
        self.register_blocks()
        self.offsets = [v for v, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT))]
        self.names, self.forms = {}, {}
        self.preserve_nops = {r for r, f in self.functions.items() if machine.get(f + 0xfe, 'B')[0]}

    def register_blocks(self):
        for address, function in self.functions.items():
            labels = self.labels.setdefault(address, {})
            for block in block_vector(self.machine, function + 0x3e0):
                if block not in labels:
                    symbol, = self.machine.get(block + 0x70, 'Q')
                    assert symbol not in self.primary_symbols and symbol not in self.external
                    labels[block] = len(labels)
                    self.primary_symbols[symbol] = len(self.primary_symbols) + 1

    def symbol_id(self, pointer):
        if pointer in self.primary_symbols:
            return self.primary_symbols[pointer]
        return -self.external.setdefault(pointer, len(self.external) + 1)

    def expression(self, pointer, cache):
        if pointer in cache:
            return cache[pointer]
        kind, variant, _, value = self.machine.get(pointer, 'B3xIQQ')
        if kind == 2:
            symbol = self.symbol_id(value)
            if not variant:
                cache[pointer] = symbol
                return symbol
            term = ('variant', symbol, variant)
        elif kind == 1:
            term = ('constant', value)
        elif kind == 0:
            right, = self.machine.get(pointer + 0x18, 'Q')
            term = ('binary', variant, self.expression(value, cache), self.expression(right, cache))
        else:
            raise ValueError(f'Unsupported MC expression kind {kind}')
        # Compound expressions and external symbols occupy disjoint ranges.
        result = -(1 << 40) - self.terms.setdefault(term, len(self.terms))
        cache[pointer] = result
        return result

    def snapshot(self, observe_annotations=None):
        p = self.machine
        functions, cache = {}, {}
        for address, function in self.functions.items():
            labels = self.labels[address]
            count, quality = p.get(function + 0x1a8, 'Qf')
            cfg, excluded = p.get(function + 0xf8, '2B')
            state, = p.get(function + 0x2b, 'B')
            layout = [labels[b] for b in block_vector(p, function + 0x410)]
            blocks = []
            for block in block_vector(p, function + 0x3e0):
                symbol = self.primary_symbols[p.get(block + 0x70, 'Q')[0]]
                flags, = p.get(block + 0xb0, 'I')
                source, = p.get(block + 0x80, 'I')
                frequency, = p.get(block + 0x98, 'Q')
                targets = [labels[b] for b in block_vector(p, block + 0x28)]
                data, size, capacity = p.get(block + 0x38, 'Q2I')
                assert size == len(targets) and size <= capacity
                weights = list(struct.iter_unpack('<2Q', p.vm.mem_read(data, 16 * size))) if size else []
                lo, hi = p.get(block, '2Q')
                raw = p.vm.mem_read(lo, hi - lo) if hi > lo else b''
                code = []
                for op, mc_flags, _, ptr, length, capacity in struct.iter_unpack('<IIQQII', raw):
                    assert op < OPCODE_COUNT and length <= capacity
                    if op not in self.names:
                        self.names[op] = self.image.get_string_at_rva(OPCODE_TEXT + self.offsets[op]).decode('ascii')
                    operands = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(ptr, 16 * length))) if length else ()
                    end = prime_operand_count(operands)
                    if observe_annotations is not None and end < length:
                        observe_annotations(address, labels[block], len(code), operands[end+1:])
                    prime = tuple((k, self.expression(v, cache) if k == 5 else v)
                                  for k, v in operands[:end])
                    form = (self.names[op], mc_flags, prime)
                    code.append(self.forms.setdefault(form, len(self.forms)))
                blocks.append((labels[block], symbol, flags, source, frequency, targets, weights, code))
            functions[address] = (count, quality, cfg, state, excluded, layout, blocks)
        return dict(forms=list(self.forms), functions=functions)


def decoded(snapshot, preserve_nops):
    forms = [Instruction(name, flags, 0, tuple(map(tuple, operands))) for name, flags, operands in snapshot['forms']]
    functions = {}
    for address, (count, quality, cfg, state, excluded, layout, rows) in snapshot['functions'].items():
        address = int(address)
        blocks, symbols, metadata, anchors = [], {}, {}, set()
        for label, symbol, flags, source, visits, targets, weights, indices in rows:
            code = tuple(forms[i] for i in indices)
            indirect = bool(code and code[-1].opcode.startswith(('JMP64', 'JMP32')))
            if indirect:
                kinds = (EdgeKind.INDIRECT,) * len(targets)
            elif len(targets) == 2:
                kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)
            else:
                kinds = (EdgeKind.JUMP,) * len(targets)
            edges = tuple(Edge(t, k, *weight) for t, k, weight in zip(targets, kinds, weights, strict=True))
            blocks.append(DecodedBlock(label, code, visits, edges, dynamic_branch=indirect))
            symbols[label] = symbol
            metadata[label] = (symbol, flags, source)
            if flags & 255:
                anchors.add(label)
        function = DecodedFunction(layout[0], tuple(blocks), tuple(layout), count, frozenset(anchors),
                                   preserve_nops=address in preserve_nops, translatable=bool(cfg),
                                   state=state, excluded=bool(excluded), profile_quality=quality)
        functions[address] = function, symbols, metadata
    return functions


def compare(before, after, *, normalize):
    assert before.keys() == after.keys()
    counts = Counter()
    predictions = {}
    for address, (source, symbols, metadata) in before.items():
        actual, _, actual_meta = after[address]
        predicted = normalize_decoded_function(source, symbols) if normalize else remove_decoded_nops(source)
        predictions[address] = predicted, symbols, metadata
        # A sole edge may be an implicit fallthrough. The native vectors expose its
        # destination and profile words. Ordered two-way edges retain their roles.
        assert predicted.layout == actual.layout, hex(address)
        assert predicted.anchors == actual.anchors and predicted.profile_quality == actual.profile_quality
        assert (predicted.count, predicted.translatable, predicted.state, predicted.excluded) == (
            actual.count, actual.translatable, actual.state, actual.excluded)
        counts.update(functions=1, changed_layouts=source.layout != actual.layout, blocks=len(actual.blocks),
                      removed_blocks=len(source.blocks)-len(actual.blocks))
        old = {b.label: b for b in source.blocks}
        empty_skipped = sum(not b.code for b in actual.blocks) if not source.has_optimizable_cfg else 0
        counts['empty_blocks_in_ineligible_functions'] += empty_skipped
        for result, native in zip(predicted.blocks, actual.blocks, strict=True):
            assert (result.label, result.count, result.code) == (native.label, native.count, native.code), (hex(address), native.label)
            assert metadata[result.label] == actual_meta[native.label]
            assert [(e.target, e.samples, e.misses) for e in result.successors] == [
                (e.target, e.samples, e.misses) for e in native.successors], (hex(address), native.label)
            original = old[result.label]
            removed = len(original.code) - len(native.code)
            counts.update(instructions=len(native.code), edges=len(native.successors), changed_bodies=original.code != native.code,
                          removed_instructions_in_surviving_blocks=removed)
            if not source.has_optimizable_cfg:
                counts['removed_instructions_in_ineligible_functions'] += removed
    return dict(counts), predictions


def digest(snapshot):
    value = hashlib.sha256()
    value.update(json.dumps(snapshot['forms'], separators=(',', ':')).encode())
    for address, row in snapshot['functions'].items():
        value.update(struct.pack('<Q', int(address)))
        value.update(json.dumps(row, separators=(',', ':')).encode())
    return value.hexdigest()


def verify_stages(read, preserve_nops):
    first = read('before_nops')
    hashes = dict(before_nops=digest(first))
    source = decoded(first, preserve_nops)
    del first
    skipped = sorted(r for r, (fn, _, _) in source.items() if not fn.has_optimizable_cfg)
    nops = read('after_nops')
    hashes['after_nops'] = digest(nops)
    after = decoded(nops, preserve_nops)
    del nops
    nop_counts, cleaned = compare(source, after, normalize=False)
    retained_nops = sorted(r for r, (fn, _, _) in after.items()
                           if any(i.opcode in X86_NOPS for block in fn.blocks for i in block.code))
    del source, after
    cfg = read('before_normalization')
    assert digest(cfg) == hashes['after_nops']
    del cfg
    last = read('after_normalization')
    hashes['after_normalization'] = digest(last)
    cfg_counts, _ = compare(cleaned, decoded(last, preserve_nops), normalize=True)
    return dict(remove_nops=nop_counts, normalize_cfg=cfg_counts, snapshot_sha256=hashes,
                functions_with_retained_nops=retained_nops, cfg_ineligible=skipped)


def compare_compiler(machine, image):
    sites = json.loads((EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    nop, = (int(k) for k, s in sites.items() if s['name'] == 'RemoveNops')
    cfg = min(int(k) for k, s in sites.items() if s['name'] == 'NormalizeCFG')
    nop_end, cfg_end = (sites[str(k)]['return_rva'] for k in (nop, cfg))
    spans = dict(before_nops=(DISPATCH_START, nop), after_nops=(nop, nop_end),
                 before_normalization=(nop_end, cfg), after_normalization=(cfg, cfg_end))
    capture = EarlyBlocks(machine, image)

    def read(stage):
        machine.run(*spans[stage])
        return capture.snapshot()

    return verify_stages(read, capture.preserve_nops)


def replay(image, module, raw, section, profile, decoded_program, previous, loaded):
    machine = ModuleCompiler(image, module, raw, loaded)
    replay_compiler(machine, image, module, section, profile, decoded_program, previous, loaded)
    return compare_compiler(machine, image)


def receipt(prior, runs):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, result=runs[0],
                scope=['The reconstruction starts with the decoded functions before NOP removal. Logical edges, '
                       'block symbols, counts and flags come from the original compiler.',
                       'Both passes are compared for every selected function, including owned and physical block '
                       'order, every retained opcode, MC flags and prime operands, both edge profile words, '
                       'and the source offset, symbol and flags of each surviving block.'])


def audit_zlib(dll, module_path):
    z = zlib_compiler
    image, module, raw, section, decoded_program = z.program_inputs(dll, module_path)
    workload, branches, intervals = z.measure_workload(raw, z.PROFILE_BASES[0])
    wire = write_file_hash_profile(z.MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    prior = json.loads((EVIDENCE / 'zlib-compilation.json').read_bytes())
    assert prior['measured_workload'] == workload and prior['profile_sha256'] == z.sha(wire)
    runs = []
    for base in BASES:
        machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, decoded_program, base)
        runs.append(compare_compiler(machine, image))
        del machine
        gc.collect()
    assert runs[0] == runs[1]
    return dict(module=z.MODULE, module_sha256=z.MODULE_SHA256, measured_profile_sha256=z.sha(wire), result=runs[0])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--zlib', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    _, prior, runs = measure(args.dll, module, args.tables, args.members, replay)
    output = receipt(prior, runs)
    library = args.zlib or args.dll.resolve().parent.parent / zlib_compiler.MODULE_SHA256[:16] / zlib_compiler.MODULE
    output['zlib'] = audit_zlib(args.dll, library)
    args.out.write_text(json.dumps(output, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
