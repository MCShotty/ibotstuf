"""Reproduce every default block-alignment choice on the matched Mono module with LLVM instruction sizes."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.alignment import AlignmentBlock, AlignmentOptions, select_block_alignments
from ibot.reference.x86_shortening import prime_operand_count
from ibot.tools.audit_intel_block_alignment_selection import OPTION_SITES
from ibot.tools.audit_intel_leaf_decode_windows import FRAME
from ibot.tools.audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from ibot.tools.audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector, measure, replay_compiler
from ibot.tools.audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from ibot.tools.audit_package_mono_optimization_passes import ModuleCompiler
from ibot.tools.llvm19_mc import build_encoder


def placement_inputs(p, image, functions, options):
    offsets = tuple(v for v, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, OPCODE_COUNT * 4)))
    names = {}
    rows_by_function, candidates, labels = {}, {}, {}
    for rva, fn in functions.items():
        count, quality = p.get(fn + 0x1a8, 'Qf')
        cfg, = p.get(fn + 0xf8, 'B')
        layout = block_vector(p, fn + 0x410)
        rows, model = [], []
        previous = None
        for index, block in enumerate(layout):
            assert block not in labels
            labels[block] = rva, index
            first, last = p.get(block, '2Q')
            n, rem = divmod(last - first, 32)
            assert n >= 0 and rem == 0
            incoming = None
            if previous is not None:
                successors = block_vector(p, previous + 0x28)
                if block in successors:
                    edges, size = p.get(previous + 0x38, 'QI')
                    ordinal = successors.index(block)
                    assert ordinal < size
                    incoming, = p.get(edges + 16*ordinal, 'Q')
            alignment, budget, frequency = p.get(block + 0x90, '2IQ')
            rows.append((frequency, n, incoming, alignment, budget))
            model.append(AlignmentBlock(frequency, (0,) if n else (), incoming))
            previous = block
        rows_by_function[rva] = (count, quality, cfg, rows)
        # The original default minimum size is zero. Only the frequency and preceding
        # edge tests can eliminate a nonempty block before the encoder is consulted.
        assert options.min_size == 0
        admitted = select_block_alignments(model, count, quality, bool(cfg), options)
        for index, choice in enumerate(admitted):
            if choice is None:
                continue
            first, last = p.get(layout[index], '2Q')
            code = []
            for opcode, flags, _, operands, n, capacity in struct.iter_unpack('<IIQQII', p.vm.mem_read(first, last-first)):
                assert opcode < len(offsets) and n <= capacity
                if opcode not in names:
                    names[opcode] = image.get_string_at_rva(OPCODE_TEXT + offsets[opcode]).decode('ascii')
                data = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(operands, n * 16))) if n else ()
                k = prime_operand_count(data)
                prime = tuple((kind, 0 if kind == 5 else value) for kind, value in data[:k])
                nop_length = next((value & 0xffffffff for kind, value in data[k+1:]
                                   if kind == 2 and value >> 56 == 8), None)
                code.append((names[opcode], flags, prime, nop_length))
            candidates[rva, index] = code
    return rows_by_function, candidates, labels


def instruction_sizes(encoder, candidates):
    forms = sorted({(name, flags, operands) for code in candidates.values() for name, flags, operands, _ in code})
    records = []
    for name, flags, operands in forms:
        fields = [name, str(len(operands)), str(flags)]
        for kind, value in operands:
            fields.extend(({1: 'r', 2: 'i', 5: 's'}[kind], str(value)))
        records.append(' '.join(fields))
    proc = subprocess.run([encoder, '--measure'], input='\n'.join(records), text=True, capture_output=True, check=True)
    measured = dict(zip(forms, map(int, proc.stdout.splitlines()), strict=True))
    sizes = {}
    for key, code in candidates.items():
        values = []
        for name, flags, primary, nop_length in code:
            length = measured[name, flags, primary]
            values.append(nop_length if length and nop_length is not None else length)
        sizes[key] = values
    return sizes, len(forms)


def compare_choices(inputs, candidates, measured, after, encoder, options):
    assert candidates.keys() == measured.keys()
    lengths, form_count = instruction_sizes(encoder, candidates)
    for key, values in lengths.items():
        assert [size for size in values if size] == measured[key]
    selected, counts = [], Counter()
    digest = hashlib.sha256()
    profile_digest = hashlib.sha256()
    for rva, (function_count, quality, cfg, rows) in inputs.items():
        profile_digest.update(struct.pack('<IQf?I', rva, function_count, quality, bool(cfg), len(rows)))
        model = [AlignmentBlock(freq, lengths.get((rva, i), (0,) if n else ()), prev)
                 for i, (freq, n, prev, _, _) in enumerate(rows)]
        choose = select_block_alignments(model, function_count, quality, bool(cfg), options)
        for i, (row, choice, output) in enumerate(zip(rows, choose, after[rva], strict=True)):
            freq, n, incoming, boundary, limit = row
            profile_digest.update(struct.pack('<QI?QII', freq, n, incoming is not None, incoming or 0, boundary, limit))
            final = choice or tuple(row[-2:])
            assert final == tuple(output)
            counts[final] += 1
            digest.update(struct.pack('<4I', rva, i, *final))
            if choice:
                assert (rva, i) in candidates
                selected.append((rva, i, freq, incoming, n, sum(lengths[rva, i]), *choice))
    return dict(functions=len(inputs), blocks=sum(counts.values()), selected=len(selected),
                selected_functions=len({r[0] for r in selected}), distinct_encoded_forms=form_count,
                selected_instruction_count=sum(map(len, lengths.values())), selected_bytes=sum(map(sum, lengths.values())),
                boundary_budget_counts=sorted((a, b, n) for (a, b), n in counts.items()),
                input_profile_and_prior_alignment_sha256=profile_digest.hexdigest(), alignment_sha256=digest.hexdigest(),
                selected_block_fields=['function_rva', 'layout_index', 'block_count', 'preceding_edge_count',
                                       'instructions', 'encoded_size', 'alignment', 'padding_budget'],
                selected_blocks=selected)


def placed(image, module, raw, section, profile, decoded, previous, loaded, encoder):
    sites = json.loads((EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(k) for k, v in sites.items() if v['name'] == 'AlignerPass')
    p = ModuleCompiler(image, module, raw, loaded)
    replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    p.run(DISPATCH_START, site)
    context, = p.get(FRAME + 0x820, 'Q')
    assert p.vm.reg_read(x.UC_X86_REG_R8) == context
    funcs = binary_functions(p, context)
    options = AlignmentOptions(*(p.get(p.base + at, 'I')[0] for _, at, _, _ in OPTION_SITES))
    assert options == AlignmentOptions()
    inputs, candidates, labels = placement_inputs(p, image, funcs, options)
    measured = {}

    def observe(vm, pc, size, at):
        key = labels[vm.reg_read(x.UC_X86_REG_R14)]
        if at == 0x3985b5:
            assert key not in measured
            measured[key] = []
        elif at == 0x3986b6:
            measured[key].append(vm.reg_read(x.UC_X86_REG_RDI))
        else:
            assert sum(measured[key]) == vm.reg_read(x.UC_X86_REG_RSI)

    hooks = p.watch((0x3985b5, 0x3986b6, 0x3986c6), observe)
    p.vm.ctl_flush_tb()
    p.run(site, sites[str(site)]['return_rva'])
    for hook in hooks:
        p.vm.hook_del(hook)
    after = {rva: [p.get(b + 0x90, '2I') for b in block_vector(p, fn + 0x410)] for rva, fn in funcs.items()}
    return compare_choices(inputs, candidates, measured, after, encoder, options)


def compare(prior, runs, version):
    assert len(runs) == 2 and runs[0] == runs[1] and version == '19.1.7'
    passes = json.loads((EVIDENCE / 'package-mono-optimization-passes.json').read_bytes())['result']['passes']
    assert list(map(list, runs[0]['boundary_budget_counts'])) == passes[-1]['layout_fields']['block_alignments']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version, result=runs[0],
                scope=['The inputs are the original physical block order, block and edge counts, function quality, '
                       'decoded instructions and prior alignments immediately before the default alignment pass.',
                       'The reconstruction determines the candidate set on every block and measures candidate instructions '
                       'with upstream LLVM. The comparison covers every final boundary and padding budget.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        _, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *args: placed(*args, encoder))
    args.out.write_text(json.dumps(compare(prior, runs, version), indent=2, allow_nan=False)+'\n')


if __name__ == '__main__':
    main()
