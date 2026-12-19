"""Compare physical stack references, the scalar score gate and complete compiled code with Intel's DLL."""

import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from . import audit_intel_scalar_pe_dependency as scalar
from . import audit_intel_zlib_compilation as z
from .audit_intel_false_dep_admission import EMPTY_KEY, OPTIONS
from .audit_intel_x86_shortening import BUILDER, INST, METHODS, OPCODE_COUNT, ShorteningProbe
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder, memory_operand_indices


def compare_memory_operands(image, tool):
    upstream = memory_operand_indices(tool)
    native = ShorteningProbe(image)
    registers = ((x.UC_X86_REG_RCX, BUILDER), (x.UC_X86_REG_RDX, INST))
    counts, digest = Counter(), hashlib.sha256()
    for opcode in range(OPCODE_COUNT):
        name = native.opcode_name(opcode)
        native.put(INST, 'I', opcode)
        result = native.call(METHODS['memory_operand'][2], registers)
        index = -1 if result == 0xffffffff else result
        assert index == upstream.get(name, -1), (name, index)
        counts[index] += 1
        digest.update(struct.pack('<i', index))
    assert sum(n for i, n in counts.items() if i >= 0) == len(upstream)
    return dict(opcodes=OPCODE_COUNT, explicit_addresses=len(upstream), index_counts=sorted(counts.items()),
                sha256=digest.hexdigest())


def stack_slots(machine, analysis):
    head, count = machine.get(analysis+0x30, '2Q')

    def walk(node):
        if node != head:
            left, _, right = machine.get(node, '3Q')
            yield from walk(left)
            yield machine.get(node+0x1c, '2i')
            yield from walk(right)

    root, = machine.get(head+8, 'Q')
    slots = list(walk(root))
    assert len(slots) == count
    return slots


def observe_stack(machine):
    output = dict(collections=[], gates=[])
    positions = {}
    analysis = None
    rejected = []

    def observe(vm, pc, size, site):
        nonlocal analysis
        if site == 0x36CB94:
            assert analysis is None
            analysis = vm.reg_read(x.UC_X86_REG_RCX)
            context, = machine.get(FRAME+0x820, 'Q')
            for rva, fn in binary_functions(machine, context).items():
                for block_index, block in enumerate(block_vector(machine, fn+0x3e0)):
                    start, end = machine.get(block, '2Q')
                    positions.update((row, (rva, block_index, i)) for i, row in enumerate(range(start, end, 32)))
        elif site == 0x36F316:
            rejected.append(positions[vm.reg_read(x.UC_X86_REG_RDI)])
        elif site == 0x36CB99:
            table, count, deleted, capacity = machine.get(analysis+0x18, 'Q3I')
            assert deleted == 0 and count <= capacity
            refs = []
            for i in range(capacity):
                ptr = table + 40*i
                row, store, offset, width = machine.get(ptr, 'QIiI')
                if row == EMPTY_KEY:
                    continue
                immediate, = machine.get(ptr+0x18, 'I')
                value, = machine.get(ptr+0x20, 'q' if immediate else 'H')
                refs.append(dict(position=positions[row], offset=offset, width=width, store=bool(store),
                                 immediate=bool(immediate), value=value))
            assert len(refs) == count
            output['collections'].append(dict(accepted=bool(vm.reg_read(x.UC_X86_REG_AL)), slots=stack_slots(machine, analysis),
                                              references=sorted(refs, key=lambda r: r['position']), rejected=rejected.copy()))
            rejected.clear()
            analysis = None
        elif site == 0x36D08B:
            state = vm.reg_read(x.UC_X86_REG_RDI)
            baseline, = machine.get(state+0xa0, 'I')
            trial, = machine.get(state+0x148, 'I')
            option, = machine.get(machine.base+OPTIONS['min_chain_reduction'].value, 'I')
            bound = vm.reg_read(x.UC_X86_REG_EAX)
            assert bound == ((baseline * (100-option)) & 0xffffffff)
            output['gates'].append(dict(option=option, baseline=baseline, trial=trial, bound=bound, installed=False))
        else:
            assert site == 0x36D0C7 and not output['gates'][-1]['installed']
            output['gates'][-1]['installed'] = True

    machine.watch((0x36CB94, 0x36F316, 0x36CB99, 0x36D08B, 0x36D0C7), observe)
    return dict(native_stack=output)


def compare_decision(run, kernel, variant, backedges):
    decisions = run['compiler']['decisions']
    assert decisions['inlined_sites'] == 0
    loops = decisions['false_dependency']
    assert loops['natural_loops'] == 1
    observed, scores, edits = run['native_stack'], run['native_evaluations'], run['native_edits']
    if backedges == 9_999:
        assert loops['admitted_loops'] == [] and not any(observed.values()) and not scores and not edits
        return
    region, = loops['admitted_loops']
    assert (region['rva'], region['blocks'], region['backedges']) == (kernel, 1, 10_000)
    prediction = region['scalar']
    collection, = observed['collections']
    assert collection['slots'] == prediction['stack_slots'] == [(8, 4)]
    block, = {ref['position'][1] for ref in collection['references']}
    for expected, native in zip(prediction['stack_references'], collection['references'], strict=True):
        owner, ordinal, i = native['position']
        assert (owner, ordinal) == (kernel, block)
        assert expected == dict(row=i, **{k: v for k, v in native.items() if k != 'position'})
    if variant == 'read_modify_write':
        assert not collection['accepted'] and prediction['stack_analysis'] == 'rejected'
        position, = collection['rejected']
        assert position == (kernel, block, prediction['row']) and prediction['opcode'] == 'OR32mi8'
        assert not observed['gates'] and not scores and not edits
        return
    assert collection['accepted'] and not collection['rejected']
    assert prediction['carried_resources'] == scores[0]['resources']
    trial, = prediction['trials']
    paths = (prediction['baseline_path'], trial['path'])
    for path, native in zip(paths, scores, strict=True):
        assert native['resources'] == prediction['carried_resources'] and native['registers'] == prediction['carried_registers']
        assert all((owner, ordinal) == (kernel, block) for owner, ordinal, _ in native['path'])
        assert path == [i for _, _, i in native['path']]
    expected_scores = (4, 4) if variant == 'feedback' else (2, 0)
    assert tuple(map(len, paths)) == expected_scores
    assert ((1, 8) in prediction['carried_resources']) == (variant == 'feedback')
    assert trial['installed'] and trial['restore_before'] == 1 and edits == {'lane_restore': 1, 'merge_operand': 1}
    gate, = observed['gates']
    assert gate == dict(option=15, baseline=expected_scores[0], trial=expected_scores[1],
                        bound=85*expected_scores[0], installed=True)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    cases = {}
    with TemporaryDirectory() as directory:
        root = Path(directory)
        tool = build_encoder(root)
        indices = compare_memory_operands(image, tool)
        for variant in ('invariant', 'feedback', 'read_modify_write'):
            module, raw, section, exports = scalar.compile_fixture(root, cc, False, False, stack_source=variant)
            text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            decoded = independent_decode(text, section.VirtualAddress)
            controls = {}
            for backedges in (9_999, 10_000):
                wire, trace = scalar.measure_profile(module, raw, section, exports, backedges)
                runs = []
                for loaded in z.BASES:
                    with TemporaryDirectory(dir=root) as folder:
                        run = scalar.compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool,
                                                     Path(folder), double=False, invariant=False, stack_source=variant,
                                                     inspect=observe_stack)
                        compare_decision(run, exports['kernel'], variant, backedges)
                        runs.append(run)
                    gc.collect()
                assert runs[0] == runs[1]
                controls[backedges] = dict(trace=trace, **runs[0])
            assert controls[9_999]['hardware']['state_sha256'] == controls[10_000]['hardware']['state_sha256']
            same = controls[9_999]['compiler']['linked_sha256'] == controls[10_000]['compiler']['linked_sha256']
            assert same == (variant == 'read_modify_write')
            cases[variant] = dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls)
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=z.BASES, llvm_memory_operands=indices, cases=cases)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
