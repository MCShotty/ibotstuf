"""Compare predicted branch relaxation, fixup rows and linked bytes with Intel's whole Mono writer."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from .audit_intel_branch_layout import JCC, JMP, START as RELAXATION
from .audit_intel_function_data import FunctionDataProbe
from .audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector, measure, replay_compiler
from .audit_package_mono_image_writer import (
    WRITER_RETURN, initialize_handler_cache, relocate, relocation_rows, vector_bounds,
)
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import DISPATCH_RETURN, FRAME, ModuleCompiler
from .audit_package_mono_portable_image import alignment_requests
from .llvm19_mc import build_encoder
from .mono_finalized_image import sha256
from .mono_symbolic_image import rebuild
from .mono_writer_operands import read_program


BRANCH_OPCODES = dict(zip((*JCC, *JMP), ('JCC_1', 'JCC_4', 'JMP_1', 'JMP_4'), strict=True))


def initial_descriptors(p, functions):
    block_ids = {b: (rva, i) for rva, fn in functions.items() for i, b in enumerate(block_vector(p, fn+0x410))}
    frame = p.vm.reg_read(x.UC_X86_REG_RBP)
    tree, = p.get(frame + 0x298, 'Q')
    head, count = p.get(tree, '2Q')
    metadata = FunctionDataProbe.read_tree(p, head)
    assert len(metadata) == count
    controller, = p.get(frame + 0x3e0, 'Q')
    lo, hi = vector_bounds(p, controller + 0x228, 8)
    result = {}
    for i, (block,) in enumerate(struct.iter_unpack('<Q', p.vm.mem_read(lo, hi-lo))):
        if block in block_ids:
            meta = metadata[block]
            boundary, padding = p.get(meta+4, '2I')
            size, start = p.get(meta+0x10, '2Q')
            assert p.get(meta+0x30, 'Q') == (i,)
            result[block_ids[block]] = (boundary, padding, size, start)
    assert len(result) == len(block_ids)
    return result


def native_blocks(p, functions):
    positions, forms = {}, {}
    for rva, function in functions.items():
        for index, block in enumerate(block_vector(p, function + 0x410)):
            symbol, = p.get(block + 0x70, 'Q')
            placed, = p.get(symbol + 0x18, 'Q')
            positions[rva, index] = placed - p.output
            first, last = p.get(block, '2Q')
            data = p.vm.mem_read(first, last-first) if last > first else b''
            for ordinal, (opcode,) in enumerate(struct.iter_unpack('<I28x', data)):
                if opcode in BRANCH_OPCODES:
                    forms[rva, index, ordinal] = BRANCH_OPCODES[opcode]
    return positions, forms


def input_digest(blocks, forms):
    digest = hashlib.sha256()
    shapes = [hashlib.sha256(json.dumps(f, separators=(',', ':')).encode()).digest() for f in forms]
    for rva in sorted(blocks):
        digest.update(struct.pack('<2I', rva, len(blocks[rva])))
        for block in blocks[rva]:
            digest.update(struct.pack('<5I', *block[:4], len(block.instructions)))
            for index in block.instructions:
                digest.update(shapes[index])
    return digest.hexdigest()


def comparison(built, expected_initial, expected_positions, final_forms, native_layout, native_external, raw, original_linked):
    result, decisions, positions, initial, layout, external, payload, linked = built
    if expected_initial is not None:
        assert list(initial.items()) == list(expected_initial.items())
    assert positions == expected_positions and {key: end for key, (_, end) in decisions.items()} == final_forms
    assert layout == native_layout and external == native_external
    assert payload == raw and linked == original_linked
    result = dict(result)
    result['initial_descriptors_sha256'] = sha256(b''.join(struct.pack('<6I', *key, *row) for key, row in initial.items()))
    result['initial_aligned_blocks'] = sum(boundary > 1 for boundary, _, _, _ in initial.values())
    result['layout_relocations'] = len(layout)
    result['source_relocations'] = len(external)
    result['layout_relocations_sha256'] = sha256(b''.join(struct.pack('<6IQ', *row) for row in layout))
    result['source_relocations_sha256'] = sha256(b''.join(struct.pack('<6IQ', *row) for row in external))
    return result, sha256(linked)


def placed(image, module, raw, section, profile, decoded, previous, loaded, encoder, order, source):
    p = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(p, image)
    replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    p.run(DISPATCH_START, DISPATCH_RETURN)
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    if loaded == BASES[0]:
        blocks, forms, symbols = read_program(p, image, module, context, functions, alignment_requests())
        source.update(blocks=blocks, forms=forms, symbols=symbols, sha256=input_digest(blocks, forms))
    predicted = rebuild(module, previous['compiler'], source['blocks'], order, source['forms'], encoder, loaded, p.output-loaded)

    # Only the comparison below enters Intel's writer, reads its addresses and applies its emitted relocations.
    p.vm.mem_map(p.output, (section.Misc_VirtualSize + 4095) & -4096, UC_PROT_READ | UC_PROT_WRITE)
    if loaded == BASES[0]:
        p.run(DISPATCH_RETURN, RELAXATION)
        initial = initial_descriptors(p, functions)
        p.run(RELAXATION, WRITER_RETURN)
    else:
        initial = None
        p.run(DISPATCH_RETURN, WRITER_RETURN)
    positions, final_forms = native_blocks(p, functions)
    meta = p.output_metadata
    lo, hi = vector_bounds(p, meta + 0x20, 1)
    original = bytes(p.vm.mem_read(lo, hi-lo))
    native_layout, _ = relocation_rows(p, meta, 0xf0)
    native_external, _ = relocation_rows(p, meta, 0xd8)
    bound = relocate(p, meta, original, native_layout, native_external)
    result, linked = comparison(predicted, initial, positions, final_forms, native_layout, native_external, original, bound)
    return result, linked


def compare(prior, runs, version, source_hash, symbols):
    assert len(runs) == len(BASES) == 2 and runs[0][0] == runs[1][0] and version == '19.1.7'
    result, _ = runs[0]
    writer = json.loads((EVIDENCE / 'package-mono-image-writer.json').read_bytes())
    assert result['unlinked_sha256'] == writer['result']['original_image_sha256']
    assert [r[1] for r in runs] == [r['sha256'] for r in writer['linked_images']]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version,
                symbolic_input_load_address=BASES[0], symbolic_input_sha256=source_hash, source_symbols=symbols,
                initial_descriptor_comparison_load_address=BASES[0], result=result,
                linked_images=[dict(load_address=b, sha256=r[1]) for b, r in zip(BASES, runs, strict=True)],
                scope=['The original compiler supplies the instructions, physical block order, fragments and symbolic '
                       'operands at the return from its last default pass at the first load address. The same '
                       'module-relative instruction stream and symbol identities are used for both placements.',
                       'Using checkpoint 706 alignment requests, checkpoint 707 function ranks, the source PE and LLVM '
                       'encodings, the reconstruction chooses branch widths and creates all relocation rows before '
                       'the original writer runs. Provisional descriptors are compared at the first address. Final '
                       'block positions, branch widths, relocation rows and linked bytes are compared at both.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    order = json.loads((EVIDENCE / 'package-mono-function-order.json').read_bytes())['result']['writer_order']
    source = {}
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        _, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *a: placed(*a, encoder, order, source))
    args.out.write_text(json.dumps(compare(prior, runs, version, source['sha256'], source['symbols']), indent=2)+'\n')


if __name__ == '__main__':
    main()
