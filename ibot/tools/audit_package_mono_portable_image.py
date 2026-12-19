"""Compare the complete rebuilt Mono image with Intel's private writer buffer at two placements."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.windows_unwind import append_fragment_unwind
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_basic_unwind_metadata import BasicUnwindProbe
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector, measure, replay_compiler
from .audit_package_mono_image_writer import WRITER_RETURN, function_records, initialize_handler_cache, relocation_rows, vector_bounds
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import DISPATCH_RETURN, FRAME, ModuleCompiler
from .llvm19_mc import build_encoder
from .mono_finalized_image import FinalBlock, llvm_encodings, reconstruct, source_unwind


def alignment_requests():
    selected = json.loads((EVIDENCE / 'package-mono-block-alignment.json').read_bytes())['result']['selected_blocks']
    return {(rva, index): (boundary, budget) for rva, index, freq, edge, count, size, boundary, budget in selected}


def capture_final(p, image, functions, requests):
    name_offsets = tuple(i for i, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT)))
    names, forms, blocks, positions = {}, {}, {}, {}
    for rva, function in functions.items():
        physical = []
        for index, block in enumerate(block_vector(p, function + 0x410)):
            start, finish = p.get(block, '2Q')
            raw = p.vm.mem_read(start, finish-start) if start < finish else b''
            instructions = []
            for opcode, flags, _, pointer, length, capacity in struct.iter_unpack('<IIQQII', raw):
                assert opcode < OPCODE_COUNT and length <= capacity
                if opcode not in names:
                    names[opcode] = image.get_string_at_rva(OPCODE_TEXT + name_offsets[opcode]).decode('ascii')
                ops = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(pointer, length*16))) if length else ()
                prime = prime_operand_count(ops)
                # This build has no remaining requests for length-specific NOP instructions.
                assert all(kind != 2 or ((value >> 56) & 255) != 8 for kind, value in ops[prime+1:])
                operands = tuple((kind, 0 if kind == 5 else value) for kind, value in ops[:prime])
                form = (names[opcode], flags, operands)
                instructions.append(forms.setdefault(form, len(forms)))
            source_offset, = p.get(block + 0x80, 'I')
            alignment, budget = requests.get((rva, index), (1, 0))
            fragment, = p.get(block + 0xbc, 'I')
            physical.append(FinalBlock(source_offset, fragment, alignment, budget, tuple(instructions)))
            symbol, = p.get(block + 0x70, 'Q')
            value, = p.get(symbol + 0x18, 'Q')
            positions[rva, index] = value - p.output
        blocks[rva] = physical
    return blocks, list(forms), positions


def version_two_controls(image, module, order):
    headers, _ = source_unwind(module, order)
    samples = [(r, h) for r, h in headers.items() if h[0] == 2]
    (source_rva, header), = samples
    probe = BasicUnwindProbe(image)
    cases = []
    for split in (False, True):
        start, origin = 0x80, 0x1800
        cold_span = (start + 0xa20, start + 0xaa0) if split else None
        result = append_fragment_unwind(bytes(origin), {source_rva: ((start, start + 0x60), cold_span)},
                                       {source_rva: header}, {})
        hot, cold, refs = probe.emit(gs=False, registered=False, split=split, mode=True, slots=header[2],
                                     placement=(BASES[0], start, origin), plain_header=header)
        assert result.payload[origin:] == bytes.fromhex(cold + hot) and result.word_offsets == refs
        cases.append(dict(split=split, appended_bytes=len(result.payload)-origin, address_words=len(refs)))
    return dict(source_rva=source_rva, unwind_slots=header[2], cases=cases)


def check_image(module, discovery, order, encoder, blocks, forms, expected_positions, original, records, layout, external):
    encodings = llvm_encodings(encoder, forms)
    final, offsets, bounds, staged, result = reconstruct(module, blocks, order, encodings, discovery)
    assert final.payload == original and offsets == expected_positions
    assert [r[0] for r in records] == order
    for record, unwind in zip(records, final.metadata_ranges, strict=True):
        hot, cold = bounds[record[0]]
        assert tuple(record[3:5]) == hot and tuple(record[5:7]) == (cold or (0, 0))
        assert tuple(record[11:]) == unwind
    assert staged.relocations == tuple(row for row in layout if row[0] == 5)
    for handler, stub, pointer in result['handler_slots']:
        assert (1, 1, 1, pointer, stub, stub + 2, 4) in layout
        assert (0, 0, 1, handler, pointer, pointer, 0) in external
    result['llvm_forms'] = len(forms)
    result['llvm_opcodes'] = len({name for name, flags, operands in forms})
    return result


def placed(image, module, raw, section, profile, decoded, previous, loaded, encoder, order):
    p = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(p, image)
    replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    p.run(DISPATCH_START, DISPATCH_RETURN)
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    requests = alignment_requests()
    for rva, fn in functions.items():
        for index, block in enumerate(block_vector(p, fn + 0x410)):
            assert p.get(block + 0x90, '2I') == requests.get((rva, index), (1, 0))
    p.vm.mem_map(p.output, (section.Misc_VirtualSize + 4095) & -4096, UC_PROT_READ | UC_PROT_WRITE)
    p.run(DISPATCH_RETURN, WRITER_RETURN)
    blocks, forms, positions = capture_final(p, image, functions, requests)
    meta = p.output_metadata
    lo, hi = vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi-lo))
    ranks = {rva: rank for rank, rva in enumerate(order)}
    records = function_records(p, meta, len(body), ranks)['rows']
    layout, _ = relocation_rows(p, meta, 0xf0)
    external, _ = relocation_rows(p, meta, 0xd8)
    result = check_image(module, previous['compiler'], order, encoder, blocks, forms, positions, body, records, layout, external)
    return result, version_two_controls(image, module, order)


def compare(prior, runs, version):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1] and version == '19.1.7'
    result, controls = runs[0]
    previous = json.loads((EVIDENCE / 'package-mono-image-writer.json').read_bytes())['result']
    assert result['image_sha256'] == previous['original_image_sha256'] and result['image_bytes'] == previous['original_image_bytes']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version,
                result=result, version_two_controls=controls, scope=[
                    'Inputs are finalized decoded instructions including Intel-selected branch widths, block order and '
                    'fragments, checkpoint 706 alignment requests, checkpoint 707 function order and retained source PE table descriptors.',
                    'LLVM encodes each instruction into an unlinked byte stream. The reconstruction places all blocks, '
                    'resolves switch destinations from source RVAs, builds the handler stubs and appends the source unwind data.',
                    'Native label values, function spans and writer bytes are used only for comparison. The image is compared '
                    'before relocations. Ordinary instruction relocation rows are outside this comparison.'])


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
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        _, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *a: placed(*a, encoder, order))
    args.out.write_text(json.dumps(compare(prior, runs, version), indent=2)+'\n')


if __name__ == '__main__':
    main()
