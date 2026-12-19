"""Rebuild and execute the independently profiled zlib image from Intel's pre-writer instructions."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.x86_relaxation import x86_nop_padding
from . import audit_package_mono_function_order as hfsort
from . import audit_package_mono_image_writer as writer
from . import audit_package_mono_symbolic_writer as symbolic
from .audit_intel_zlib_compilation import initialize_compiler, program_inputs, sha
from .audit_package_mono_block_alignment import compare_alignment_pass
from .audit_package_mono_module_discovery import BASES, EVIDENCE, REFERENCE_SHA256
from .llvm19_mc import build_encoder, unlinked_encodings
from .mono_decoded_order_inputs import capture_inputs
from .mono_symbolic_image import rebuild
from .mono_writer_operands import read_program
from .zlib_workload import MODULE, MODULE_SHA256, PROFILE_BASES, check_translated_exports, measure_workload


def final_fragment(blocks, forms, built, encoder, records, table_start):
    _, decisions, positions, _, _, _, body, _ = built
    owner, index = next(reversed(positions))
    last = blocks[owner][index]
    instructions = []
    for ordinal, form_id in enumerate(last.instructions):
        form = forms[form_id]
        final = decisions.get((owner, index, ordinal), (form.name, form.name))[1]
        instructions.append((final, form.flags, form.operands))
    code_end = positions[owner, index] + sum(len(code) for code, _ in unlinked_encodings(encoder, instructions))
    gap = -code_end % 8
    assert table_start == code_end + gap and body[code_end:table_start] == x86_nop_padding(gap, 2, 0)
    record, = (r for r in records if r[0] == owner)
    assert last.fragment == 1 and record[6] == table_start
    return dict(last_function_rva=owner, last_block=index, instruction_end=code_end,
                cold_extent_end=record[6], first_table=table_start, padding=body[code_end:table_start].hex())


COLD_WRITER = (writer.DISPATCH_RETURN, writer.WRITER_RETURN)


def compare_native_writer(p, funcs, order, section, built, *, bounds=COLD_WRITER, static_bt=False, code_start=0):
    capacity = (code_start + section.Misc_VirtualSize + 4095) & -4096
    p.vm.mem_map(p.output, capacity, UC_PROT_READ | UC_PROT_WRITE)
    entry, end = bounds
    p.run(entry, symbolic.RELAXATION)
    provisional = symbolic.initial_descriptors(p, funcs)
    p.run(symbolic.RELAXATION, end)
    positions, native_forms = symbolic.native_blocks(p, funcs)
    meta = p.output_metadata
    lo, hi = writer.vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi - lo))
    layout, _ = writer.relocation_rows(p, meta, 0xf0)
    external, _ = writer.relocation_rows(p, meta, 0xd8)
    if static_bt:
        assert p.call(writer.APPLY_RELOCATIONS, meta, p.output - p.loaded, 0) & 0xff == 1
        linked = bytes(p.vm.mem_read(lo, hi - lo))
    else:
        linked = writer.relocate(p, meta, body, layout, external)
    output, checksum = symbolic.comparison(built, provisional, positions, native_forms, layout, external, body, linked)
    records = writer.function_records(p, meta, len(body), {r: i for i, r in enumerate(order)}, code_start=code_start)
    if padding := records['region_bytes'].get('unwind_alignment_padding'):
        output['unwind_alignment_padding'] = padding
    return output, checksum, records['rows']


def compare_writer(image, module, raw, section, wire, decoded, loaded, encoder, previous):
    p, discovery, before = initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    assert before['compiler']['dispatch_input'] == previous['dispatch_input']
    context, = p.get(writer.FRAME+0x820, 'Q')
    funcs = writer.binary_functions(p, context)
    order_site, order_end = hfsort.pass_site()
    p.run(writer.DISPATCH_START, order_site)
    source = capture_inputs(p, image)
    ordering = hfsort.compare_trace(hfsort.capture(p, order_site, order_end), previous['final_order'], source, encoder)
    order = ordering['writer_order']

    sites = json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites']
    align_site, = (int(s) for s, v in sites.items() if v['name'] == 'AlignerPass')
    align_end = sites[str(align_site)]['return_rva']
    p.run(order_end, align_site)
    align = compare_alignment_pass(p, image, align_site, align_end, encoder)
    requests = {(rva, i): (boundary, budget) for rva, i, *_, boundary, budget in align['selected_blocks']}

    p.run(align_end, writer.DISPATCH_RETURN)
    blocks, forms, origin = read_program(p, image, module, context, funcs, requests)
    built = rebuild(module, discovery['compiler'], blocks, order, forms, encoder, loaded, p.output-loaded)

    # The model has finished before Intel sizes a branch or writes a destination address.
    output, checksum, records = compare_native_writer(p, funcs, order, section, built)
    assert output['unlinked_sha256'] == previous['unlinked_sha256'] and checksum == previous['linked_sha256']

    table_start, = writer.bound_table_symbols(p, funcs).values()
    fragment = final_fragment(blocks, forms, built, encoder, records, table_start[1])
    execution = check_translated_exports(raw, loaded, built[-1], p.output-loaded, records)
    assert execution == previous['execution']
    return dict(function_order=ordering, alignment=align, symbolic_inputs_sha256=symbolic.input_digest(blocks, forms),
                source_symbols=origin, writer=output, linked_sha256=checksum, final_fragment=fragment, execution=execution)


def audit(dll, module_path):
    image, module, raw, section, decoded = program_inputs(dll, module_path)
    prior = json.loads((EVIDENCE/'zlib-compilation.json').read_bytes())
    workload, branches, ranges = measure_workload(raw, PROFILE_BASES[0])
    wire = write_file_hash_profile(MODULE, hashlib.sha512(raw).digest(), branches, ranges)
    assert workload == prior['measured_workload'] and sha(wire) == prior['profile_sha256']
    runs = []
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        assert version == '19.1.7'
        for base in BASES:
            runs.append(compare_writer(image, module, raw, section, wire, decoded, base, encoder, prior['result']))
            gc.collect()
    assert len(runs) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_SHA256, measured_profile_sha256=sha(wire),
                load_addresses=BASES, llvm_version=version, result=runs[0],
                scope=['The original compiler supplies the decoded graph, profile and fragments at function ordering '
                       'and the symbolic instructions present before its writer. The portable model computes '
                       'the function order, block alignment, branch widths, code, table, unwind data and fixup records.',
                       'The independent native runs compare all provisional and final block positions, branch choices, '
                       'ordered fixups and full linked and unlinked buffers. The reconstructed functions are then '
                       'executed directly and compared with the source exports and host zlib.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_SHA256[:16]/MODULE
    args.out.write_text(json.dumps(audit(args.dll, module), indent=2, allow_nan=False)+'\n')


if __name__ == '__main__':
    main()
