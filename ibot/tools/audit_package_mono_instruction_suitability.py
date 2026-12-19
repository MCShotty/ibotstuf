"""Query Intel's branch-conversion instruction worker on the shipped Mono compiler graph."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.decoded_mispredict import instruction_rejection, prime
from ibot.reference.inline_module import is_tail_call
from .audit_intel_mispredict_instruction_suitability import InstructionWorker
from .audit_intel_zlib_instruction_regions import pass_range
from .audit_package_mono_compiler_intake import DISPATCH_START
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_module_discovery import BASES, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_pe_dispatch import prepare_profiled_module
from .decoded_dispatch_pipeline import branch_conversion_tables
from .decoded_region_observation import snapshot_with_tail_sites
from .llvm19_mc import build_encoder
from .mono_profile_pass import compare_profiled_pass
from .pe_profile_dispatch import build_graph, predict


# Immediately after the per-function constructor, RCX is the manager passed to enumeration.
ENUMERATE_CALL = 0x369EFD


def verdict_record(owner, ordinal, index, opcode, tail, reason):
    return (struct.pack('<IIIB', owner, ordinal, index, tail) + opcode.encode('ascii') + b'\0'
            + (reason or 'accepted').encode('ascii') + b'\0')


def source_verdicts(functions, tool):
    roots, _, descriptors, _, _, flags, memory = branch_conversion_tables(tool)
    digest, counts, by_owner = hashlib.sha256(), Counter(), {}
    for owner, fn in sorted(functions.items()):
        if not fn.has_optimizable_cfg:
            continue
        local = hashlib.sha256()
        for ordinal, block in enumerate(fn.blocks):
            for index, row in enumerate(block.code):
                name = row.opcode
                tail = is_tail_call(row)
                reason = instruction_rejection(row, roots, descriptors[name], flags[name], memory.get(name),
                                               tail_call=tail)
                record = verdict_record(owner, ordinal, index, name, tail, reason)
                digest.update(record)
                local.update(record)
                counts[reason or 'accepted'] += 1
        by_owner[str(owner)] = local.hexdigest()
    return dict(counts=dict(sorted(counts.items())), verdicts_sha256=digest.hexdigest(), function_verdicts=by_owner)


def from_pe(module_path, tables, members, kit, tool, directory):
    module, _, scanned, layout, _ = prepare_profiled_module(module_path, tables, members, kit, tool, directory)
    results = []
    for loaded in BASES:
        source = build_graph(module, scanned, layout, loaded)
        predict(source, tool, observe_conversion_input=lambda f: results.append(source_verdicts(f, tool)))
        gc.collect()
    assert len(results) == 2 and results[0] == results[1]
    return results[0]


def compare_pass(machine, image, tool):
    machine.reuse_heap_blocks = True
    start, _ = pass_range()
    machine.run(DISPATCH_START, start)
    capture = EarlyBlocks(machine, image)
    functions, tails = snapshot_with_tail_sites(capture)
    assert image.get_data(ENUMERATE_CALL - 9, 14) == bytes.fromhex('e8c7fd4e00 488d4dc0 e8ae264f00')
    machine.run(start, ENUMERATE_CALL)
    worker = InstructionWorker(machine, machine.vm.reg_read(x.UC_X86_REG_RCX))
    roots, _, descriptors, _, _, flags, memory = branch_conversion_tables(tool)
    opcode_ids = {name: number for number, name in capture.names.items()}
    counts, opcodes = Counter(), Counter()
    decisions, verdicts = hashlib.sha256(), hashlib.sha256()
    kind_forms, address_shapes = set(), set()
    disagreements, by_owner = {}, {}
    owners = blocks = tail_calls = addresses = symbolic = 0
    for owner, (fn, _, _) in sorted(functions.items()):
        if not fn.has_optimizable_cfg:
            continue
        owners += 1
        local = hashlib.sha256()
        labels = {label: ptr for ptr, label in capture.labels[owner].items()}
        for ordinal, block in enumerate(fn.blocks):
            blocks += 1
            begin, end = machine.get(labels[block.label], '2Q')
            assert end - begin == 32 * len(block.code)
            for index, row in enumerate(block.code):
                name = row.opcode
                operands = prime(row)
                kind_forms.add((name, tuple(kind for kind, _ in operands)))
                slot = memory.get(name)
                if slot is not None:
                    address = operands[slot:slot + 5]
                    kinds = tuple(kind for kind, _ in address)
                    if kinds in ((1, 2, 1, 2, 1), (1, 2, 1, 5, 1)):
                        addresses += 1
                        symbolic += address[3][0] == 5
                        base, scale, reg, displacement, segment = address
                        address_shapes.add((name, roots[base[1]], scale[1], roots[reg[1]],
                                            displacement[0], roots[segment[1]]))
                tail = (block.label, index) in tails.get(owner, ())
                tail_calls += tail
                predicted = instruction_rejection(row, roots, descriptors[name], flags[name], slot, tail_call=tail)
                native, site = worker.query(begin + 32*index)
                if predicted != native:
                    key = (name, predicted, native, site)
                    witness = disagreements.setdefault(key, dict(
                        opcode=name, predicted=predicted, native=native, native_site=site,
                        first_occurrence=[owner, ordinal, index], operands=operands, tail_call=tail, count=0))
                    witness['count'] += 1
                outcome = native or 'accepted'
                counts[outcome] += 1
                opcodes[name] += 1
                decisions.update(struct.pack('<6I', owner, ordinal, index, opcode_ids[name], tail, site or 0))
                record = verdict_record(owner, ordinal, index, name, tail, native)
                verdicts.update(record)
                local.update(record)
        by_owner[str(owner)] = local.hexdigest()

    return dict(functions=len(functions), eligible_functions=owners, blocks=blocks, queries=sum(counts.values()),
                opcodes=len(opcodes), operand_kind_forms=len(kind_forms), tail_sites=tail_calls,
                addresses=addresses, symbolic_addresses=symbolic, address_shapes=len(address_shapes),
                counts=dict(sorted(counts.items())), opcode_counts=dict(sorted(opcodes.items())),
                decisions_sha256=decisions.hexdigest(), verdicts_sha256=verdicts.hexdigest(), function_verdicts=by_owner,
                disagreements=list(disagreements.values()))


def receipt(prior, runs, version, source):
    assert len(runs) == len(BASES) == 2 and version == '19.1.7'
    assert runs[0] == runs[1] and not runs[0]['disagreements'], [r['disagreements'] for r in runs]
    assert tuple(runs[0][key] for key in ('functions', 'eligible_functions', 'blocks', 'queries')) == (
        601, 596, 46996, 325960)
    assert runs[0]['function_verdicts'] == source['function_verdicts'], [
        owner for owner in runs[0]['function_verdicts'].keys() | source['function_verdicts'].keys()
        if runs[0]['function_verdicts'].get(owner) != source['function_verdicts'].get(owner)]
    assert runs[0]['counts'] == source['counts'] and runs[0]['verdicts_sha256'] == source['verdicts_sha256']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version,
                reconstructed_pe={key: value for key, value in source.items() if key != 'function_verdicts'},
                result=runs[0], scope=[
                    "The original compiler initializes the packaged Mono PE and shipped profile through inlining. "
                    "Every instruction in a function with an optimizable CFG is queried at its original MCInst address.",
                    "The worker uses the original constructed manager. Each call returns an acceptance bit and each "
                    "rejection is identified by the branch in Intel's worker. The fingerprint includes the owner, "
                    "block ordinal, instruction index, opcode, tail flag and original decision site.",
                    "An independent pass from the PE and BTF0 reconstructs the post-inliner stream at both bases. "
                    "Its ordered opcode, tail flag and verdict for every position use the same second fingerprint.",
                    "These are direct subroutine queries. The shipped profile's ordinary optimizer decisions and "
                    "complete linked images are recorded separately in package-mono-pe-dispatch.json."])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--xed-kit', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        source = from_pe(module, args.tables, args.members, args.xed_kit, tool, Path(directory))
    _, prior, runs, version = compare_profiled_pass(args.dll, module, args.tables, args.members, compare_pass)
    args.out.write_text(json.dumps(receipt(prior, runs, version, source), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
