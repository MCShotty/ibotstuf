"""Compare branch-conversion register liveness from a Windows PE and trace to Intel's live compiler state."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.decoded_liveness import FULL_WIDTH_GPRS, decoded_live_registers, register_transfer
from ibot.reference.false_dependencies import ZEROING_XOR_OPCODES
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from . import audit_intel_zlib_compilation as z
from .audit_intel_icp_live_transfer import LiveTransferProbe, REGISTER_COUNT
from .audit_intel_liveness_refinement import REFINE
from .audit_intel_pass_dispatch import observe_instruction_ranges
from .audit_intel_profiled_region_conversion import AFTER_REFINE
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_intel_zlib_alignment_retention import controlled_profiles
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import FRAME
from .decoded_dispatch_pipeline import predict_through_inlining
from .llvm19_mc import build_encoder, register_aliases, register_subregisters
from .mono_decoded_order_inputs import annotation_ids
from .pe_profile_intake import CALL_PROFILE, COUNT, build


# Source RVAs and the multiplier applied to counts in each containing function.
BRANCH_CONTROLS = ((0xC02C, 0xC03B, 128), (0x104C0, 0x104C8, 16), (0x11F44, 0x11F56, 8))
MISSES = 10_000


def compare_transfer(dll, image, descriptors, names):
    native, _ = observe_instruction_ranges(dll, image, {"xor_classifier": (0x39E4D0, 0x39E4F5)})
    offsets = [n for n, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT))]
    opcodes = {image.get_string_at_rva(OPCODE_TEXT + v).decode('ascii'): i for i, v in enumerate(offsets)}
    ids = []
    for pc, mnemonic in ((0x39E4D2, 'sub'), (0x39E4DA, 'sub'), (0x39E4DF, 'cmp')):
        assert native[pc].mnemonic == mnemonic
        ids.append((ids[-1] if ids else 0) + native[pc].operands[1].imm)
    assert set(ids) == {opcodes[name] for name in ZEROING_XOR_OPCODES}
    assert [(native[rva].mnemonic, native[rva].op_str) for rva in (0x39E4EB, 0x39E4EE, 0x39E4F1)] == [
        ('mov', 'eax, dword ptr [rcx + 0x28]'), ('cmp', 'dword ptr [rcx + 8], eax'), ('sete', 'al')]
    forms = {
        'XOR8rr': ('AL', 'CL'), 'XOR16rr': ('AX', 'CX'), 'XOR32rr': ('EAX', 'ECX'), 'XOR64rr': ('RAX', 'RCX'),
        'XOR32rr_REV': ('EAX', 'ECX'), 'SUB32rr': ('EAX', 'ECX'), 'PXORrr': ('XMM0', 'XMM1'),
    }
    probe = LiveTransferProbe(image)
    probe.seed_aliases(False, {names.index(reg) for pair in forms.values() for reg in pair})
    compared = 0
    for name, (destination, source) in forms.items():
        a, b = names.index(destination), names.index(source)
        desc = descriptors[name]
        for regs in ((a, a, a), (a, a, b), (a, b, a)):
            operands = tuple((1, r) for r in regs)
            killed, generated = register_transfer(Instruction(name, 0, 0, operands), desc,
                                                  probe.use_aliases, probe.def_aliases)
            for outgoing in ((), (a, b, 28, 56)):
                probe.transfer(opcodes[name], name, operands, killed, generated, outgoing, False)
                compared += 1
    return dict(classifier_rva=0x39E4D0, zeroing_opcodes=sorted(ZEROING_XOR_OPCODES),
                compared_opcodes=list(forms), native_transfers=compared)


def compare_function(inputs, wire, owner, head, loaded, tool, tables, names):
    image, module, raw, section, independent = inputs
    source = build(module, section, independent, wire, tool, loaded)
    inlining, _, _ = predict_through_inlining(source.functions, source.headers, source.symbols,
        {'Count': COUNT, 'CallProfile': CALL_PROFILE}, source.profile_entries, tool)
    fn = inlining.functions[owner]
    masks = decoded_live_registers(fn, *tables)
    machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, independent, loaded)
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    (entry, end), = ((int(k), s['return_rva']) for k, s in sites.items() if s['name'] == 'IBTMispredictOpt')
    machine.run(z.writer.DISPATCH_START, entry)
    capture = EarlyBlocks(machine, image)
    native = decoded(capture.snapshot(), capture.preserve_nops)[owner][0]
    pairs = tuple(zip(fn.blocks, native.blocks, strict=True))
    labels = {b.label: ours.label for ours, b in pairs}
    for ours, b in pairs:
        assert [(e.target, e.samples, e.misses) for e in ours.successors] == [
            (labels[e.target], e.samples, e.misses) for e in b.successors]
        for row, seen in zip(ours.code, b.code, strict=True):
            assert (row.opcode, row.flags) == (seen.opcode, seen.flags)
            prime = row.operands[:prime_operand_count(row.operands)]
            assert tuple((k, 0 if k == 5 else v) for k, v in prime) == tuple(
                (k, 0 if k == 5 else v) for k, v in seen.operands)

    context, = machine.get(FRAME + 0x820, 'Q')
    observed, block_masks = {}, {}
    analysis = None

    def compare_mask(vm, address, expected):
        ptr, count, capacity = machine.get(address, 'Q2I')
        assert count == (REGISTER_COUNT + 63) // 64 <= capacity
        bits = int.from_bytes(vm.mem_read(ptr, count * 8), 'little')
        assert bits == sum(1 << r for r in expected)
        return bits.to_bytes((REGISTER_COUNT + 7) // 8, 'little')

    def observe(vm, pc, size, site):
        nonlocal analysis
        if site == REFINE:
            assert analysis is None
            analysis = vm.reg_read(x.UC_X86_REG_RCX)
            return
        assert not observed and analysis is not None
        sentinel, total = machine.get(analysis + 0x30, '2Q')
        node, = machine.get(sentinel, 'Q')
        while node != sentinel:
            following, _, block_ptr = machine.get(node, '3Q')
            block = capture.labels[owner][block_ptr]
            assert block not in block_masks
            block_masks[block] = compare_mask(vm, node + 0x18, masks.live_out[labels[block]])
            node = following
        assert len(block_masks) == total == len(fn.blocks)
        tag = annotation_ids(machine, context)['LivenessAnalysis']

        def compare(rva, block, index, annotations):
            if rva != owner:
                return
            word, = (v for k, v in annotations if k == 2 and v >> 56 == tag)
            state = word & ((1 << 56) - 1)
            observed[block, index] = compare_mask(vm, state + 8, masks.before[labels[block]][index])

        capture.snapshot(compare)

    machine.watch((REFINE, AFTER_REFINE), observe)
    machine.run(entry, end)
    assert len(observed) == sum(map(len, masks.before.values())) > 0
    block = next(b for b in fn.blocks if b.label == head)
    taken, fall = block.successors
    def free(live):
        return [names[r] for r in sorted(FULL_WIDTH_GPRS - live)]

    return dict(blocks=len(fn.blocks), instructions=len(observed), bits_per_position=REGISTER_COUNT,
                mask_sha256=hashlib.sha256(b''.join(observed.values())).hexdigest(),
                block_live_out_sha256=hashlib.sha256(b''.join(block_masks[b.label] for b in native.blocks)).hexdigest(),
                head_dead_gprs=free(masks.before[head][-1]),
                fallthrough_dead_gprs=[free(s) for s in masks.before[fall.target]],
                taken_dead_gprs=free(masks.before[taken.target][0]))


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw, _, _ = inputs
    names, native_aliases, native_subregisters = decode_aliases(image)
    results = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        _, descriptors = llvm_lift_tables(tool)
        _, aliases = register_aliases(tool)
        subregisters = register_subregisters(tool)
        assert len(aliases) == len(subregisters) == len(names) == REGISTER_COUNT
        assert all(aliases[r] == native_aliases[r] and subregisters[r] == native_subregisters[r]
                   for r in range(REGISTER_COUNT))
        transfers = compare_transfer(dll, image, descriptors, names)
        for head, branch, multiplier in BRANCH_CONTROLS:
            control, wires = controlled_profiles(module, raw, (MISSES,), branch=branch, repetitions=multiplier)
            wire = wires[MISSES]
            owner = control['scaled_function'][0]
            runs = []
            for loaded in z.BASES:
                runs.append(compare_function(inputs, wire, owner, head, loaded, tool,
                                             (descriptors, aliases, subregisters), names))
                gc.collect()
            assert runs[0] == runs[1]
            results.append(dict(head_rva=head, profile=control, profile_sha256=z.sha(wire), **runs[0]))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version,
                load_addresses=z.BASES, controlled_misses=MISSES, alias_sets=REGISTER_COUNT,
                subregister_sets=REGISTER_COUNT, xor_transfer=transfers, functions=results)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
