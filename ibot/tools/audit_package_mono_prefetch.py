"""Compare original prefetch removal with an independent reconstruction of the shipped Mono profile."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from ibot.reference.decoded_module import remove_decoded_nops
from ibot.reference.prefetch import PREFETCH_OPCODES, PrefetchPolicy, apply_decoded_prefetch
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_debug_function_addresses import AddressFilterCompiler
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_prefetch import OPTION_VECTORS
from .audit_package_mono_compiler_intake import DISPATCH_START, measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_pe_dispatch import prepare_profiled_module
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import build_graph, predict


CALL, RETURN, OPTION = 0x17641E, 0x176423, 0x270


class OpcodeStream:
    def __init__(self):
        self.digest = sha256()
        self.blocks = 0
        self.instructions = 0

    def block(self, owner, ordinal, offset, names):
        self.digest.update(struct.pack('<4I', owner, ordinal, offset, len(names)))
        self.digest.update(b''.join(name.encode('ascii') + b'\0' for name in names))
        self.blocks += 1
        self.instructions += len(names)

    def result(self):
        return dict(blocks=self.blocks, instructions=self.instructions, opcodes_sha256=self.digest.hexdigest())


def portable_result(source):
    before, after = OpcodeStream(), OpcodeStream()
    hints = []
    functions = {owner: remove_decoded_nops(fn) for owner, fn in source.functions.items()}
    offsets = {label: header.offset for label, header in source.headers.items()}
    predicted = apply_decoded_prefetch(functions, offsets, PrefetchPolicy())
    for owner, function in sorted(functions.items()):
        blocks = zip(function.blocks, predicted.functions[owner].blocks, strict=True)
        for ordinal, (block, rewritten) in enumerate(blocks):
            offset = source.headers[block.label].offset
            before.block(owner, ordinal, offset, [row.opcode for row in block.code])
            after.block(owner, ordinal, offset, [row.opcode for row in rewritten.code])
            for index, row in enumerate(block.code):
                if row.opcode in PREFETCH_OPCODES:
                    hints.append((owner, ordinal, offset, index, row.opcode, row.operands[:prime_operand_count(row.operands)]))
    assert predicted.consumed_entries == 0 and predicted.removed_hints == len(hints)
    assert predicted.modified_blocks == len({(owner, ordinal) for owner, ordinal, *_ in hints})
    return dict(functions=len(source.functions), before=before.result(), after=after.result(), hints=hints)


def source_instructions(module, source, hints):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    result = []
    for owner, ordinal, offset, index, name, _ in hints:
        block = remove_decoded_nops(source.functions[owner]).blocks[ordinal]
        instruction = block.code[index]
        assert offset == source.headers[block.label].offset and name == instruction.opcode
        rva = instruction.location
        decoded, = decoder.disasm(module.get_data(rva, 15), rva, count=1)
        assert decoded.mnemonic.upper() == name
        result.append(dict(function_rva=owner, block_rva=owner + offset, block_profile_count=block.count, instruction_rva=rva,
                           bytes=bytes(decoded.bytes).hex(), assembly=f'{decoded.mnemonic} {decoded.op_str}'))
    return result


def stock_image(module, source, tool, loaded, index, captures):
    if captures is not None:
        return (captures / f'original-linked-{index}.bin').read_bytes()
    blocks, forms, order, _, _ = predict(source, tool)
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, _ = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    return built[-1]


def stock_hints(linked, records, instructions):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    totals = {name: dict(fragments=0, instructions=0) for name in ('hot', 'cold')}
    hints = []
    for row in records:
        for name, (begin, end) in (('hot', row[3:5]), ('cold', row[5:7])):
            if begin == end:
                continue
            assert 0 <= begin < end <= len(linked)
            totals[name]['fragments'] += 1
            cursor = begin
            for offset, size, mnemonic, _ in decoder.disasm_lite(linked[begin:end], begin):
                assert offset == cursor
                cursor += size
                totals[name]['instructions'] += 1
                if mnemonic.upper() in PREFETCH_OPCODES:
                    hints.append(dict(function_rva=row[0], fragment=name, linked_offset=offset,
                                      bytes=linked[offset:cursor].hex()))
            assert cursor == end
    assert sorted((x['function_rva'], x['bytes']) for x in hints) == sorted(
        (x['function_rva'], x['bytes']) for x in instructions)
    return dict(decoded=totals, hints=hints)


def native_result(image, module, raw, section, profile, decoded, previous, loaded):
    machine = AddressFilterCompiler(image, module, raw, loaded, filename=MODULE)
    initialize_handler_cache(machine, image)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    options, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    setting, = machine.get(options + OPTION, 'Q')
    assert machine.get(setting + 0x30, 'I') == (0,)
    machine.put(setting + 0x30, 'I', 1)
    for vector, _, _ in OPTION_VECTORS.values():
        begin, end = machine.get(machine.base + vector, '2Q')
        assert begin == end
    machine.run(DISPATCH_START, CALL)
    capture = EarlyBlocks(machine, image)
    initial = capture.snapshot()
    machine.run(CALL, RETURN)
    final = capture.snapshot()
    assert initial['functions'].keys() == final['functions'].keys()
    before, after = OpcodeStream(), OpcodeStream()
    hints = []
    forms = final['forms']
    assert initial['forms'] == forms[:len(initial['forms'])]
    for owner, old in sorted(initial['functions'].items()):
        new = final['functions'][owner]
        assert old[:-1] == new[:-1]
        for left, right in zip(old[-1], new[-1], strict=True):
            assert left[:-1] == right[:-1]
            ordinal, _, _, offset, _, _, _, code = left
            before.block(owner, ordinal, offset, [forms[i][0] for i in code])
            expected = []
            for index, i in enumerate(code):
                name, _, operands = forms[i]
                if name in PREFETCH_OPCODES:
                    hints.append((owner, ordinal, offset, index, name, operands))
                else:
                    expected.append(i)
            assert right[-1] == expected
            after.block(owner, ordinal, offset, [forms[i][0] for i in right[-1]])
    return dict(functions=len(initial['functions']), before=before.result(), after=after.result(), hints=hints)


def compare_shipped_module(module_path, tables, members, kit, shipped_hash, native, captures=None):
    writer = json.loads((EVIDENCE / 'package-mono-image-writer.json').read_bytes())
    records = writer['result']['function_records']['rows']
    placements = []
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        tool = build_encoder(directory)
        module, wire, scanned, layout, versions = prepare_profiled_module(module_path, tables, members, kit, tool, directory)
        assert sha256(wire).hexdigest() == shipped_hash
        for index, loaded in enumerate(BASES):
            source = build_graph(module, scanned, layout, loaded)
            assert portable_result(source) == native
            instructions = source_instructions(module, source, native['hints'])
            linked = stock_image(module, source, tool, loaded, index, captures)
            recorded = writer['linked_images'][index]
            assert recorded['load_address'] == loaded and sha256(linked).hexdigest() == recorded['sha256']
            placements.append((instructions, stock_hints(linked, records, instructions)))
    assert len(placements) == 2 and placements[0] == placements[1]
    instructions, stock = placements[0]
    assert native['functions'] == len(records) == 601 and native['hints']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, profile=TRACE,
                profile_sha256=shipped_hash, load_addresses=BASES, xed_version=versions[0], llvm_version=versions[1],
                setting={'DoRemovePrefetch': 1}, policy='Constructor defaults for all prefetch option vectors',
                result=native, source_instructions=instructions, stock_linked=stock,
                stock_image_sha256=[row['sha256'] for row in writer['linked_images']],
                scope='The enabled-pass comparison ends at pass return. The recorded stock images use the default, disabled setting.')


def audit(dll, module_path, tables, members, kit, captures=None):
    _, prior, runs = measure(dll, module_path, tables, members, native_result)
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return compare_shipped_module(module_path, tables, members, kit, prior['shipped_sha256'], runs[0], captures)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--xed-kit', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--stock-images', type=Path, help='Use the recorded default linked images in place of rebuilding them.')
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    result = audit(args.dll, module, args.tables, args.members, args.xed_kit, args.stock_images)
    args.out.write_text(json.dumps(result, indent=2) + '\n')
