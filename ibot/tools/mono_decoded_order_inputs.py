"""Read the decoded Mono functions and resolve call expressions and profile annotations before HFSort."""

import struct

from ibot.reference.decoded_function_order import decoded_call_graph_inputs
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.inline_module import DirectTarget, TAIL_CALL_TAG, TAIL_CALL_TAGS
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.promotion import CallProfileEntry
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_function_order_pipeline import FLAGS
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_block_alignment import instruction_sizes
from .audit_package_mono_compiler_intake import binary_functions, block_vector


def profile_symbols(p, context, functions):
    owners = {fn: rva for rva, fn in functions.items()}
    head, count = p.get(context + 0x2f0, '2Q')
    item, = p.get(head, 'Q')
    symbols = {}
    for _ in range(count):
        assert item != head
        item, _, symbol, function = p.get(item, '4Q')
        symbols[symbol] = owners.get(function)
    assert item == head and len(symbols) == count
    return symbols


def annotation_ids(p, context):
    builder, = p.get(context + 0x3e8, 'Q')
    table, capacity, size, _, entry_size = p.get(builder + 0x70, 'Q4I')
    result = {}
    for bucket in p.get(table, f'{capacity}Q'):
        if bucket in (0, (1 << 64)-1, (1 << 64)-2):
            continue
        length, tag = p.get(bucket, 'QI')
        key = bytes(p.vm.mem_read(bucket + entry_size, length)).decode()
        result[key] = tag
    assert len(result) == size
    return result


def capture_inputs(p, image):
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    symbols = profile_symbols(p, context, functions)
    tags = annotation_ids(p, context)
    options = {key: p.get(p.base + at, 'B')[0] for key, at, _, _, _ in FLAGS}
    assert all(options[key] == default for key, _, _, _, default in FLAGS)
    opcode_text = tuple(v for v, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, OPCODE_COUNT * 4)))
    names, forms, records = {}, {}, {}
    for rva, fn in functions.items():
        count, quality = p.get(fn + 0x1a8, 'Qf')
        cfg, = p.get(fn + 0xf8, 'B')
        state, = p.get(fn + 0x2b, 'B')
        owned = block_vector(p, fn + 0x3e0)
        indices = {b: i for i, b in enumerate(owned)}
        layout = [indices[b] for b in block_vector(p, fn + 0x410)]
        descriptors = [p.get(ptr + 0x10, 'I')[0] for ptr in block_vector(p, fn + 0x400)]
        blocks = []
        for b in owned:
            frequency, = p.get(b + 0x98, 'Q')
            fragment, = p.get(b + 0xbc, 'I')
            lo, hi = p.get(b, '2Q')
            data = p.vm.mem_read(lo, hi-lo) if hi > lo else b''
            code, sites = [], []
            for opcode, flags, _, pointer, length, capacity in struct.iter_unpack('<IIQQII', data):
                assert opcode < len(opcode_text) and length <= capacity
                if opcode not in names:
                    names[opcode] = image.get_string_at_rva(OPCODE_TEXT + opcode_text[opcode]).decode('ascii')
                name = names[opcode]
                ops = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(pointer, 16*length))) if length else ()
                k = prime_operand_count(ops)
                primary = ops[:k]
                annotations = {(v >> 56) & 255: v & ((1 << 56)-1) for kind, v in ops[k+1:] if kind == 2}
                plain = tuple((kind, 0 if kind == 5 else v) for kind, v in primary)
                form = (name, flags, plain, annotations.get(8))
                index = len(code)
                code.append(forms.setdefault(form, len(forms)))
                if name == 'CALL64pcrel32' or (name in ('JMP_1', 'JMP_4') and any(t in annotations for t in TAIL_CALL_TAGS)):
                    destination = None
                    if len(primary) == 1 and primary[0][0] == 5:
                        kind, variant, _, symbol = p.get(primary[0][1], 'B3xIQQ')
                        if (kind, variant) == (2, 0):
                            destination = symbols.get(symbol)
                    sites.append((index, 'direct', destination))
                elif tags.get('CallProfile') in annotations:
                    handle = annotations[tags['CallProfile']]
                    first, size, cap = p.get(handle + 8, 'Q2I')
                    assert size <= cap
                    target_data = p.vm.mem_read(first, 32*size) if size else b''
                    entries = [(symbols.get(symbol), hits, misses)
                               for symbol, _, hits, misses in struct.iter_unpack('<4Q', target_data)]
                    sites.append((index, 'indirect', entries))
            blocks.append((frequency, fragment, code, sites))
        records[rva] = dict(count=count, quality=quality, cfg=cfg, state=state, layout=layout,
                            descriptors=descriptors, blocks=blocks)
    return dict(forms=list(forms), functions=records)


def project_inputs(source, encoder):
    forms = [(op, flags, tuple(map(tuple, operands)), nop) for op, flags, operands, nop in source['forms']]
    lengths, form_count = instruction_sizes(encoder, {0: forms})
    descriptions = [InlineInstruction(size, pseudo=size == 0) for size in lengths[0]]
    instructions = [Instruction(op, flags, index, ops) for index, (op, flags, ops, _) in enumerate(forms)]
    functions, fragments, profiles, members = {}, {}, {}, set()
    for address, record in source['functions'].items():
        rva = int(address)
        if record['state'] == 2:
            members.add(rva)
        blocks, tags = [], {}
        for label, (count, fragment, encoded, sites) in enumerate(record['blocks']):
            code = [instructions[index] for index in encoded]
            for index, kind, destination in sites:
                row = code[index]
                if kind == 'direct':
                    if destination is not None:
                        operands = ((5, destination),)
                        if row.opcode in ('JMP_1', 'JMP_4'):
                            operands += ((6, 0), (2, TAIL_CALL_TAG << 56))
                        code[index] = row._replace(operands=operands)
                else:
                    assert kind == 'indirect'
                    location = len(descriptions)
                    descriptions.append(descriptions[row.location])
                    code[index] = row._replace(location=location)
                    profiles[location] = tuple(CallProfileEntry(dst or 0, 0, hits, misses)
                                               for dst, hits, misses in destination)
            blocks.append(DecodedBlock(label, tuple(code), count))
            tags[label] = fragment
        split = bool(record['cfg']) and sum(n > 0 for n in record['descriptors']) >= 2
        assert split == (len(set(tags.values())) >= 2)
        fragments[rva] = tags
        layout = tuple(record['layout'])
        functions[rva] = DecodedFunction(layout[0], tuple(blocks), layout, record['count'], profile_quality=record['quality'])
    symbols = {rva: DirectTarget(rva) for rva in functions}
    prepared = decoded_call_graph_inputs(functions, symbols, lambda row: descriptions[row.location],
                                         graph_members=members, block_fragments=fragments,
                                         indirect_profiles=lambda row: profiles.get(row.location, ()))
    summary = dict(decoded_functions=len(functions), decoded_blocks=sum(len(f.blocks) for f in functions.values()),
                   decoded_instructions=sum(len(b.code) for f in functions.values() for b in f.blocks),
                   distinct_llvm_forms=form_count, total_node_bytes=sum(node.size for node in prepared.nodes))
    return prepared, summary
