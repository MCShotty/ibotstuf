"""Read the Mono pass input and compute block placement from its decoded graph and profile."""

from collections import Counter
import hashlib
import json
import struct

from ibot.reference.block_order import ext_tsp_inputs
from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_block_layout import block_order_method, place_profiled_blocks
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_compiler_intake import block_vector
from .llvm19_mc import encode_symbolic_forms


def capture_source(p, image, functions):
    offsets = [v for v, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4*OPCODE_COUNT))]
    names, forms, records = {}, {}, {}
    for rva, function in functions.items():
        count, quality = p.get(function + 0x1a8, 'Qf')
        translatable, excluded = p.get(function + 0xf8, '2B')
        state, = p.get(function + 0x2b, 'B')
        layout = block_vector(p, function + 0x410)
        indices = {block: i for i, block in enumerate(layout)}
        blocks = []
        for block in layout:
            source, = p.get(block + 0x80, 'I')
            fragment, = p.get(block + 0xbc, 'I')
            frequency, = p.get(block + 0x98, 'Q')
            successors = [indices[dst] for dst in block_vector(p, block+0x28)]
            pointer, n, capacity = p.get(block+0x38, 'Q2I')
            assert n == len(successors) and n <= capacity
            edges = list(struct.iter_unpack('<2Q', p.vm.mem_read(pointer, 16*n))) if n else []
            first, last = p.get(block, '2Q')
            data = p.vm.mem_read(first, last-first) if last > first else b''
            code = []
            for opcode, flags, _, pointer, n, capacity in struct.iter_unpack('<IIQQII', data):
                assert opcode < OPCODE_COUNT and n <= capacity
                if opcode not in names:
                    names[opcode] = image.get_string_at_rva(OPCODE_TEXT + offsets[opcode]).decode('ascii')
                ops = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(pointer, 16*n))) if n else ()
                prime = prime_operand_count(ops)
                operands = tuple((k, 0 if k == 5 else v) for k, v in ops[:prime])
                override = next((v & 0xffffffff for k, v in ops[prime+1:] if k == 2 and v >> 56 & 255 == 8), None)
                code.append(forms.setdefault((names[opcode], flags, operands, override), len(forms)))
            blocks.append((source, fragment, frequency, successors, edges, code))
        records[rva] = (count, quality, translatable, state, excluded, blocks)
    return dict(forms=list(forms), functions=records)


def scope_hash(value):
    return hashlib.sha256(json.dumps(value, separators=(',', ':')).encode()).hexdigest()


def predict(source, encoder, minimum_count, threshold):
    forms, instructions, unique = [], [], {}
    for name, flags, operands, override in source['forms']:
        key = (name, flags, tuple(map(tuple, operands)))
        forms.append((unique.setdefault(key, len(unique)), override))
        instructions.append(Instruction(name, flags, len(instructions), key[2]))
    lengths = list(map(int, encode_symbolic_forms(encoder, unique, '--measure')))
    assert len(lengths) == len(unique)
    sizes = [override if lengths[i] and override is not None else lengths[i] for i, override in forms]
    descriptions = [InlineInstruction(size, pseudo=size == 0) for size in sizes]
    strategies, layouts, inputs = {}, {}, {}
    counts = Counter(functions=0, blocks=0, instructions=0, reordered_functions=0, changed_block_positions=0)
    for rva, (hits, quality, translatable, state, excluded, blocks) in source['functions'].items():
        decoded, block_sizes, block_counts = [], [], []
        for index, (_, _, frequency, successors, edge_data, code) in enumerate(blocks):
            edges = tuple(Edge(dst, EdgeKind.JUMP, n, m) for dst, (n, m) in zip(successors, edge_data, strict=True))
            decoded.append(DecodedBlock(index, tuple(instructions[i] for i in code), frequency, edges))
            block_sizes.append(sum(sizes[i] for i in code))
            block_counts.append(frequency)
            counts['instructions'] += len(code)
        rva = int(rva)
        original = tuple(range(len(decoded)))
        function = DecodedFunction(0, tuple(decoded), original, hits, profile_quality=quality,
                                   translatable=bool(translatable), state=state, excluded=bool(excluded))
        method = block_order_method(function, minimum_count=minimum_count, precise_max_blocks=threshold)
        if method is not None:
            strategies[rva] = method
        if method == 'extended':
            inputs[rva] = ext_tsp_inputs(function.control_flow(), block_sizes, block_counts)
        placed = place_profiled_blocks(function, lambda inst: descriptions[inst.location],
                                       minimum_count=minimum_count, precise_max_blocks=threshold)
        layouts[rva] = placed.layout
        counts.update(functions=1, blocks=len(original), reordered_functions=placed.layout != original,
                      changed_block_positions=sum(a != b for a, b in zip(placed.layout, original, strict=True)))
    counts['distinct_llvm_forms'] = len(unique)
    return strategies, layouts, inputs, dict(counts)
