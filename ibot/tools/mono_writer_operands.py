"""Resolve the matched Mono compiler's symbolic operands against its source registries."""

from collections import Counter
import struct

from ibot.reference.direct_call_image import original_guard_operand
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_function_data import FunctionDataProbe
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_package_mono_compiler_intake import block_vector
from .mono_decoded_order_inputs import annotation_ids, profile_symbols
from .mono_finalized_image import FinalBlock
from .mono_symbolic_image import SymbolicForm


def registry_symbols(p, context, functions):
    sources, local = {}, {}
    data_head, data_size = p.get(context + 0x2d8, '2Q')
    data = FunctionDataProbe.read_tree(p, data_head) if data_size else {}
    assert len(data) == data_size
    for address, record in data.items():
        assert p.get(record + 0x30, 'Q') == (address,)
        for symbol in FunctionDataProbe.pointers(p, record + 0x10):
            assert sources.setdefault(symbol, address - p.loaded) == address - p.loaded
    for symbol, owner in profile_symbols(p, context, functions).items():
        if owner is not None:
            local[symbol] = ('function', owner)
    for rva, function in functions.items():
        for index, block in enumerate(block_vector(p, function + 0x410)):
            symbol, = p.get(block + 0x70, 'Q')
            local[symbol] = ('block', rva, index)
        head, count = p.get(function + 0x3a8, '2Q')
        tables = FunctionDataProbe.read_tree(p, head) if count else {}
        assert len(tables) == count
        for address, table in tables.items():
            for symbol in FunctionDataProbe.pointers(p, table + 0x10):
                local[symbol] = ('table', address - p.loaded)
    return local, sources


def read_program(p, image, module, context, functions, alignment):
    local, sources = registry_symbols(p, context, functions)
    names_at = [i for i, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, OPCODE_COUNT * 4))]
    address_tag = annotation_ids(p, context)['NeedOriginalAddress']
    names, expressions, forms, blocks = {}, {}, {}, {}
    registered, valued, original_targets = set(), set(), set()
    original_uses = Counter()

    def resolve(expression):
        if expression in expressions:
            return expressions[expression]
        kind, variant, _, left = p.get(expression, 'B3xIQQ')
        if kind == 2 and variant == 0:
            if left in local:
                target = local[left]
            elif left in sources:
                registered.add(left)
                target = ('source', sources[left])
            else:
                value, = p.get(left + 0x18, 'Q')
                assert p.loaded <= value < p.loaded + module.OPTIONAL_HEADER.SizeOfImage, hex(value)
                valued.add(left)
                target = ('source', value - p.loaded)
        else:
            assert (kind, variant) == (0, 18)
            right, = p.get(expression + 0x18, 'Q')
            table = resolve(left)
            assert table[0] == 'table' and resolve(right) == ('source', 0)
            target = ('image_relative_table', table[1])
        expressions[expression] = target
        return target

    for rva, function in functions.items():
        group = []
        for index, block in enumerate(block_vector(p, function + 0x410)):
            first, last = p.get(block, '2Q')
            raw = p.vm.mem_read(first, last-first) if last > first else b''
            code = []
            for opcode, flags, _, pointer, count, capacity in struct.iter_unpack('<IIQQII', raw):
                assert opcode < OPCODE_COUNT and count <= capacity
                if opcode not in names:
                    names[opcode] = image.get_string_at_rva(OPCODE_TEXT + names_at[opcode]).decode('ascii')
                name = names[opcode]
                ops = tuple(struct.iter_unpack('<B7xq', p.vm.mem_read(pointer, 16*count))) if count else ()
                n = prime_operand_count(ops)
                assert all(kind != 2 or value >> 56 & 255 != 8 for kind, value in ops[n+1:])
                symbolic = [(i, v) for i, (kind, v) in enumerate(ops[:n]) if kind == 5]
                target = None
                if symbolic:
                    (operand, expression), = symbolic
                    target = resolve(expression)
                    if target[0] == 'function' and original_guard_operand(Instruction(name, flags, 0, ops), address_tag) == operand:
                        original_uses[name] += 1
                        original_targets.add(target[1])
                        target = ('source', target[1])
                normalized = tuple((kind, 0 if kind == 5 else value) for kind, value in ops[:n])
                form = SymbolicForm(name, flags, normalized, target)
                code.append(forms.setdefault(form, len(forms)))
            source, = p.get(block + 0x80, 'I')
            fragment, = p.get(block + 0xbc, 'I')
            boundary, budget = alignment.get((rva, index), (1, 0))
            assert p.get(block + 0x90, '2I') == (boundary, budget)
            group.append(FinalBlock(source, fragment, boundary, budget, tuple(code)))
        blocks[rva] = group
    symbols = dict(referenced_source_registry_symbols=len(registered), other_source_symbols_with_values=len(valued),
                   original_function_address_operands=dict(sorted(original_uses.items())),
                   original_function_address_targets=len(original_targets))
    return blocks, list(forms), symbols
