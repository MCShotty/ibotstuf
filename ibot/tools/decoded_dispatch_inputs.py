"""Read source metadata at dispatcher entry and bind the independently laid-out blocks."""

from functools import cache
import hashlib
import struct
from typing import NamedTuple

from ibot.reference.direct_call_image import original_guard_operand
from .audit_intel_x86_shortening import OPCODE_TEXT
from .audit_intel_zlib_inlining import encoder_key, prime
from .audit_intel_zlib_splitting import guarded_blocks
from .audit_package_mono_compiler_intake import summarize_shapes
from .audit_package_mono_optimization_passes import FRAME
from .mono_finalized_image import FinalBlock
from .mono_symbolic_image import SymbolicForm
from .mono_writer_operands import registry_symbols


class SourceBlock(NamedTuple):
    offset: int = 0xffffffff
    fragment: int = 0
    movable: bool = True
    alignment: int = 1
    budget: int = 0


def source_blocks(capture):
    machine = capture.machine
    context, = machine.get(FRAME + 0x820, 'Q')
    dynamic = {r: set() for r in capture.functions}
    if machine.get(context + 0x420, 'B')[0]:
        def record(r, block, index, annotations):
            if any(kind == 2 and (value >> 56 & 255) == 9 for kind, value in annotations):
                dynamic[r].add(block)
        capture.snapshot(record)
    protected = guarded_blocks(capture, dynamic)
    fields = {}
    for r, owned in capture.labels.items():
        for pointer, ordinal in owned.items():
            label = capture.primary_symbols[machine.get(pointer + 0x70, 'Q')[0]]
            offset, = machine.get(pointer + 0x80, 'I')
            fragment, movable = machine.get(pointer + 0xbc, 'IB')
            align, budget = machine.get(pointer + 0x90, '2I')
            fields[label] = SourceBlock(offset, fragment, bool(movable and ordinal not in protected[r]), align, budget)
    return fields


def source_resolver(capture, module):
    machine = capture.machine
    context, = machine.get(FRAME + 0x820, 'Q')
    local, registry = registry_symbols(machine, context, capture.functions)
    external = {-index: ptr for ptr, index in capture.external.items()}
    terms = {-(1 << 40) - index: term for term, index in capture.terms.items()}

    @cache
    def resolve(key):
        if key in terms:
            kind, variant, left, right = terms[key]
            assert (kind, variant) == ('binary', 18)
            table = resolve(left)
            assert table[0] == 'table' and resolve(right) == ('source', 0)
            return 'image_relative_table', table[1]
        pointer = external[key]
        if pointer in local:
            assert local[pointer][0] in ('function', 'table')
            return local[pointer]
        if pointer in registry:
            return 'source', registry[pointer]
        value, = machine.get(pointer + 0x18, 'Q')
        assert machine.loaded <= value < machine.loaded + module.OPTIONAL_HEADER.SizeOfImage
        return 'source', value - machine.loaded

    return resolve


def opcode_ids(capture):
    return {capture.image.get_string_at_rva(OPCODE_TEXT + offset).decode('ascii'): op
            for op, offset in enumerate(capture.offsets)}


def stage_fingerprint(functions, opcodes, ranks, fragments, alignment):
    fields = hashlib.sha256()
    shapes = {}
    for rva, fn in functions.items():
        indices = {b.label: i for i, b in enumerate(fn.blocks)}
        shape = hashlib.sha256()
        shape.update(struct.pack(f'<2I{len(fn.layout)}I', len(indices), len(fn.layout), *(indices[b] for b in fn.layout)))
        instructions = 0
        for block in fn.blocks:
            shape.update(struct.pack(f'<I{len(block.code)}I', len(block.code), *(opcodes[row.opcode] for row in block.code)))
            instructions += len(block.code)
        shapes[rva] = len(indices), instructions, shape.digest()
        fields.update(struct.pack('<4I', rva, ranks[rva], len(indices), len(fn.layout)))
        tags = fragments.get(rva, {})
        for label in fn.layout:
            fields.update(struct.pack('<4I', indices[label], tags.get(label, 0), *alignment.get(label, (1, 0))))
    return dict(shape=summarize_shapes(shapes), rank_fragment_alignment_sha256=fields.hexdigest())


def symbolic_program(functions, headers, fragments, alignment, resolve_source, address_tag):
    targets = {label: ('block', rva, i) for rva, fn in functions.items() for i, label in enumerate(fn.layout)}
    blocks, forms = {}, {}
    for rva, fn in functions.items():
        bodies = {b.label: b.code for b in fn.blocks}
        group = []
        for label in fn.layout:
            code = []
            for row in bodies[label]:
                symbolic = [(i, key) for i, (kind, key) in enumerate(prime(row)) if kind == 5]
                target = None
                if symbolic:
                    (index, key), = symbolic
                    target = targets[key] if key in targets else resolve_source(key)
                    if target[0] == 'function' and original_guard_operand(row, address_tag) == index:
                        target = ('source', target[1])
                form = SymbolicForm(*encoder_key(row), target)
                code.append(forms.setdefault(form, len(forms)))
            group.append(FinalBlock(headers.get(label, SourceBlock()).offset, fragments[rva][label],
                                    *alignment.get(label, (1, 0)), tuple(code)))
        blocks[rva] = group
    return blocks, list(forms)
