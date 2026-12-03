"""Place Intel's first-use GS blocks after linked solver code, emit their unwind records and follow both jumps."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations, rebase_static_exception_words
from ibot.reference.windows_unwind import append_fragment_unwind, append_gs_handler_trampoline
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, PLACE, PLACED
from .audit_intel_branch_fixup import CHECK_QUEUE, RESOLVED
from .audit_intel_function_data_emission import FIXUP_SIZE, FIXUP_VTABLE, PREPARE, PREPARED, TRAMPOLINE_FIXUP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_module_writer_extents import APPENDED
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_handler_preparation import Preparation, vector
from .audit_intel_retained_linked_sections import compare as link_region
from .audit_intel_retained_unwind_emission import Writer, fragment_bounds, writer_span
from .audit_intel_retained_unwind_intake import Intake, U32X3, source_records
from .audit_intel_static_exception_words import StaticExceptionProbe
from .audit_intel_x86_emission import BACKEND_VTABLE, ENCODER_VTABLE, REGISTER_ENCODINGS
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, DESCRIPTORS, VTABLE
from .llvm19_mc import build_encoder


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tree(p, address, entries=()):
    header = p.reserve(0x38 * (len(entries) + 1))
    put_address_tree(p, header, entries, stride=0x38)
    p.put(address, '2Q', header, len(entries))


def span(p, start, end, registers=()):
    for register, value in registers:
        p.vm.reg_write(register, value)
    writer_span(p, start, end)


def jump_target(payload, entry, loaded, placement, handler):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    pc = loaded + placement + entry
    page = pc & -4096
    vm.mem_map(page, 0x2000)
    vm.mem_write(pc, payload[entry:entry + 24])
    target = loaded + handler
    vm.mem_map(target & -4096, 4096)
    vm.emu_start(pc, target, count=1)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == target
    return target


class HandlerLayout:
    def __init__(self, p, order, placement):
        self.p, self.placement = p, placement
        self.prep = s = Preparation(p, order, placement, True, 0, 0)
        self.ctx, self.hooks = s.ctx, []
        s.functions()
        walk = s.walk(True)
        self.rvas = walk['dispatched']
        if not self.rvas:
            s.empty()
            return
        self.rva, = self.rvas
        self.handler = p.aggregates[self.rva]['handler']
        self.jump, = vector(p, s.extra_blocks)
        p.put(s.owners[self.rva] + 0x2b, 'B', 2)
        self.install_compiler()
        self.hooks.append(p.vm.hook_add(UC_HOOK_CODE, self.fill, begin=p.base + 0x203a30, end=p.base + 0x203a30))
        for offset in (0x248, 0x328, 0x348, 0x358):
            tree(p, self.ctx + offset)
        # The writer visits the generated jump before it lowers the owner's pointer record.
        span(p, 0x151412, 0x152665)
        jump_inst, = p.get(self.jump, 'Q')
        descriptor = dict(p.read_index(s.descriptors))[self.jump]
        assert p.read_index(descriptor + 0x20) == ((jump_inst, 0),)
        s.lower(s.owners[self.rva])
        again, self.data = vector(p, s.extra_blocks)
        assert again == self.jump and p.get(self.ctx + 0x60, 'Q') == (self.data,)
        p.put(self.ctx + 0x2b0, '2Q', p.loaded + placement, p.loaded + placement)

    def install_compiler(self):
        p, s = self.p, self.prep
        emitter, info, registers, target, builder, analysis = (p.reserve(n) for n in (0x20, 0x60, 0x70, 0x110, 0x100, 0x30))
        p.put(emitter, '3Q', p.base + ENCODER_VTABLE, info, s.mc)
        p.put(info, 'Q', p.base + DESCRIPTORS)
        p.put(s.mc + 0xc0, 'Q', registers)
        p.put(registers + 0x60, 'Q', p.base + REGISTER_ENCODINGS)
        p.put(target + 0xe0, '2Q', 0, 2)
        p.put(builder, 'Q', p.base + VTABLE)
        p.put(builder + 0x50, '2Q', analysis, info)
        p.put(analysis, '2Q', p.base + ANALYSIS_VTABLE, info)
        for offset, value in ((0x3b0, emitter), (0x3d0, target), (0x3e8, builder)):
            p.put(s.bc + offset, 'Q', value)

    def fill(self, vm, pc, size, data):
        dest, value, n = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        if n:
            vm.mem_write(dest, bytes([value & 255]) * n)
        self.p.runtime_return(vm, dest)

    def stage(self, prefix_size):
        p, s = self.p, self.prep
        first, end = p.get(s.all_blocks, '2Q')
        p.put(p.frame + 0x290, '2Q', end, s.descriptors)
        span(p, PREPARE, PREPARED, ((x86.UC_X86_REG_RDI, first), (x86.UC_X86_REG_R13, p.frame + 0x2a0)))
        descriptors = dict(p.read_index(s.descriptors))
        instructions = dict(p.read_index(self.ctx + 0x358))
        assert vector(p, self.ctx + 0x300) == tuple(p.get(b, 'Q')[0] for b in (self.jump, self.data))
        cur, self.fixups = prefix_size, []
        for block, raw, kind, field in ((self.jump, bytes.fromhex('ff2500000000'), 130, 2), (self.data, bytes(8), TRAMPOLINE_FIXUP, 0)):
            inst, = p.get(block, 'Q')
            fixup, count, _, buffer, size = p.get(instructions[inst], 'QII2Q')
            expr, at, actual_kind = p.get(fixup, '2QI')
            assert count == 1 and expr and (at, actual_kind) == (field, kind)
            assert size == len(raw) and bytes(p.vm.mem_read(buffer, size)) == raw
            self.fixups.append(fixup)
            desc = descriptors[block]
            assert p.get(desc + 0x10, 'Q') == (size,)
            span(p, PLACE, PLACED, ((x86.UC_X86_REG_RDI, block), (x86.UC_X86_REG_RSI, cur), (x86.UC_X86_REG_R12, desc)))
            cur = p.get(desc + 0x18, 'Q')[0] + size
        return cur

    def append(self, code, cold_start):
        p, ctx, s = self.p, self.ctx, self.prep
        expected = append_gs_handler_trampoline(code, self.handler)
        end = self.stage(len(code))
        assert end == len(expected.payload)
        output, = p.get(ctx + 0x20, 'Q')
        last_marker, helper = p.reserve(0x40), p.reserve(0x58)
        p.put(ctx + 0x28, 'Q', helper)
        tree(p, ctx + 0x40)
        tree(p, ctx + 0x50, [(last_marker, 0)])
        option, threshold = p.reserve(0x38), p.reserve(0x38)
        p.put(p.get(p.base + OPTIONS_GLOBAL, 'Q')[0] + 0x218, '2Q', option, threshold)
        p.put(threshold + 0x30, 'I', DEFAULT_THRESHOLD)
        p.put(helper + 0x30, '2Q', cold_start, len(code) - cold_start)
        # Resume the append loop with the complete linked prefix and its current cold range.
        store = s.arena + 0x6000
        assert end < 0x4000
        p.vm.mem_write(store, code)
        p.put(output + 0x20, '3Q', store, store + len(code), store + 0x4000)
        rows = p.reserve(0x68)
        p.put(output + 0x60, '2Q', rows, rows + 0x68)
        for off, value in ((0x3a8, ctx + 0x358), (0x288, ctx + 0x248), (0x1e0, ctx + 0x318),
                           (0x290, last_marker), (0x208, cold_start), (0x280, 0)):
            p.put(p.frame + off, 'Q', value)
        span(p, 0x156bb0, APPENDED, ((x86.UC_X86_REG_RAX, p.get(s.all_blocks, 'Q')[0]),
                                    (x86.UC_X86_REG_RDX, 0), (x86.UC_X86_REG_R13, len(code))))
        assert p.get(output + 0x28, 'Q') == (store + end,)
        raw = bytes(p.vm.mem_read(store, end))
        assert raw == expected.payload
        entry, pointer = expected.entry_offset, expected.pointer_offset
        assert p.get(helper + 0x30, '4Q') == (cold_start, pointer - cold_start, pointer, 8)
        for name, offset in (('ET', entry), ('ETDATA', pointer)):
            assert p.get(s.symbols[name] + 0x18, 'Q') == (p.loaded + self.placement + offset,)
        assert [p.get(f + 8, 'Q')[0] for f in self.fixups] == [p.loaded + self.placement + n for n in (entry + 2, pointer)]
        return expected

    def resolve(self, expected):
        p, s, ctx = self.p, self.prep, self.ctx
        asm, = p.get(s.mc + 0xb8, 'Q')
        backend, object_writer, table, section = (p.reserve(n) for n in (0x60, 0x30, 0x30, 0xc0))
        p.put(asm, '4Q', s.mc, backend, 0, object_writer)
        p.put(backend, 'Q', p.base + BACKEND_VTABLE)
        p.put(object_writer, 'Q', table)
        # Supply the object writer's same-fragment predicate. Native LLVM evaluates the expression.
        callback = 0x8800000
        p.vm.mem_map(callback, 4096)
        p.vm.mem_write(callback, bytes.fromhex('c3'))
        p.put(table + 0x20, 'Q', callback)
        p.put(s.section + 8, 'Q', section)
        p.put(section + 0x30, 'B', 4)
        resolutions = []

        def same_fragment(vm, pc, size, data):
            symbol, fragment = vm.reg_read(x86.UC_X86_REG_R8), vm.reg_read(x86.UC_X86_REG_R9)
            assert symbol == s.symbols['ETDATA'] and fragment == s.section and p.get(symbol, 'Q') == (fragment,)
            resolutions.append(symbol)
            p.runtime_return(vm, 1)

        self.hooks.append(p.vm.hook_add(UC_HOOK_CODE, same_fragment, begin=callback, end=callback))
        p.put(p.frame + 0x280, 'Q', asm)
        address = p.loaded + self.placement + expected.pointer_offset
        if not any(lo <= address and address + 7 <= hi for lo, hi, _ in p.vm.mem_regions()):
            p.vm.mem_map(address & -4096, 4096)
        old = bytes(p.vm.mem_read(address, 8))
        try:
            span(p, CHECK_QUEUE, RESOLVED, ((x86.UC_X86_REG_RDX, 0), (x86.UC_X86_REG_RBX, p.frame + 0x2a0)))
            assert p.get(address, 'Q') == (p.loaded + self.handler,)
        finally:
            p.vm.mem_write(address, old)
        assert resolutions == [s.symbols['ETDATA']]
        output, = p.get(ctx + 0x20, 'Q')
        rows = []
        for offset in (0xf0, 0xd8):
            lo, hi = p.get(output + offset, '2Q')
            assert hi == lo + FIXUP_SIZE
            vtable, *row = p.get(lo, 'Q6IQ')
            assert vtable == p.base + FIXUP_VTABLE
            rows.append(tuple(row))
        assert tuple(rows) == (expected.jump_relocation, expected.pointer_relocation)
        return rows

    def detach(self):
        for hook in self.prep.hooks + self.hooks:
            self.p.vm.hook_del(hook)


def emit_case(p, case, placement, code, relocator, after_relocation=None):
    order = case['function_order']
    bounds = fragment_bounds(order, case['blocks'], len(code))
    layout = HandlerLayout(p, order, placement)
    symbols, relative, details = {}, {}, {}
    body = code
    if layout.rvas:
        last = case['blocks'][-1]
        tail = last['function']
        hot, (cold_start, old_end) = bounds[tail]
        assert last['fragment'] == 1 and old_end == len(code)
        pair = layout.append(code, cold_start)
        jump_row, pointer_row = layout.resolve(pair)
        body = pair.payload
        bounds[tail] = hot, (cold_start, pair.pointer_offset)
        symbols[layout.rva] = layout.prep.symbols['ET']
        relative[layout.rva] = pair.entry_offset
        details.update(owner_rva=layout.rva, handler_rva=layout.handler, entry_rva=placement + pair.entry_offset,
                       pointer_rva=placement + pair.pointer_offset, last_cold_function=tail, previous_cold_end=old_end,
                       extended_cold_end=pair.pointer_offset, jump_relocation=jump_row, pointer_relocation=pointer_row)
    layout.detach()
    writer = Writer(p, order, bounds, placement, body, arena=0x8400000, bound_symbols=symbols)
    native = writer.emit()
    headers = {}
    for r, item in p.aggregates.items():
        header = bytes.fromhex(p.sources[r][0]['header'])
        if item['kind'] == 4:
            header += struct.pack('<4I', item['handler'], *item['language_words'])
        headers[r] = header
    assert native == append_fragment_unwind(body, bounds, headers, relative) and not writer.diagnostics
    if symbols:
        _, meta_end, _, _ = native.metadata_ranges[order.index(layout.rva)]
        handler_word = meta_end - 16
        assert handler_word in native.word_offsets and struct.unpack_from('<I', native.payload, handler_word) == (pair.entry_offset,)
        details['handler_word_offset'] = handler_word
        runs = []
        for static in (False, True):
            base = 0 if static else p.loaded
            relocator.initial_bytes, relocator.offsets, relocator.regions = native.payload, native.word_offsets, native.metadata_ranges
            relocator.checks, relocator.outside = [], []
            accepted, actual = relocator.apply((jump_row,), (pointer_row,), base, base + placement, static=static,
                                               exception=1, body=native.payload)
            portable = bytearray(native.payload)
            ranges = [row[i:i+2] for row in native.metadata_ranges for i in (0, 2)]
            checked = rebase_static_exception_words(portable, native.word_offsets, ranges, placement) if static else ()
            assert accepted and apply_runtime_relocations(portable, (jump_row,), (pointer_row,), base, base + placement, static=static)
            assert actual == bytes(portable) and actual[:len(code)] == code
            assert [word for _, word in relocator.checks] == list(checked) and not relocator.outside
            if static:
                assert actual[pair.entry_offset] == 0xe9 and actual[pair.entry_offset + 5] == 0x90
                details['rebased_handler_rva'], = struct.unpack_from('<I', actual, handler_word)
                assert details['rebased_handler_rva'] == placement + pair.entry_offset
            else:
                assert actual[pair.entry_offset:pair.entry_offset + 2] == bytes.fromhex('ff25')
            reached = jump_target(actual, pair.entry_offset, p.loaded, placement, layout.handler)
            runs.append(dict(static=static, suffix=actual[len(code):len(body)].hex(), reached_rva=reached - p.loaded,
                             checked_unwind_rvas=len(checked), image_sha256=digest(actual)))
            if after_relocation is not None:
                after_relocation(case, placement, p.loaded, static, actual, native.metadata_ranges, details)
        details['relocated'] = runs
    return dict(eighths=case['eighths'], placement_rva=placement, source_base=p.loaded, code_bytes=len(code),
                prefix_sha256=digest(code), before_relocation_suffix=body[len(code):].hex(),
                unwind_bytes=len(native.payload) - len(body), relative_metadata_sha256=digest(native.payload[len(body):]),
                metadata_ranges=native.metadata_ranges, **details)


def compare(image, encoder, *, after_relocation=None):
    previous = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    inputs = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert previous['sha256'] == inputs['sha256'] == REFERENCE_SHA256
    d = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    rows = list(U32X3.iter_unpack(image.get_data(d.VirtualAddress, d.Size)))
    sources = source_records(image, rows, {int(k): v['end_rva'] for k, v in inputs['source'].items()})
    mapped, relocator = image.get_memory_mapped_image(), StaticExceptionProbe(image)
    cases, output = {c['eighths']: c for c in previous['cases']}, []

    def finish(eighths, placement, code, functions, blocks):
        case = cases[eighths]
        i = next(i for i, pl in enumerate(case['placements']) if pl['placement_rva'] == placement)
        assert blocks == case['blocks'] and digest(code) == case['placements'][i]['linked_sha256']
        p = Intake(image, BASES[i], mapped, rows, case['function_order'], sources)
        p.run()
        output.append(emit_case(p, case, placement, code, relocator, after_relocation))
        del p
        gc.collect()

    assert json.loads(json.dumps(link_region(image, encoder, after_section=finish))) == previous
    return dict(sha256=REFERENCE_SHA256, cases=output,
                scope=['Freshly linked solver prefix, original reader, first-use preparation, reference classification and data lowering',
                       'Native x86 encoder, placement and append resume at the measured end of the ordinary code and its last cold fragment',
                       'Original fixup resolver and static-mode unwind emitter consume the same live label. The object-writer same-fragment predicate is supplied',
                       'Native relocation consumes both rows and the complete static exception-word arrays. One CPU instruction verifies each landing',
                       'CPU replay ends at the original handler entry. Windows exception dispatch is a separate comparison'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temp:
        result = compare(image, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
