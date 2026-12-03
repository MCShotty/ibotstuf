"""Follow Intel's retained solver unwind objects through registry dispatch and final fragment emission."""

import argparse
import gc
import hashlib
from itertools import groupby
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.windows_unwind import PlainUnwindImage, append_fragment_unwind
from . import audit_intel_exception_writer_registry as registry
from .audit_intel_basic_unwind_metadata import EMIT_GS, EMIT_PLAIN, PREPARE_GS
from .audit_intel_exception_writer_dispatch import EMIT_CALL
from .audit_intel_fh4_type_data import CACHE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_linked_sections import compare as link_region
from .audit_intel_retained_unwind_intake import Intake, U32X3, source_records
from .audit_intel_thunk_function_records import RECORD_SIZE
from .audit_intel_x86_native_decode import RETURN, STACK
from .llvm19_mc import build_encoder
from .profiled_plain_unwind import DONE, START


def fragment_bounds(order, blocks, size):
    starts = [(key, next(group)['offset']) for key, group in groupby(blocks, key=lambda b: (b['function'], b['fragment']))]
    limits = [pos for _, pos in starts[1:]] + [size]
    spans = {key: (start, end) for (key, start), end in zip(starts, limits, strict=True)}
    assert len(spans) == len(starts) and all(a < b for a, b in spans.values())
    return {r: (spans[r, 0], spans.get((r, 1))) for r in order}


def writer_span(p, start, end):
    p.vm.reg_write(x86.UC_X86_REG_RBP, p.frame)
    p.vm.reg_write(x86.UC_X86_REG_RSP, STACK + 0x10000)
    p.vm.emu_start(p.base + start, p.base + end, count=1_000_000)
    assert p.vm.reg_read(x86.UC_X86_REG_RIP) == p.base + end


def register_writers(p, placement, *, static=True):
    bc, context, output, container = (p.reserve(s) for s in (0x400, 0x410, 0x380, 0x1a8))
    p.put(container + 0x198, 'Q', p.tracker)
    for offset, value in ((0x288, container), (0x220, bc), (0x2a8, p.loaded + placement),
                          (0x90, p.loaded), (0x20, output)):
        p.put(context + offset, 'Q', value)
    for offset in (0x70, 0x1d0, 0x3e0):
        p.put(p.frame + offset, 'Q', context)
    opts, = p.get(p.base + OPTIONS_GLOBAL, 'Q')
    enabled, mode = p.reserve(0x38), p.reserve(0x38)
    p.put(opts + 0x358, '2Q', enabled, mode)
    p.put(enabled + 0x30, 'I', 1)
    p.put(mode + 0x30, 'B', static)
    head, buckets = p.reserve(0x30), p.reserve(128)
    p.put(head, '2Q', head, head)
    p.put(buckets, '16Q', *([head] * 16))
    p.put(context + 0x390, 'f4x7Q', 1., head, 0, buckets, buckets + 128, buckets + 128, 7, 8)
    writer_span(p, registry.REGISTER, registry.DONE)
    writers, node = {}, p.get(head, 'Q')[0]
    while node != head:
        kind, = p.get(node + 0x10, 'I')
        writers[kind], = p.get(node + 0x18, 'Q')
        node, = p.get(node, 'Q')
    assert set(writers) == set(range(8))
    return bc, context, output, writers


class Writer:
    def __init__(self, probe, order, bounds, placement, code, *, arena=0x8100000, bound_symbols=None):
        self.p, self.vm = probe, probe.vm
        p = probe
        self.order, self.placement, self.code = order, placement, code
        loaded = p.loaded
        self.vm.mem_write(p.frame, bytes(0x1000))
        self.vm.mem_map(arena, 0x10000)
        self.payload = arena + 0x4000
        self.capacity = len(code) + 0x1000
        assert self.payload + self.capacity <= arena + 0x10000
        bc, context, self.writer, writers = register_writers(p, placement)

        # Intel's writer consumes one layout row per function and indexes it from the primary block.
        functions = put_address_tree(p, arena, [(loaded + r, 0) for r in order], stride=0x480)
        p.put(bc + 0xb0, '2Q', arena, len(order))
        self.records = p.reserve(RECORD_SIZE * len(order))
        first, helpers = p.reserve(8 * len(order)), p.reserve(0x58 * len(order))
        block_keys = []
        for i, r in enumerate(order):
            owner = functions[loaded + r]
            p.put(owner + 0x60, 'Q', loaded + r)
            p.put(owner + 0xa0, 'Q', bc)
            p.put(owner + 0x410, 'Q', first + 8 * i)
            block = arena + 0x3000 + 32 * i
            p.put(first + 8 * i, 'Q', block)
            block_keys.append((block, i))
            hot, cold = bounds[r]
            extents = (hot, cold or (0, 0))
            row = self.records + i * RECORD_SIZE
            p.put(row + 8, 'I', r)
            p.put(row + 0x38, '4I', *extents[0], *extents[1])
            for j, (lo, hi) in enumerate(extents):
                p.put(helpers + i * 0x58 + 0x20 + j * 16, '2Q', lo, hi - lo)
        index, blocks = (p.reserve(0x38 * (len(order) + 1)) for _ in range(2))
        put_address_tree(p, index, [(r, i) for i, r in enumerate(order)], stride=0x38)
        put_address_tree(p, blocks, block_keys, stride=0x38)
        end = self.records + len(order) * RECORD_SIZE
        p.put(self.writer + 0x50, '5Q', index, len(order), self.records, end, end)
        p.put(context + 0x40, '2Q', blocks, len(order))
        p.put(context + 0x28, 'Q', helpers)
        self.refs = p.reserve(0x300)
        self.symbols = {}
        for r, item in p.aggregates.items():
            if item['kind'] == 4:
                if bound_symbols is None:
                    symbol, cache = p.reserve(0x30), p.reserve(0x80)
                    put_address_tree(p, cache, [(loaded + item['handler'], symbol)], stride=0x38)
                    p.put(p.base + CACHE, '2Q', cache, 1)
                    self.prepare_gs(writers[4], functions[loaded + r], self.source_pair(r))
                else:
                    symbol = bound_symbols[r]
                self.symbols[r] = symbol
                assert p.get(p.objects[r] + 0x28, 'Q') == (symbol,)
        for rva, callback in ((EMIT_CALL, self.dispatch), (0x203a30, self.memory), (0x203ad0, self.memory),
                              (0x94010, self.diagnostic), (0x5a290, self.end_diagnostic)):
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=p.base + rva, end=p.base + rva)

    def source_pair(self, rva):
        p = self.p
        head, = p.get(p.tracker, 'Q')
        node, = p.get(head + 8, 'Q')
        while node != head:
            address, = p.get(node + 0x20, 'Q')
            if address == p.loaded + rva:
                return node + 0x28
            node, = p.get(node if p.loaded + rva < address else node + 0x10, 'Q')
        raise KeyError(rva)

    def prepare_gs(self, writer, owner, pair):
        p = self.p
        sp = STACK + 0x10008
        p.put(sp, 'Q', RETURN)
        self.vm.reg_write(x86.UC_X86_REG_RSP, sp)
        result = p.reserve(24)
        for reg, val in ((x86.UC_X86_REG_RCX, writer), (x86.UC_X86_REG_RDX, result),
                         (x86.UC_X86_REG_R8, owner), (x86.UC_X86_REG_R9, pair)):
            self.vm.reg_write(reg, val)
        self.vm.emu_start(p.base + PREPARE_GS, RETURN, count=50000)
        assert self.vm.reg_read(x86.UC_X86_REG_RIP) == RETURN and p.get(result, '3Q') == (0, 0, 0)

    def dispatch(self, vm, pc, size, data):
        p = self.p
        address, = p.get(vm.reg_read(x86.UC_X86_REG_R8) + 0x60, 'Q')
        r = address - p.loaded
        assert vm.reg_read(x86.UC_X86_REG_R9) == self.source_pair(r)
        method = vm.reg_read(x86.UC_X86_REG_RAX) - p.base
        assert method == (EMIT_GS if r in self.symbols else EMIT_PLAIN)
        self.called.append(r)

    def memory(self, vm, pc, size, data):
        dest, src, n = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        if n:
            value = bytes([src & 255]) * n if pc == self.p.base + 0x203a30 else bytes(vm.mem_read(src, n))
            vm.mem_write(dest, value)
        self.p.runtime_return(vm, dest)

    def diagnostic(self, vm, pc, size, data):
        p = self.p
        return_pc, = p.get(vm.reg_read(x86.UC_X86_REG_RSP), 'Q')
        assert return_pc == p.base + 0x11d89d
        self.diagnostics.append(self.called[-1])
        obj = vm.reg_read(x86.UC_X86_REG_RCX)
        p.put(obj + 0x29, 'B', 0)
        p.runtime_return(vm, obj)

    def end_diagnostic(self, vm, pc, size, data):
        self.p.runtime_return(vm, vm.reg_read(x86.UC_X86_REG_RCX))

    def emit(self, targets=None):
        p = self.p
        if targets is None:
            targets = {r: p.get(symbol + 0x18, 'Q')[0] - p.loaded for r, symbol in self.symbols.items()}
        else:
            for r, addr in targets.items():
                p.put(self.symbols[r] + 0x18, 'Q', p.loaded + addr)
        self.vm.mem_write(self.payload, self.code)
        p.put(self.writer + 0x20, '3Q', self.payload, self.payload + len(self.code), self.payload + self.capacity)
        p.put(self.writer + 0x38, '3Q', self.refs, self.refs, self.refs + 0x300)
        self.called, self.diagnostics = [], []
        writer_span(p, START, DONE)
        assert self.called == [r for r in self.order if r in p.objects]
        assert self.diagnostics == [r for r in self.called if r in targets and targets[r] < self.placement]
        begin, end = p.get(self.writer + 0x20, '2Q')
        lo, hi = p.get(self.writer + 0x38, '2Q')
        ranges = tuple(p.get(self.records + i * RECORD_SIZE + 0x58, '4I') for i in range(len(self.order)))
        assert p.get(p.frame + 0x3c0, 'Q') == (end - begin,)
        return PlainUnwindImage(bytes(self.vm.mem_read(begin, end - begin)), p.get(lo, f'{(hi-lo)//4}I'), ranges)


def compare_section(p, case, placement, code, blocks):
    order = case['function_order']
    bounds = fragment_bounds(order, blocks, len(code))
    writer = Writer(p, order, bounds, placement, code)
    headers, original = {}, {}
    for r, observed in p.aggregates.items():
        raw = bytes.fromhex(p.sources[r][0]['header'])
        if observed['kind'] == 4:
            raw += struct.pack('<4I', observed['handler'], *observed['language_words'])
            original[r] = observed['handler']
        headers[r] = raw
    controls = [('original', original)]
    if original:
        controls.append(('above_section_control', {r: placement + len(code) + 0x1000 for r in original}))
    runs = []
    for name, targets in controls:
        actual = writer.emit(targets)
        relative = {r: addr - placement for r, addr in targets.items()}
        assert actual == append_fragment_unwind(code, bounds, headers, relative)
        rebased = bytearray(actual.payload)
        for at in actual.word_offsets:
            value, = struct.unpack_from('<I', rebased, at)
            struct.pack_into('<I', rebased, at, (value + placement) & 0xffffffff)
        records = []
        for r, (hot, end, cold, cold_end) in zip(order, actual.metadata_ranges, strict=True):
            if r not in headers:
                assert (hot, end, cold, cold_end) == (0, 0, 0, 0)
                continue
            assert cold_end == hot
            hot_row = U32X3.unpack_from(rebased, hot)
            assert hot_row[:2] == tuple(v + placement for v in bounds[r][0]) and hot_row[2] == placement + hot + 12
            if r in targets:
                assert struct.unpack_from('<4I', rebased, end - 16) == (targets[r], *p.aggregates[r]['language_words'])
            cold_row = None
            if cold < hot:
                cold_row = U32X3.unpack_from(rebased, cold)
                begin_cold, end_cold = bounds[r][1]
                assert cold_row == (placement + begin_cold, placement + end_cold, placement + cold + 12)
                assert rebased[cold + 12:hot] == bytes((0x21, 0, 0, headers[r][3]))
                assert U32X3.unpack_from(rebased, cold + 16) == hot_row
            records.append(dict(function=r, hot=hot_row, cold=cold_row))
        runs.append(dict(binding=name, handler_rvas=targets, diagnostics=writer.diagnostics,
                         reference_offsets=actual.word_offsets, bounds=actual.metadata_ranges, records=records,
                         metadata_hex=rebased[len(code):].hex(), image_sha256=hashlib.sha256(rebased).hexdigest()))
    return dict(placement_rva=placement, code_bytes=len(code), runs=runs)


def compare(image, encoder):
    prior = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    intake = json.loads((EVIDENCE / 'retained-unwind-intake.json').read_bytes())
    assert prior['sha256'] == intake['sha256'] == REFERENCE_SHA256
    d = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    rows = list(U32X3.iter_unpack(image.get_data(d.VirtualAddress, d.Size)))
    extents = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())['source']
    sources = source_records(image, rows, {int(k): v['end_rva'] for k, v in extents.items()})
    mapped = image.get_memory_mapped_image()
    cases = {c['eighths']: c for c in prior['cases']}
    outputs = []

    def emit(eighths, placement, code, functions, blocks):
        case = cases[eighths]
        i = next(i for i, pl in enumerate(case['placements']) if pl['placement_rva'] == placement)
        assert hashlib.sha256(code).hexdigest() == case['placements'][i]['linked_sha256'] and blocks == case['blocks']
        p = Intake(image, BASES[i], mapped, rows, case['function_order'], sources)
        lifted = p.run()
        assert set(lifted) == {r for r in functions if sources[r]}
        assert all(item == intake['indexed_objects'][str(r)] for r, item in lifted.items())
        outputs.append(dict(eighths=eighths, **compare_section(p, case, placement, code, blocks)))
        del p
        gc.collect()

    assert json.loads(json.dumps(link_region(image, encoder, after_section=emit))) == prior
    return dict(sha256=REFERENCE_SHA256, cases=outputs,
                scope=['Freshly linked Intel solver code, complete source reader and original static-mode writer/append loop',
                       'Function bounds from the linked physical blocks; native registry lookup and GS preparation use live source objects',
                       'The GS symbol cache is supplied with a resolved address; both the source handler and an above-section address are tested',
                       'The diagnostic sink records calls; final RVA words are rebased modulo 2**32. No PE registration or exception dispatch in this comparison'])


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
