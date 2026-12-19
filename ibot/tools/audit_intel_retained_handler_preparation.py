"""Follow Intel's post-pass handler lookup, first-use jump and function-data lowering on retained PE functions."""

import argparse
import gc
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_basic_unwind_metadata import PREPARE_GS
from .audit_intel_fh4_type_data import CACHE
from .audit_intel_function_data import EXIT, LOWER, OTHER_POINTER_DATA
from .audit_intel_icp_builders import OPCODE_INDEX, OPCODE_TEXT, REGISTER_DESCS, REGISTER_TEXT
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_multiblock import MAKE_LABEL
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_unwind_emission import register_writers, writer_span
from .audit_intel_retained_unwind_intake import Intake, U32X3, source_records


GATE, VISIT, DISPATCH, FINISH = 0x150e38, 0x151017, 0x1512ce, 0x151412
MALLOC, REALLOC, FREE, COPY = 0x170a900, 0x170b620, 0x1708ba0, 0x203ad0
RANGES = {
    'exception_option_and_function_index': (GATE, 0x150eaf),
    'find_nonzero_kind_and_call_preparer': (0x1511f0, 0x1512d1),
    'publish_prepared_block': (0x151365, 0x1513cc),
    'choose_existing_function_or_handler_cache': (0x11f1c9, 0x11f23a),
    'create_pointer_record_on_cache_miss': (0x11b743, 0x11b7d8),
    'create_jump_label': (0x11b814, 0x11b847),
    'bind_jump_and_cache_handler': (0x11bdd3, 0x11be0f),
    'select_output_vectors_for_function_data': (0x15269e, 0x1526ba),
}


def vector(p, address):
    first, last, limit = p.get(address, '3Q')
    assert first <= last <= limit and not (last - first) % 8
    return p.get(first, f'{(last - first) // 8}Q') if first < last else ()


def single_instruction(p, block):
    first, end, cap = p.get(block, '3Q')
    assert end == first + 32 and end <= cap
    opcode, _, _, operands, count, capacity = p.get(first, '2I2Q2I')
    assert 0 < count <= capacity
    return opcode, [p.get(operands + i * 16, 'B7xQ') for i in range(count)]


class Preparation:
    def __init__(self, p, order, placement, static, prefix_count, asm_flag):
        self.p, self.order, self.asm_flag = p, order, asm_flag
        p.vm.mem_write(p.frame, bytes(0x1000))
        self.bc, self.ctx, _, self.writers = register_writers(p, placement, static=static)
        self.arena = 0x8100000
        p.vm.mem_map(self.arena, 0x10000)
        self.mc, assembler, expressions, self.section = (p.reserve(s) for s in (0x240, 0x180, 0xc0, 0x30))
        p.put(self.bc + 0x360, 'Q', self.mc)
        p.put(self.mc + 0xb8, 'Q', assembler)
        p.put(self.mc + 0xe8, '2Q', expressions, expressions + 0xc0)
        p.put(assembler + 0x12, 'B', asm_flag)
        p.put(self.ctx + 0x218, 'Q', self.section)
        self.all_blocks, self.extra_blocks = self.ctx + 0x228, self.ctx + 0x290
        self.labels, self.descriptors = self.ctx + 0x338, self.ctx + 0x368
        for tree in (self.labels, self.descriptors, p.base + CACHE):
            head = p.reserve(0x38)
            put_address_tree(p, head, ())
            p.put(tree, '2Q', head, 0)
        self.prefix = tuple(p.reserve(0x20) for _ in range(prefix_count))
        if self.prefix:
            storage = p.reserve(8 * prefix_count)
            p.put(storage, f'{prefix_count}Q', *self.prefix)
            p.put(self.all_blocks, '3Q', storage, storage + len(self.prefix) * 8, storage + len(self.prefix) * 8)
        p.put(p.frame + 0x278, 'Q', self.all_blocks)
        p.put(p.frame + 0x298, 'Q', self.descriptors)
        self.symbols, self.heap, self.hooks = {}, {}, []
        for site, callback in ((VISIT, self.visit), (DISPATCH, self.dispatch), (MAKE_LABEL, self.label),
                               *((r, self.memory) for r in (MALLOC, REALLOC, FREE, COPY))):
            self.hooks.append(p.vm.hook_add(UC_HOOK_CODE, callback, begin=p.base + site, end=p.base + site))

    def functions(self, extra=()):
        p = self.p
        addresses = [p.loaded + r for r in (*self.order, *extra)]
        p.vm.mem_write(self.arena, bytes(0x480 * (len(addresses) + 1)))
        owners = put_address_tree(p, self.arena, [(a, 0) for a in addresses], stride=0x480)
        p.put(self.bc + 0xb0, '2Q', self.arena, len(addresses))
        for a, owner in owners.items():
            p.put(owner + 0x60, 'Q', a)
            p.put(owner + 0xa0, 'Q', self.bc)
        self.owners = {a - p.loaded: v for a, v in owners.items()}

    def visit(self, vm, pc, size, data):
        p = self.p
        self.visits.append(p.get(vm.reg_read(x86.UC_X86_REG_R14) + 0x88, 'Q')[0] - p.loaded)

    def dispatch(self, vm, pc, size, data):
        p = self.p
        owner, pair = vm.reg_read(x86.UC_X86_REG_R8), vm.reg_read(x86.UC_X86_REG_R9)
        r = p.get(owner + 0x60, 'Q')[0] - p.loaded
        assert owner == self.owners[r] and p.get(pair, 'Q') == (p.objects[r],)
        assert vm.reg_read(x86.UC_X86_REG_RCX) == self.writers[4]
        assert p.get(vm.reg_read(x86.UC_X86_REG_RAX) + 0x18, 'Q') == (p.base + PREPARE_GS,)
        self.calls.append(r)

    def label(self, vm, pc, size, data):
        p = self.p
        assert vm.reg_read(x86.UC_X86_REG_RCX) == self.mc
        text, = p.get(vm.reg_read(x86.UC_X86_REG_RDX), 'Q')
        name = p.image.get_string_at_rva(text - p.base).decode()
        assert name not in self.symbols
        self.symbols[name] = p.reserve(0x48)
        p.runtime_return(vm, self.symbols[name])

    def memory(self, vm, pc, size, data):
        p = self.p
        site = pc - p.base
        a, b, n = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        if site == COPY:
            if n:
                vm.mem_write(a, bytes(vm.mem_read(b, n)))
            result = a
        elif site == FREE:
            if a:
                self.heap.pop(a)
                p.allocations.remove(a)
            result = 0
        else:
            length = a if site == MALLOC else b
            result = p.reserve(length)
            self.heap[result] = length
            if site == REALLOC and a:
                vm.mem_write(result, bytes(vm.mem_read(a, min(length, self.heap.pop(a)))))
                p.allocations.remove(a)
        p.runtime_return(vm, result)

    def walk(self, enabled):
        p = self.p
        opts, = p.get(p.base + OPTIONS_GLOBAL, 'Q')
        gate, = p.get(opts + 0x358, 'Q')
        p.put(gate + 0x30, 'I', enabled)
        self.visits, self.calls = [], []
        before = len(vector(p, self.extra_blocks))
        writer_span(p, GATE, FINISH)
        expected = sorted(r for r, item in p.aggregates.items() if item['kind'] == 4)
        assert self.visits == (sorted(self.owners) if enabled else [])
        assert self.calls == (expected if enabled else [])
        return dict(visited=len(self.visits), dispatched=self.calls, blocks_added=len(vector(p, self.extra_blocks)) - before)

    def empty(self):
        p = self.p
        assert not self.symbols and not p.read_index(p.base + CACHE) and not vector(p, self.extra_blocks)
        assert vector(p, self.all_blocks) == self.prefix
        assert all(p.get(owner + 0x10, '3Q') == (0, 0, 0) for owner in self.owners.values())
        assert all(p.get(p.objects[r] + 0x28, 'Q') == (0,) for r in self.calls)

    def lower(self, owner):
        p = self.p
        p.vm.mem_write(p.frame + 0x230, bytes(0x50))
        p.put(p.frame + 0x240, 'Q', p.frame + 0x250)
        p.put(p.frame + 0x3b8, 'Q', owner - 0x28)
        p.put(p.frame + 0x278, '3Q', self.all_blocks, self.labels, self.extra_blocks)
        for reg, value in ((x86.UC_X86_REG_R12, p.frame + 0x230), (x86.UC_X86_REG_R13, p.frame + 0x2a0),
                           (x86.UC_X86_REG_R14, p.frame + 0x2a0), (x86.UC_X86_REG_R15, p.frame + 0x1e8),
                           (x86.UC_X86_REG_XMM6, 0)):
            p.vm.reg_write(reg, value)
        writer_span(p, LOWER, EXIT)

    def verify_pair(self, r, handler):
        p, names = self.p, self.symbols
        owner = self.owners[r]
        jump, = vector(p, self.extra_blocks)
        assert list(names) == ['ETDATA', 'EHSymbol', 'ET']
        assert p.get(jump + 0x68, '2Q') == (owner, names['ET'])
        assert p.get(p.objects[r] + 0x28, 'Q') == (names['ET'],)
        assert p.read_index(p.base + CACHE) == ((p.loaded + handler, names['ET']),)
        assert p.get(names['EHSymbol'] + 8, 'I') == (0x1000,)
        assert p.get(names['EHSymbol'] + 0x18, 'Q') == (p.loaded + handler,)
        record, last, cap = p.get(owner + 0x10, '3Q')
        assert last == record + 48 and last <= cap
        assert p.get(record, 'B7x5Q') == (3, names['EHSymbol'], 0, 0, 0, names['ETDATA'])
        opcode, ops = single_instruction(p, jump)
        assert opcode == 0x7a4 and len(ops) == 5
        assert ops[:3] == [(1, 58), (2, 1), (1, 0)] and ops[3][0] == 5 and ops[4] == (1, 0)
        expected_expr = (2, self.asm_flag << 16, 0)
        assert p.get(ops[3][1], 'B3xI2Q') == (*expected_expr, names['ETDATA'])
        assert vector(p, self.all_blocks) == (*self.prefix, jump)

        # Clear just the consumer's binding. It has to reacquire ET from the original address cache.
        p.put(p.objects[r] + 0x28, 'Q', 0)
        hit = self.walk(True)
        assert p.get(p.objects[r] + 0x28, 'Q') == (names['ET'],)
        assert vector(p, self.extra_blocks) == (jump,) and p.get(owner + 0x10, '3Q') == (record, last, cap)
        self.lower(owner)
        again, data = vector(p, self.extra_blocks)
        assert again == jump and data != jump and vector(p, self.all_blocks) == (*self.prefix, jump, data)
        assert p.get(data + 0x68, '2Q') == (owner, names['ETDATA'])
        data_opcode, data_ops = single_instruction(p, data)
        assert data_opcode == OTHER_POINTER_DATA and len(data_ops) == 1 and data_ops[0][0] == 5
        assert p.get(data_ops[0][1], 'B3xI2Q') == (*expected_expr, names['EHSymbol'])
        assert p.get(names['ETDATA'], 'Q') == (self.section,)
        assert dict(p.read_index(self.labels))[names['ETDATA']] == data
        desc = dict(p.read_index(self.descriptors))
        assert set(desc) == {jump, data}
        assert p.get(desc[data], 'B3xI') == (1, 8)
        ordinals = [p.get(desc[block] + 0x30, 'Q')[0] for block in (jump, data)]
        assert ordinals == [len(self.prefix), len(self.prefix) + 1]
        return dict(warm=hit, owner_rva=r, handler_rva=handler, absolute_word=p.get(names['EHSymbol'] + 0x18, 'Q')[0],
                    allocated_labels=list(names), bound_label='ET', jump_opcode=opcode, base_register=ops[0][1],
                    jump_reference='ETDATA', record_kind=3, data_opcode=data_opcode, data_reference='EHSymbol',
                    expression_flags=expected_expr[1], descriptor_ordinals=ordinals, data_unit_bytes=8)

    def compare(self):
        p = self.p
        gs = [(r, v['handler']) for r, v in p.aggregates.items() if v['kind'] == 4]
        assert len(gs) <= 1
        self.functions()
        disabled = self.walk(False)
        self.empty()
        result = dict(disabled=disabled)
        if gs:
            r, handler = gs[0]
            assert handler not in self.order
            self.functions((handler,))
            result['registered_control'] = self.walk(True)
            self.empty()
            self.functions()
        result['first_use'] = self.walk(True)
        if gs:
            result.update(self.verify_pair(r, handler))
        else:
            self.empty()
        return result


def compare(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[GATE], 1) == OPTIONS_GLOBAL and code[DISPATCH].op_str == 'qword ptr [rax + 0x18]'
    assert image.get_string_at_rva(OPCODE_TEXT + image.get_dword_at_rva(OPCODE_INDEX + 4 * 0x7a4)) == b'JMP64m'
    assert image.get_string_at_rva(REGISTER_TEXT + image.get_dword_at_rva(REGISTER_DESCS + 24 * 58)) == b'RIP'
    previous = json.loads((EVIDENCE / 'retained-unwind-intake.json').read_bytes())
    linked = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    assert previous['sha256'] == linked['sha256'] == REFERENCE_SHA256
    d = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    rows = list(U32X3.iter_unpack(image.get_data(d.VirtualAddress, d.Size)))
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert source['sha256'] == REFERENCE_SHA256
    sources = source_records(image, rows, {int(k): v['end_rva'] for k, v in source['source'].items()})
    mapped, cases = image.get_memory_mapped_image(), []
    for case in linked['cases']:
        order = case['function_order']
        for i, loaded in enumerate(BASES):
            for static in (False, True):
                p = Intake(image, loaded, mapped, rows, order, sources)
                assert p.run() == {r: previous['indexed_objects'][str(r)] for r in order if sources[r]}
                fixture = Preparation(p, order, case['placements'][i]['placement_rva'], static, 3 * i, i)
                cases.append(dict(eighths=case['eighths'], source_base=loaded, static=static, prefix_blocks=3 * i,
                                  assembler_variant=i, **fixture.compare()))
                del fixture, p
                gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                scope=['Original exception-option gate, retained-owner traversal, writer lookup and virtual preparation call',
                       'Native cache, MC instruction construction and function-data lowering share the same live objects',
                       'Temporary symbol allocation, heap allocation and byte copying are supplied. Prefix-block counts are placement controls',
                       'The two additional blocks are traced to writer lists and descriptor ordinals. Final physical placement is separate'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    result = compare(args.dll, pefile.PE(data=data, fast_load=True))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
