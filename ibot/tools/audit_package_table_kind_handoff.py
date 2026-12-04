"""Trace the stock PE decoder's switch classification and the table kinds reaching compiler sections."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RBP
import pefile
from unicorn import x86_const as x

from . import audit_intel_profiled_table_addressing as fixture
from . import audit_intel_zlib_compilation as zlib
from . import audit_package_mono_module_discovery as discovery
from .audit_intel_pass_dispatch import observe_instruction_ranges
from .pe_image_switches import image_tables, table_clips

WORKER, OPERAND, NON_REGISTER = 0x1a3400, 0x1a3bc4, 0x1a41a7
CLASSIFIER, CALL, RESULT, SIGNED_SLOT = 0x3a9130, 0x1a45c1, 0x1a45c3, 0x1a5219
KIND_LOOKUP, PUBLISH, STORED = 0x1a51b2, 0x1a51b8, 0x1a51be
TRIM = 0x1a5cca
COPY_READ, COPY_WRITE, COPIED = 0x1ab13f, 0x1ab0c1, 0x1ab0c4
SECTION_DEFAULT, SECTION_READ = 0x139cbe, 0x13a30b


def inspect_worker(dll, vendor):
    ranges = {
        'native_operand_gate': (0x1a3bb6, 0x1a3bce), 'table_classifier_return': (CALL, 0x1a45d7),
        'discard_non_pic_classifier_result': (0x1a4deb, 0x1a4dfc),
        'signed_word_and_base': (0x1a520c, 0x1a5220), 'publish_kind': (0x1a51a2, STORED),
        'trim_overlapping_words': (0x1a5c95, 0x1a5cce),
        'copy_source_kind': (0x1ab132, 0x1ab152), 'copy_destination_kind': (COPY_WRITE, COPIED),
        'read_section_kind': (0x13a30a, 0x13a30e),
    }
    code, checked = observe_instruction_ranges(dll, vendor, ranges)
    assert code[OPERAND].op_str == 'dword ptr [rax + 8], 2' and code[0x1a3bc8].operands[0].imm == NON_REGISTER
    assert code[RESULT].op_str == 'al, al' and code[0x1a45ce].op_str == 'eax, 3'
    assert code[0x1a45c5].operands[0].imm == 0x1a4df7 and code[0x1a45d1].operands[0].imm == 0x1a4d5a
    assert code[0x1a4df7].mnemonic == 'jmp' and code[0x1a4df7].operands[0].imm == 0x1a4770
    assert code[SIGNED_SLOT].mnemonic == 'movsxd' and code[SIGNED_SLOT].op_str == 'rdx, dword ptr [rdi]'
    assert code[PUBLISH].op_str == 'dword ptr [rax], 0' and code[COPY_READ].op_str == 'r15d, dword ptr [rax]'
    assert code[0x1a5c98].op_str == 'r14, r8' and code[TRIM].op_str == 'qword ptr [r15 + 8], rcx'
    assert code[COPY_WRITE].op_str == 'dword ptr [rax], r15d' and code[SECTION_READ].op_str == 'edi, dword ptr [rax + 0x18]'
    vendor.parse_data_directories(directories=[3])
    extent, = (r.struct for r in vendor.DIRECTORY_ENTRY_EXCEPTION if r.struct.BeginAddress == WORKER)
    data = vendor.get_data(WORKER, extent.EndAddress - WORKER)
    asm = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    asm.detail = True
    instructions = list(asm.disasm(data, WORKER))
    assert b''.join(i.bytes for i in instructions) == data
    lookup = code[KIND_LOOKUP].operands[0].imm
    calls = [i.address for i in instructions if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM
             and i.operands[0].imm == lookup]
    byte_calls = [WORKER + pos for pos in range(len(data) - 4) if data[pos] == 0xe8
                  and WORKER + pos + 5 + int.from_bytes(data[pos+1:pos+5], 'little', signed=True) == lookup]
    kind_local = [i.address for i in instructions if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RBP
                  and not op.mem.index and op.mem.disp == 0x20 for op in i.operands)]
    assert byte_calls == calls == [KIND_LOOKUP] and kind_local == [0x1a38a1, 0x1a51ae]
    return dict(ranges=checked, worker=[WORKER, extent.EndAddress], worker_sha256=zlib.sha(data),
                kind_map_accessor_calls=calls, kind_map_stack_references=kind_local)


class TableKindTrace(discovery.ModuleDiscovery):
    def __init__(self, vendor, module, loaded, filename, site=None):
        super().__init__(vendor, module, loaded, filename=filename)
        self.source_slots, self.destination_slots = {}, {}
        self.publications, self.copies, self.reads = [], [], []
        self.changed_slot_counts = {}
        self.trims = []
        self.worker_calls = self.defaults = 0
        self.pending_copy = None
        self.route = []
        self.watch((WORKER, KIND_LOOKUP, PUBLISH, STORED, COPY_READ, COPY_WRITE, COPIED, SECTION_DEFAULT, SECTION_READ),
                   self.observe_kind)
        self.watch((TRIM,), self.observe_trim)
        if site is not None:
            self.site = site
            self.watch((OPERAND, NON_REGISTER, CALL, RESULT), self.observe_dispatch)

    def observe_dispatch(self, vm, pc, size, site):
        frame = vm.reg_read(x.UC_X86_REG_RBP)
        inst, = self.get(frame + 0x2a0, 'Q')
        if self.get(inst + 0x50, 'Q')[0] - self.loaded != self.site:
            return
        if site == OPERAND:
            self.route.append(('operand', self.get(vm.reg_read(x.UC_X86_REG_RAX) + 8, 'I')[0]))
        elif site == NON_REGISTER:
            self.route.append(('non_register_path', True))
        elif site == CALL:
            self.route.append(('classifier_rva', vm.reg_read(x.UC_X86_REG_RAX) - self.base))
        else:
            self.route.append(('classifier_result', vm.reg_read(x.UC_X86_REG_AL)))

    def observe_trim(self, vm, pc, size, site):
        reg = vm.reg_read
        frame = reg(x.UC_X86_REG_RBP)
        jump = self.get(frame + 0x228, 'Q')[0] - self.loaded
        neighbor = self.get(frame + 0x78, 'Q')[0] - self.loaded
        address = reg(x.UC_X86_REG_R14) - self.loaded
        limit = reg(x.UC_X86_REG_R8) - self.loaded
        start, end = self.get(reg(x.UC_X86_REG_R15), '2Q')
        shortened = reg(x.UC_X86_REG_RCX)
        assert start <= shortened < end and (end - start) % 8 == (shortened - start) % 8 == 0
        before, after = (end - start) // 8, (shortened - start) // 8
        assert 0 < limit - address < before * 4 and after == (limit - address) // 4
        self.trims.append((self.owner, jump, address, neighbor, limit, before, after))

    def observe_kind(self, vm, pc, size, site):
        reg = vm.reg_read
        if site == WORKER:
            self.owner = reg(x.UC_X86_REG_RDX) - self.loaded
            self.worker_context = reg(x.UC_X86_REG_RCX)
            self.worker_calls += 1
        elif site == KIND_LOOKUP:
            assert reg(x.UC_X86_REG_RCX) == self.worker_context + 0x120
            self.jump = self.get(reg(x.UC_X86_REG_RDX), 'Q')[0] - self.loaded
        elif site == PUBLISH:
            frame = reg(x.UC_X86_REG_RBP)
            inst, = self.get(frame + 0x2a0, 'Q')
            assert self.get(inst + 0x50, 'Q') == (self.loaded + self.jump,)
            vector, = self.get(frame + 0x2b8, 'Q')
            lo, hi = self.get(vector, '2Q')
            assert hi >= lo and (hi - lo) % 8 == 0
            row = (self.owner, self.jump, reg(x.UC_X86_REG_R14) - self.loaded, (hi-lo)//8)
            self.source_slots[reg(x.UC_X86_REG_RAX)] = row
            self.publications.append(row)
        elif site == STORED:
            assert self.get(reg(x.UC_X86_REG_RAX), 'I') == (0,)
        elif site == COPY_READ:
            assert self.pending_copy is None
            field = reg(x.UC_X86_REG_RAX)
            row = self.source_slots[field]
            assert self.get(field - 8, 'Q') == (self.loaded + row[1],)
            assert self.get(reg(x.UC_X86_REG_RSI), 'Q') == (self.loaded + row[1],)
            self.pending_copy = field, row, self.get(field, 'I')[0]
        elif site == COPY_WRITE:
            old_field, row, kind = self.pending_copy
            field = reg(x.UC_X86_REG_RAX)
            assert field != old_field and reg(x.UC_X86_REG_R15D) == kind == 0
            assert self.get(field - 8, 'Q') == (self.loaded + row[1],)
            self.destination_slots[field] = row
            self.copies.append(row)
        elif site == COPIED:
            if self.pending_copy is not None:
                assert self.get(reg(x.UC_X86_REG_RAX), 'I') == (self.pending_copy[2],)
                self.pending_copy = None
        elif site == SECTION_DEFAULT:
            self.defaults += 1
        else:
            node = reg(x.UC_X86_REG_RAX)
            function_node, = self.get(discovery.BUILD_FRAME + 0x108, 'Q')
            owner = self.get(function_node + 0x20, 'Q')[0] - self.loaded
            jump = self.get(node + 0x10, 'Q')[0] - self.loaded
            row = self.destination_slots[node + 0x18]
            assert row[:2] == (owner, jump) and self.get(node + 0x18, 'I') == (0,)
            table = self.get(discovery.BUILD_FRAME + 0x348, 'Q')[0] - self.loaded
            vector, = self.get(discovery.BUILD_FRAME + 0xe0, 'Q')
            lo, hi = self.get(vector, '2Q')
            assert table == row[2] and hi >= lo and (hi-lo) % 8 == 0
            slots = (hi-lo)//8
            if slots != row[3]:
                self.changed_slot_counts[owner, jump] = row[3], slots
            self.reads.append((owner, jump, table, slots))


def follow(vendor, module, section, decoded, wire, name, loaded, *, site=None, include_tables=False):
    probe = TableKindTrace(vendor, module, loaded, name, site)
    result = discovery.replay_probe(probe, module, section, wire, decoded)
    early = [(t['owner'], t['jump'], t['table'], t['slots']) for t in result['compiler']['tables_after_frequency']]
    retained = set(result['compiler']['retained_table_jumps'])
    final = [row for row in early if row[1] in retained]
    assert probe.reads == early + final and probe.defaults == 0 and probe.pending_copy is None
    assert probe.worker_calls == result['workers']['admitted']['count']
    assert probe.copies == probe.publications
    original = {(f, j): (table, slots) for f, j, table, slots in probe.publications}
    assert len(original) == len(probe.publications)
    sizes = {key: slots for key, (_, slots) in original.items()}
    for owner, jump, address, neighbor, limit, before, after in probe.trims:
        assert original[owner, jump][0] == address and original[owner, neighbor][0] == limit
        assert sizes[owner, jump] == before
        sizes[owner, jump] = after
    assert all(sizes[f, j] == slots for f, j, _, slots in early)
    functions = {}
    for (owner, jump), table in original.items():
        functions.setdefault(owner, {})[jump] = table
    expected_sizes = {key: slots for key, (_, slots) in original.items()}
    for owner, sites in functions.items():
        for jump, _, slots in table_clips(sites):
            expected_sizes[owner, jump] = slots
    assert sizes == expected_sizes

    def digest(rows):
        return discovery.fingerprint(value for row in rows for value in row)['sha256']

    summary = dict(worker_calls=probe.worker_calls, published=len(probe.publications), copied=len(probe.copies),
                after_frequency=len(early), after_boundaries=len(final), section_reads=len(probe.reads),
                section_defaults=probe.defaults, published_sha256=digest(probe.publications),
                copied_sha256=digest(probe.copies), section_reads_sha256=digest(probe.reads),
                trim_writes=len(probe.trims), trim_writes_sha256=digest(probe.trims),
                trimmed_tables=sum(sizes[key] != slots for key, (_, slots) in original.items()),
                removed_slots=sum(slots - sizes[key] for key, (_, slots) in original.items()),
                changed_slot_counts=[(*key, *counts) for key, counts in sorted(probe.changed_slot_counts.items())],
                dispatch=probe.route)
    if include_tables:
        summary.update(publications=probe.publications, trims=probe.trims, retained=final)
    return summary


def adjacent_tables(directory, vendor, cc):
    source = fixture.FIXTURE.with_name('profiled_adjacent_tables.S')
    name = 'adjacent-tables.dll'
    inputs = tuple(range(144))

    def expected(n):
        return n + (11, 23, 37, 53)[n & 3]

    cases = []
    for same_owner in (False, True):
        for gap in range(4):
            flags = (f'-DSAME_OWNER={int(same_owner)}', f'-DGAP={gap}')
            module, raw, section, exports = fixture.compile_numerical_dll(directory, cc, name, source, '',
                                                                         flags=flags, preferred_base=fixture.BASES[0])
            decoded = discovery.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            wire, profile, _ = fixture.measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in inputs],
                                                       filename=name, trace_factory=fixture.InstructionPaths)
            limits = dict(discovery.exception_function_extents(module, section))
            tables, clipped = image_tables(module, module.get_memory_mapped_image(), limits, decoded[0], ())
            portable = sorted((t.owner, t.jump, t.address, len(t.targets)) for t in tables.values())
            runs = []
            for loaded in fixture.BASES:
                mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded)
                cpu, _ = fixture.hardware_paths(directory, mapped, exports['driver'], inputs, expected, fixture_base=loaded)
                profile.compare(cpu)
                runs.append(follow(vendor, module, section, decoded, wire, name, loaded, include_tables=True))
            first, second = runs
            assert first == second and len(portable) == len(first['retained']) == 2
            assert portable == first['retained']
            a, b = first['publications']
            assert (a[0] == b[0]) == same_owner and b[2] - a[2] == 8 + gap
            assert a[3] > 2 and b[3] == 4 and (a[1], b[1]) == tuple(decoded[-1])
            assert clipped == ([(a[1], a[3], 2)] if same_owner else [])
            assert len(first['trims']) == int(same_owner)
            cases.append(dict(same_function=same_owner, padding_bytes=gap, pe_sha256=zlib.sha(raw),
                              profile_sha256=zlib.sha(wire), arithmetic_calls=len(inputs), paths_sha256=profile.digest(),
                              reads=first['section_reads'], published=first['publications'],
                              trims=first['trims'], registered=portable))
    return cases


def audit(dll, tables, members, cc):
    assert zlib.sha(dll.read_bytes()) == zlib.REFERENCE_SHA256
    vendors = dll.resolve().parent.parent
    vendor, module, raw, section, decoded = zlib.program_inputs(dll, vendors/zlib.MODULE_SHA256[:16]/zlib.MODULE)
    static = inspect_worker(dll, vendor)
    wire = zlib.verified_workload_profile(raw)
    runs = [follow(vendor, module, section, decoded, wire, zlib.MODULE, base) for base in zlib.BASES]
    assert runs[0] == runs[1] and runs[0]['after_boundaries'] == 1
    workloads = {'zlib': dict(module_sha256=zlib.sha(raw), profile_sha256=zlib.sha(wire), bases=zlib.BASES, **runs[0])}

    reference = json.loads((discovery.EVIDENCE/'package-mono-module-discovery.json').read_bytes())
    raw = (vendors/discovery.MODULE_HASH[:16]/discovery.MODULE).read_bytes()
    member = discovery.read_catalog(tables, members)[-1][discovery.TRACE + '.bin']['member']
    wire = (members/member).read_bytes()
    assert zlib.sha(raw) == discovery.MODULE_HASH and zlib.sha(wire) == reference['shipped_sha256']
    module = pefile.PE(data=raw)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    decoded = discovery.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    base = zlib.BASES[0]
    mono = follow(vendor, module, section, decoded, wire, discovery.MODULE, base)
    assert mono['after_boundaries'] == len(reference['result']['compiler']['retained_table_jumps'])
    workloads['shipped_mono'] = dict(module_sha256=zlib.sha(raw), profile_sha256=zlib.sha(wire), bases=[base], **mono)
    gc.collect()

    cases = {}
    prior = json.loads((discovery.EVIDENCE/'profiled-table-addressing.json').read_bytes())['cases']
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for mode, name in enumerate(fixture.MODES):
            module, raw, section, exports = fixture.compile_numerical_dll(directory, cc, fixture.MODULE, fixture.FIXTURE, '',
                flags=(f'-DADDRESSING={mode}',), preferred_base=fixture.BASES[0])
            data = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            decoded = discovery.independent_decode(data, section.VirtualAddress)
            site, = decoded[-1]
            wire, _, _ = fixture.measure_profile(raw, module, exports, [(n, 0, fixture.expected(n)) for n in fixture.PROFILE_INPUTS],
                                                 filename=fixture.MODULE)
            assert (zlib.sha(raw), zlib.sha(wire), site) == (prior[name]['pe_sha256'], prior[name]['profile_sha256'],
                                                            prior[name]['runs'][0]['dispatch_rva'])
            rows = [follow(vendor, module, section, decoded, wire, fixture.MODULE, b, site=site) for b in fixture.BASES]
            assert rows[0] == rows[1] and rows[0]['copied'] == (mode == 0)
            expected = ([('operand', 6), ('non_register_path', True)] if mode in (1, 2, 3) else
                        [('operand', 2), ('classifier_rva', CLASSIFIER), ('classifier_result', 3 if mode == 0 else 0)])
            assert rows[0]['dispatch'] == expected
            cases[name] = dict(jump_rva=site, **rows[0])
            gc.collect()
        adjacent = adjacent_tables(directory, vendor, cc)
    return dict(dll_sha256=zlib.REFERENCE_SHA256, static=static, workloads=workloads, arithmetic_bases=fixture.BASES,
                arithmetic=cases, adjacent_tables=adjacent,
                scope='Normal uncached Windows PE compiler discovery, with Windows services modeled.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', type=Path, required=True)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members, args.cc), indent=2) + '\n')
