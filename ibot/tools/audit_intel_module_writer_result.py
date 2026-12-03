"""Follow a rejected table through the PE writer and its callers with an independently optimized peer function."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ibot.reference.translation_metadata import apply_runtime_relocations
from . import audit_intel_function_data as data
from .audit_intel_absolute_dispatch_writer import DispatchWriter, RelocationVisits
from .audit_intel_compiled_absolute_switch import SOURCE, CompiledAbsoluteSwitch, build, execute_source
from .audit_intel_compiled_switch_output import coff_symbol
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_early_cfg import REMOVE_NOPS, EarlyCFGProbe
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_profile_attachment import FRAME, SP
from .audit_intel_mixed_table_handoff import FAILED, NORMAL, THUNK_CALL
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profiled_call_image import check_image_entries
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach, decode_switch, machine_row, workloads
from .audit_intel_profiled_switch_output import emit, repair
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_static_image_emission import EMIT, EMITTED, FIXUPS_REJECTED, SECTION_REJECTED, StaticEmissionProbe
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, map_ranges
from .audit_package_profile_identity import MODULE_HANDLE
from .audit_package_profile_records import RecordAttachmentProbe


PEER = """
__attribute__((noinline)) unsigned peer(unsigned value) {
    __asm__ volatile("nop");
    return value + 7u;
}
"""


def optimize_peer(pe, source, native, early, registers):
    _, rva = coff_symbol(source, pe, b'peer')
    address = pe.OPTIONAL_HEADER.ImageBase + rva
    window = pe.get_data(rva, 32)
    native.decoder.load(window)
    offset, rows = 0, []
    while offset < len(window):
        ok, decoded = native.decoder.decode(offset, len(window) - offset, address, include_memory=True)
        assert ok == 0 and decoded.address == address + offset
        row = lift_instruction(decoded, registers) if decoded.opcode == 554 else machine_row(decoded, registers, ())
        assert native.encode(native.opcodes[row.opcode], row.operands) == window[offset:offset + decoded.size]
        rows.append(row)
        offset += decoded.size
        if row.opcode == 'RET64':
            break
    assert [r.opcode for r in rows] == ['NOOP', 'LEA64_32r', 'RET64']
    early.heap_cursor, early.allocations = early.heap_base, {}
    early.context, function, label = (early.reserve(size) for size in (0x480, 0x500, 0x28))
    early.put(early.context + 0x3e8, 'Q', BUILDER)
    block, = early.setup_function(function, (label,), 100, 1.0)
    early.write_block_code(block, rows, 0)
    options, stats = early.reserve(0x10), early.reserve(0x20)
    early.put(options + 8, 'Q', stats)
    early.call(REMOVE_NOPS, ((reg.UC_X86_REG_RCX, options), (reg.UC_X86_REG_RDX, function)))
    final = early.read_block_code(block)
    assert early.get(stats + 0x10, 'Q') == (1,) and final == tuple(rows[1:])
    encoded = b''.join(native.encode(native.opcodes[r.opcode], r.operands) for r in final)
    assert encoded == window[1:offset]
    return rva, window[:offset], encoded, final


class TwoFunctionWriter(DispatchWriter):
    def add_code_block(self, rows, layout, labels, label, table_label, source_table):
        owner = data.FUNCTION
        if rows[0].location == self.peer_rows[0].location:
            owner = self.reserve(0x500)
            self.put(owner + 0x2b, 'B', 1)
            self.put(owner + 0x60, '2Q', self.peer_address, self.peer_size)
        block, instructions = super().add_code_block(rows, layout, labels, label, table_label, source_table, owner=owner)
        assert self.get(block + 0x68, 'Q') == (owner,)
        return block, instructions


def with_peer(graph, offsets, peer_rows, peer_offset, first):
    sibling = (100, peer_rows, (), ())
    if not first:
        return (*graph, sibling), (*offsets, peer_offset)
    # Repair already bound the branch operand to its physical block ordinal.
    def move(row):
        return row._replace(operands=tuple((k, v + 1) if k == SYMBOL and isinstance(v, int) else (k, v)
                                           for k, v in row.operands))
    moved = [(count, tuple(map(move, code)), tuple((j + 1, *v) for j, *v in edges),
              tuple(j + 1 for j in incoming)) for count, code, edges, incoming in graph]
    return (sibling, *moved), (peer_offset, *offsets)


def seed_records(probe):
    records = probe.function_ranges
    start = probe.reserve(len(records) * RECORD_SIZE)
    for index, (source, first, end) in enumerate(records):
        record = start + index * RECORD_SIZE
        probe.put(record, 'QI', VTABLE, source)
        probe.put(record + 0x38, '2I', first, end)
    probe.put(WRITER + 0x60, '3Q', start, start + len(records) * RECORD_SIZE, start + len(records) * RECORD_SIZE)


def driver_exit(probe, entry, exits, registers):
    """Observe the first native exit, then let the caller replay continue from that instruction."""
    vm = probe.machine
    for register, value in ((reg.UC_X86_REG_RSP, SP), (reg.UC_X86_REG_RBP, FRAME), *registers):
        vm.reg_write(register, value)
    hooks = [vm.hook_add(UC_HOOK_CODE, lambda machine, *_: machine.emu_stop(), begin=pc, end=pc) for pc in exits]
    try:
        vm.ctl_flush_tb()
        vm.emu_start(entry, 0, count=400_000)
        actual = vm.reg_read(reg.UC_X86_REG_RIP)
        assert actual in exits, hex(actual)
        return actual
    finally:
        for hook in hooks:
            vm.hook_del(hook)


class StaticImage(StaticEmissionProbe):
    def run_span(self, entry, end, registers=(), **kwargs):
        if entry != EMIT:
            return super().run_span(entry, end, registers, **kwargs)
        seed_records(self)
        actual = driver_exit(self, EMIT, (EMITTED, FIXUPS_REJECTED, SECTION_REJECTED), registers)
        assert actual == end, (hex(actual), hex(end))


class NormalImage(RuntimeRelocationProbe):
    def invoke_relocator(self, translated, original):
        seed_records(self)
        self.put(FRAME + 0x1280, 'Q', original)
        self.put(FRAME + 0x1290, 'Q', WRITER)
        actual = driver_exit(self, NORMAL, (FAILED, THUNK_CALL),
                             ((reg.UC_X86_REG_RDI, translated), (reg.UC_X86_REG_RBX, 0x8123456)))
        if actual == THUNK_CALL:
            params = (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8)
            assert tuple(self.machine.reg_read(r) for r in params) == (WRITER, translated, original)
        return actual == THUNK_CALL


PROFILE_CALLER, FILE_CALLER = 0xa41e0, 0xce630
PROFILE_RECORDED, FILE_RETURN, FILE_CONSUMER = 0xa42e1, 0xce9f3, 0x105d40
FILE_SUCCESS, FILE_MISMATCH = 0x105d95, 0x105deb
PRIVATE = 0x6c00000
LOOKUP_STUB = PRIVATE + 0xe000
LOG_START = (0xa4290, 0x105d59, 0x105daf)
LOG_NAME = (0xa42c2, 0x105d68, 0x105dbe)
LOG_TEXT = (0xa42ac, 0x105d84, 0x105dda)
LOG_END = (0xa42ca, 0x105d90, 0x105de6)
RANGES = {
    'failed_static_relocation': (FIXUPS_REJECTED, 0xc3e4c),
    'failed_normal_relocation': (FAILED, 0xc3f29),
    'writer_epilogue': (0xc6a5f, 0xc6a75),
    'profile_caller_reads_writer_result': (0xa41db, PROFILE_RECORDED),
    'file_caller_reads_writer_result': (0xce62b, 0xce641),
    'file_caller_checks_named_record_and_returns': (0xce92e, FILE_RETURN + 1),
    'persistent_storage_status_selects_diagnostic': (0x105d3b, 0x105df3),
    'look_up_named_record': (0xe6d60, 0xe6e26),
    'copy_short_name': (0x360f0, 0x361b3),
    'compare_file_names': (0x172c660, 0x172c760),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operands in (
        (0xa41db, 'call', '0xc2ea0'), (0xce62b, 'call', '0xc2ea0'),
        (FIXUPS_REJECTED, 'xor', 'eax, eax'), (FAILED, 'xor', 'ebx, ebx'),
        (0xc3f23, 'je', '0xc6a5f'), (0xc6a74, 'ret', ''),
        (0xa41e4, 'jne', '0xa424c'), (0xa4247, 'call', '0xe4a30'),
        (0xa4278, 'mov', 'dword ptr [rbp + 0x888], esi'),
        (0xce941, 'call', '0xe6d60'), (0xce9c3, 'call', '0xe6b30'),
        (0xce9d1, 'call', '0x9e720'), (0xce9d6, 'mov', 'eax, esi'),
        (0x105d3b, 'call', '0xcc020'), (0x105d42, 'je', '0x105d9a'),
        (FILE_SUCCESS, 'jmp', '0x106b6f'),
    ):
        assert (code[site].mnemonic, code[site].op_str) == (mnemonic, operands), hex(site)
    assert rip_target(code[0xa420a], 0) == MODULE_HANDLE
    vector = rip_target(code[0xe6d7d], 1)
    assert rip_target(code[0xe6d84], 1) == vector + 8
    texts = {rip_target(code[pc], 1): expected for pc, expected in (
        (0xa42a5, b'Successfully optimize image: '), (0x105d7d, b' is optimized from persistent storage.'),
        (0x105dd3, b' mismath with the image in persistent storage.'))}
    assert all(image.get_string_at_rva(addr) == expected for addr, expected in texts.items())
    return ranges, vector, texts


class WriterReturn:
    """Continue from the output driver's real failure branch with a private Win64 caller frame."""

    def __init__(self, probe, image, vector, texts):
        self.probe, self.vm, self.vector, self.texts = probe, probe.machine, vector, texts
        map_ranges(self.vm, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.vm, image, ((MODULE_HANDLE, MODULE_HANDLE + 8),), UC_PROT_READ, reuse_pages=True)
        map_ranges(self.vm, image, tuple((a, a + len(s) + 1) for a, s in texts.items()), UC_PROT_READ, reuse_pages=True)
        if not any(start <= vector <= end for start, end, _ in self.vm.mem_regions()):
            self.vm.mem_map(vector & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.vm.mem_map(PRIVATE, 0xe000, UC_PROT_READ | UC_PROT_WRITE)
        self.vm.mem_map(LOOKUP_STUB, 0x2000, UC_PROT_READ | UC_PROT_EXEC)
        probe.put(MODULE_HANDLE, 'Q', LOOKUP_STUB)
        self.vm.mem_write(LOOKUP_STUB, b'\xc3')
        # The return values of the two name-management calls and the object
        # destructor are discarded by these callers. Observe their arguments.
        for pc in (0xc6a74, FILE_RETURN, FILE_CONSUMER, LOOKUP_STUB, 0xa4247, 0xce9c3, 0xce9d1):
            self.vm.hook_add(UC_HOOK_CODE, self.event, begin=pc, end=pc)
        for pc in (*LOG_START, *LOG_NAME, *LOG_TEXT, *LOG_END):
            self.vm.hook_add(UC_HOOK_CODE, self.logger, begin=pc, end=pc)
        for pc in (PROFILE_RECORDED, FILE_SUCCESS, FILE_MISMATCH):
            self.vm.hook_add(UC_HOOK_CODE, lambda vm, *_: vm.emu_stop(), begin=pc, end=pc)
        self.name = b'select.pe'

    def logger(self, vm, pc, size, unused):
        arg, src = (vm.reg_read(r) for r in (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX))
        sink = PRIVATE + 0x7700
        if pc in LOG_START:
            self.probe.put(arg + 0x29, 'B', int(self.verbose))
            self.probe.put(arg + 0x30, 'Q', sink)
        elif pc in LOG_NAME and self.verbose:
            assert self.probe.get(src + 0x10, '2Q') == (len(self.name), 15)
            self.message.append(bytes(vm.mem_read(src, len(self.name))).decode('ascii'))
        elif pc in LOG_TEXT:
            assert self.verbose and arg == sink and src in self.texts
            self.message.append(bytes(vm.mem_read(src, len(self.texts[src]))).decode('ascii'))
        vm.reg_write(reg.UC_X86_REG_RIP, pc + size)

    def event(self, vm, pc, size, unused):
        arg = vm.reg_read(reg.UC_X86_REG_RCX)
        if pc == 0xc6a74:
            self.events.append(('writer_return', vm.reg_read(reg.UC_X86_REG_EAX)))
        elif pc in (FILE_RETURN, FILE_CONSUMER):
            self.events.append(('file_return' if pc == FILE_RETURN else 'caller_read', vm.reg_read(reg.UC_X86_REG_AL)))
        elif pc == LOOKUP_STUB:
            assert bytes(vm.mem_read(arg, len(self.name) + 1)) == self.name + b'\0'
            self.events.append(('module_lookup', self.loaded))
            vm.reg_write(reg.UC_X86_REG_RAX, 0x400000 if self.loaded else 0)
        else:
            if pc == 0xce9d1:
                assert arg == self.caller_frame + 0xf0
                self.events.append(('destroy_local_state',))
            else:
                assert self.probe.get(arg + 0x10, '2Q') == (len(self.name), 15)
                assert bytes(vm.mem_read(arg, len(self.name))) == self.name
                self.events.append(('absent_module_name' if pc == 0xa4247 else 'matched_record_cleanup',))
            vm.reg_write(reg.UC_X86_REG_RIP, pc + size)

    def follow(self, failure, caller, *, loaded=True, catalog=(), verbose=True):
        p, vm = self.probe, self.vm
        self.loaded, self.verbose, self.events, self.message = loaded, verbose, [], []
        writer_sp = PRIVATE + 0x2000
        caller_sp = writer_sp + 0x1328 + 9 * 8
        frame = self.caller_frame = caller_sp + 0x80
        name, state, entries = PRIVATE + 0x7000, PRIVATE + 0x7100, PRIVATE + 0x7200
        vm.mem_write(PRIVATE + 0x1800, bytes(0x6400))
        p.put(name, '16s2Q', self.name, len(self.name), 15)
        for i, value in enumerate(catalog):
            p.put(entries + i * 0x30, '2Q16s2Q', 100 + i, 200 + i, value, len(value), 15)
        p.put(self.vector, '2Q', entries, entries + 0x30 * len(catalog))
        # Restore the caller's eight nonvolatile registers and its actual return address.
        p.put(writer_sp + 0x1328, '9Q', 0, 0, 0, 0, 0, 0, 0, frame, caller)
        outer_frame = PRIVATE + 0x5400
        p.put(caller_sp + 0x488, '9Q', 0, 0, 0, 0, 0, 0, 0, outer_frame, FILE_CONSUMER)
        p.put(outer_frame + 0x348, '16s2Q', self.name, len(self.name), 15)
        p.put(frame + 0x880, '3Q', state, 0xfeed, name)
        p.put(frame + 0x278, 'Q', name)
        p.put(frame + 0x3d4, '3B', 0xa5, 0xa5, 0xa5)
        vm.reg_write(reg.UC_X86_REG_RSP, writer_sp if failure else caller_sp)
        vm.reg_write(reg.UC_X86_REG_RBP, writer_sp + 0x80 if failure else frame)
        vm.reg_write(reg.UC_X86_REG_EAX, 0xfeedbeef if failure else 1)
        vm.reg_write(reg.UC_X86_REG_RBX, 0x8123456)
        vm.emu_start(failure or caller, 0, count=2000)
        stop = vm.reg_read(reg.UC_X86_REG_RIP)
        message = ''.join(self.message)
        events = [event[0] for event in self.events]
        if failure:
            assert self.events[0] == ('writer_return', 0)
        if caller == PROFILE_CALLER:
            status, = p.get(frame + 0x888, 'I')
            assert stop == PROFILE_RECORDED and status == vm.reg_read(reg.UC_X86_REG_EBX) == int(not failure)
            assert ('module_lookup' in events) == bool(failure)
            assert ('absent_module_name' in events) == bool(failure and not loaded)
            assert message == ('Successfully optimize image: select.pe' if verbose else '')
            return dict(stored_writer_status=status, diagnostic=message, events=self.events)
        matched = bool(failure and self.name in catalog)
        assert stop == (FILE_MISMATCH if matched else FILE_SUCCESS)
        assert self.events[-2:] == [('file_return', int(not matched)), ('caller_read', int(not matched))]
        result = self.events[-1][1]
        assert vm.reg_read(reg.UC_X86_REG_RSP) == caller_sp + 0x488 + 9 * 8
        flags = p.get(frame + 0x3d4, '2B')
        assert flags == (int(bool(failure)),) * 2
        assert ('matched_record_cleanup' in events) == matched and result == int(not matched)
        suffix = ' mismath with the image in persistent storage.' if matched else ' is optimized from persistent storage.'
        assert message == (self.name.decode() + suffix if verbose else '')
        return dict(returned_byte=result, local_failure_flags=flags, record_found=matched, diagnostic=message, events=self.events)

    def compare_callers(self, failure):
        return dict(profile_module_loaded=self.follow(failure, PROFILE_CALLER),
                    profile_module_absent=self.follow(failure, PROFILE_CALLER, loaded=False),
                    file_empty=self.follow(failure, FILE_CALLER),
                    file_other=self.follow(failure, FILE_CALLER, catalog=(b'select.xe',)),
                    file_prefix=self.follow(failure, FILE_CALLER, catalog=(self.name[:-1],)),
                    file_suffix=self.follow(failure, FILE_CALLER, catalog=(self.name + b'.old',)),
                    file_other_case=self.follow(failure, FILE_CALLER, catalog=(self.name.upper(),)),
                    file_exact=self.follow(failure, FILE_CALLER, catalog=(self.name,)),
                    file_exact_second=self.follow(failure, FILE_CALLER, catalog=(b'select.xe', self.name)),
                    profile_quiet=self.follow(failure, PROFILE_CALLER, verbose=False),
                    file_quiet=self.follow(failure, FILE_CALLER, verbose=False))


def output_image(probe):
    cell, = probe.get(FRAME - 0x10, 'Q')
    start, size = probe.get(cell, 'QI')
    return bytes(probe.machine.mem_read(start, size))


def audit(dll):
    if sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Expected Intel translator 1.0.10072.1125')
    img = pefile.PE(str(dll), fast_load=True)
    spans, vector, texts = observe(dll, img)
    detector, intel, early = CompiledAbsoluteSwitch(img), DecodedJumpTables(img), EarlyCFGProbe(img)
    layout, reader, writer = SwitchLayout(img), RecordAttachmentProbe(img), TwoFunctionWriter(img)
    normal, static = NormalImage(img), StaticImage(img, stops=())
    paths = {mode: WriterReturn(probe, img, vector, texts) for mode, probe in (('normal', normal), ('static', static))}
    visits = {mode: RelocationVisits(probe) for mode, probe in (('normal', normal), ('static', static))}
    registers = {n: i for i, n in enumerate(decode_aliases(img)[0])}
    observed, cases, totals, controls = {}, [], Counter(), []
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for base in (0x400000, 0x60000000):
            pe, source, facts = build(directory, base, source_text=SOURCE + PEER)
            original = (directory / 'select.pe').read_bytes()
            switch = decode_switch(detector, intel, intel.encoder, layout.opcodes, registers, pe, source, facts)
            source_runs = execute_source(pe, facts)
            peer, old, new, peer_rows = optimize_peer(pe, original, intel, early, registers)
            writer.peer_address, writer.peer_size, writer.peer_rows = base + peer, len(old), peer_rows
            opts = pe.OPTIONAL_HEADER
            rva, raw = opts.SizeOfImage, pe.get_overlay_data_start_offset()
            file_args = (rva, raw, opts.FileAlignment, opts.SectionAlignment, False)

            # The independently admitted sibling must produce a usable image on its own.
            static.function_ranges = normal.function_ranges = ((peer, 0, len(new)),)
            assert normal.apply((), (), base, base + rva, body=new, exception=0) == (True, new)
            result = static.write_image(original, new, *file_args, fixups=((), ()), exception_words=(), exception_ranges=())
            assert result['status'] == 'appended'
            saved = directory / 'accepted-peer.pe'
            saved.write_bytes(output_image(static))
            assert sha256(saved.read_bytes()).hexdigest() == result['file_sha256']
            with pefile.PE(str(saved), fast_load=True) as accepted:
                assert accepted.get_data(rva, len(new)) == new and accepted.get_data(peer, len(old)) == old
                checks = check_image_entries(directory, accepted, (peer, rva), ())
            for tracker in visits.values():
                assert tracker.take()['visited'] == []
            controls.append(dict(base=base, source_sha256=facts['sha256'], peer_rva=peer, original_bytes=old.hex(),
                                 optimized_bytes=new.hex(), static_pe_sha256=result['file_sha256'], hardware=checks,
                                 normal_driver_exit_rva=THUNK_CALL, static_driver_exit_rva=EMITTED, source_switch_checks=source_runs))

            runner = SourceExecution(switch, pe)
            for workload, weights in workloads():
                if workload not in ('balanced', 'case_3', 'only_default'):
                    continue
                counts, arcs = runner.measure(weights)
                chosen = layout.apply(switch, counts, arcs, attach(reader, switch, arcs), 1.0)
                bindings, graph, offsets = repair(layout, detector, switch)
                assert tuple(chosen['order']) == offsets
                for first in (False, True):
                    combined, keys = with_peer(graph, offsets, peer_rows, peer - switch.entry, first)
                    for difference in (0, rva):
                        measured = emit(intel.encoder, layout.opcodes, switch, combined, keys, base + difference)
                        body, rows, _, _ = writer.resolve_switch(switch, bindings, layout, combined, keys, measured, base + difference)
                        peer_start = measured['placed'][peer - switch.entry]
                        code_end = len(measured['code'])
                        switch_range = (switch.entry, measured['placed'][0], code_end if first else peer_start)
                        peer_range = (peer, peer_start, peer_start + len(new))
                        record_order = (peer_range, switch_range) if first else (switch_range, peer_range)
                        assert body[peer_start:peer_start + len(new)] == new
                        assert record_order[0][1] == 0 and record_order[0][2] == record_order[1][1]
                        assert record_order[1][2] == code_end
                        static.function_ranges = normal.function_ranges = record_order
                        work = bytearray(body)
                        assert not apply_runtime_relocations(work, rows, (), base, base + rva)
                        assert normal.apply(rows, (), base, base + rva, body=body, exception=0) == (False, work)
                        result = static.write_image(original, body, *file_args, fixups=(rows, ()),
                                                    exception_words=(), exception_ranges=())
                        assert result['status'] == 'fixups_rejected' and bytes(work) != body
                        partial = output_image(static)
                        assert sha256(partial).hexdigest() == result['file_sha256']
                        with pefile.PE(data=partial, fast_load=True) as private:
                            section = private.sections[-1]
                            assert section.Name.rstrip(b'\0') == b'.static' and section.VirtualAddress == rva
                            assert section.get_data() == bytes(section.SizeOfRawData)
                            assert private.get_data(peer, len(old)) == old
                            assert private.get_data(switch.entry, len(switch.body)) == switch.body
                            source_only = check_image_entries(directory, private, (peer,), ())
                        assert (directory / 'select.pe').read_bytes() == original
                        visited = {mode: tracker.check(rva, rows[1]) for mode, tracker in visits.items()}
                        for mode, exit_address in (('normal', FAILED), ('static', FIXUPS_REJECTED)):
                            trace = paths[mode]
                            assert trace.vm.reg_read(reg.UC_X86_REG_RIP) == exit_address
                            visited[mode]['driver_exit_rva'] = exit_address
                            outcomes = trace.compare_callers(exit_address)
                            assert observed.setdefault(mode, outcomes) == outcomes
                            totals['writer_returns_observed'] += len(outcomes)
                        cases.append(dict(base=base, workload=workload, compiler_base_difference=difference,
                                          order=['peer', 'switch'] if first else ['switch', 'peer'], function_ranges=record_order,
                                          code_bytes=code_end, table_offset=measured['prefix'], relocations=rows,
                                          input_payload_sha256=sha256(body).hexdigest(), private_payload_sha256=sha256(work).hexdigest(),
                                          reserved_zero_section_bytes=section.SizeOfRawData,
                                          writer_visits=visited, changed_private_bytes=sum(a != b for a, b in zip(work, body, strict=True)),
                                          private_pe_sha256=result['file_sha256'], source_peer_hardware=source_only))
                        totals.update(mixed_modules=1, rejected_driver_calls=2, preserved_source_checks=source_only['result_checks'])
    controls_from_success = paths['static'].compare_callers(None)
    return dict(dll_sha256=REFERENCE_SHA256, ranges=spans,
                fixture=dict(compiler_input_sha256=sha256((SOURCE + PEER).encode()).hexdigest(),
                             source="Two GCC-built Win64 PEs with an eight-slot absolute switch and a separately optimized arithmetic function",
                             writer="Native relocation drivers, private image and function records, actual failure branches and return instructions",
                             callers="Private caller frames and name records, modeled OS module handle, cleanup and diagnostic sink",
                             supplied_success="Caller-only control beginning just after a successful writer call",
                             execution="Source and accepted peer code on x86-64 Linux using the Win64 calling convention"),
                controls=controls, cases=cases, callers_after_failure=observed,
                caller_controls_with_supplied_success=controls_from_success, totals=dict(totals))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')
