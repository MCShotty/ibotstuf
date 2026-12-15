#!/usr/bin/env python3
"""Run Intel's native 13-pass pipeline unbroken and compare its whole-module writer on miss-selected Mono switches.

Usage:
    PYTHONPATH=src python3 tools/audit_package_mono_miss_writer.py --help
    PYTHONPATH=src python3 tools/audit_package_mono_miss_writer.py /path/to/ibtpgo64.dll /path/to/tables.json \
        --members /path/to/members.json --xed-kit /path/to/xed --placement-index 0 --out /tmp/mono_base0.json

Note:
    Executing the full Unicorn Mono whole-module writer harness requires the companion
    upstream Mono/XED audit modules from the complete MCShotty/ibotstuf checkout.
"""

import argparse
from dataclasses import replace
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import time

_UPSTREAM_HARNESS_ERROR: ImportError | None = None
try:
    import pefile
    from unicorn import UC_HOOK_CODE
    from unicorn import x86_const as x

    from ibot.reference.promotion import JUMP_TABLE_SCRATCH_REGISTERS, PromotionOptions
    from . import audit_package_mono_image_writer as writer
    from . import audit_package_mono_miss_promotion as miss
    from . import audit_package_mono_pe_dispatch as pe
    from .audit_intel_icp_jump_registers import register_candidates
    from .audit_intel_leaf_decode_windows import FRAME, SCAN_OPTIONS, STOP
    from .audit_intel_promotion_misses_pe import OPTIONS
    from .audit_intel_promotion_options_pe import configure
    from .audit_intel_retained_unwind_intake import DONE, MESSAGE, NEXT, SET_TRANSLATOR, THROW, VALIDATE
    from .audit_intel_thunk_overlap import MARKED
    from .audit_intel_x86_native_decode import HEAP, RETURN, STATE
    from .audit_intel_zlib_symbolic_writer import compare_native_writer
    from .audit_package_mono_compiler_intake import binary_functions, fingerprint
    from .decoded_dispatch_pipeline import compare_pass_stages
    _ModuleCompilerBase = writer.ModuleCompiler
except ImportError as _exc:
    _UPSTREAM_HARNESS_ERROR = _exc
    STATE = 0
    _ModuleCompilerBase = object


CURSOR_SLOT = STATE + 0xF80


class FastModuleCompiler(_ModuleCompilerBase):
    """Execute ibtpgo64.dll's single-threaded heap and lock stubs in native x86-64 JIT from CRT startup onward."""

    arena_size = 3 * 1024**3

    def __init__(self, image, module, raw, loaded):
        self._fast_hooks_installed = False
        super().__init__(image, module, raw, loaded)
        self._install_late_lock_stubs(image)

    def runtime(self, image):
        super().runtime(image)
        self._install_native_heap_and_locks(image)

    def reserve(self, length):
        if not self._fast_hooks_installed:
            return super().reserve(length)
        cursor, = self.get(CURSOR_SLOT, 'Q')
        address = (cursor + 15) & -16
        new_cursor = (address + length + 15) & -16
        assert 0 < length and new_cursor <= HEAP + self.arena_size
        self.put(CURSOR_SLOT, 'Q', new_cursor)
        self.vm.mem_write(address, bytes(length))
        return address

    def _install_native_heap_and_locks(self, image):
        self.put(CURSOR_SLOT, 'Q', (self.cursor + 15) & -16)
        self._fast_hooks_installed = True

        imports = {imp.name.decode(): imp.address for lib in image.DIRECTORY_ENTRY_IMPORT for imp in lib.imports if imp.name}

        ret_one = RETURN + 0x900
        self.vm.mem_write(ret_one, b'\xb8\x01\x00\x00\x00\xc3')
        for name in (
            'EnterCriticalSection', 'LeaveCriticalSection',
            'AcquireSRWLockExclusive', 'ReleaseSRWLockExclusive',
            'HeapFree',
        ):
            if name in imports:
                self.put(imports[name], 'Q', ret_one)

        heap_size_stub = RETURN + 0x910
        self.vm.mem_write(heap_size_stub, b'\x49\x8b\x40\xf0\xc3')
        if 'HeapSize' in imports:
            self.put(imports['HeapSize'], 'Q', heap_size_stub)

        heap_alloc_stub = RETURN + 0x920
        code = bytearray()
        code += b'\x4d\x89\xc1'
        code += b'\x4d\x85\xc9'
        code += b'\x75\x03'
        code += b'\x49\xff\xc1'
        code += b'\x4d\x8d\x51\x0f'
        code += b'\x49\x83\xe2\xf0'
        disp1 = CURSOR_SLOT - (heap_alloc_stub + len(code) + 7)
        code += b'\x48\x8b\x05' + struct.pack('<i', disp1)
        code += b'\x4c\x89\x00'
        code += b'\x4e\x8d\x5c\x10\x10'
        disp2 = CURSOR_SLOT - (heap_alloc_stub + len(code) + 7)
        code += b'\x4c\x89\x1d' + struct.pack('<i', disp2)
        code += b'\x48\x83\xc0\x10'
        code += b'\xc3'
        self.vm.mem_write(heap_alloc_stub, bytes(code))
        if 'HeapAlloc' in imports:
            self.put(imports['HeapAlloc'], 'Q', heap_alloc_stub)

        heap_realloc_stub = RETURN + 0x980
        self.vm.mem_write(heap_realloc_stub, b'\xc3')
        self.vm.hook_add(UC_HOOK_CODE, self._fast_realloc, begin=heap_realloc_stub, end=heap_realloc_stub)
        if 'HeapReAlloc' in imports:
            self.put(imports['HeapReAlloc'], 'Q', heap_realloc_stub)

    def _install_late_lock_stubs(self, image):
        imports = {imp.name.decode(): imp.address for lib in image.DIRECTORY_ENTRY_IMPORT for imp in lib.imports if imp.name}
        ret_one = RETURN + 0x900
        for name in (
            'AcquireSRWLockShared', 'ReleaseSRWLockShared',
            'WakeAllConditionVariable', 'InitializeCriticalSectionEx',
            'InitializeCriticalSectionAndSpinCount',
        ):
            if name in imports:
                self.put(imports[name], 'Q', ret_one)

    def _fast_realloc(self, vm, pc, size, _data):
        flags, ptr, new_len = (vm.reg_read(r) for r in (x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        old_len, = self.get(ptr - 16, 'Q')
        if flags & 0x10:
            if new_len <= old_len:
                self.put(ptr - 16, 'Q', new_len)
                vm.reg_write(x.UC_X86_REG_RAX, ptr)
            else:
                vm.reg_write(x.UC_X86_REG_RAX, 0)
            return
        cursor, = self.get(CURSOR_SLOT, 'Q')
        block = (cursor + 15) & -16
        aligned = (max(1, new_len) + 15) & -16
        new_cursor = block + 16 + aligned
        assert new_cursor <= HEAP + self.arena_size
        self.put(CURSOR_SLOT, 'Q', new_cursor)
        self.put(block, 'Q', new_len)
        new_ptr = block + 16
        copy_len = min(old_len, new_len)
        if copy_len:
            vm.mem_write(new_ptr, bytes(vm.mem_read(ptr, copy_len)))
        vm.reg_write(x.UC_X86_REG_RAX, new_ptr)


def fast_replay_to_dispatch(p, vendor, module, section, wire, prior, loaded):
    """Run ibtpgo64.dll discovery, unwind intake, and lifting to DISPATCH_START without passive Python hooks."""
    assert p.apply_image_relocations(module) == prior['dir64_relocations']
    first = section.VirtualAddress
    vct, root, *_ = p.prepare_discovery(module, wire, first, first + section.Misc_VirtualSize)
    p.run(SCAN_OPTIONS, STOP)
    p.run(0x1a1689, 0x1818bd)
    p.finish_section(root)
    p.run(0x181450, MARKED)
    retained = p.functions()
    assert fingerprint(retained) == prior['compiler']['boundary_retained']
    p.handoff(vct, module)

    saved_ctx = p.vm.context_save()
    p.call(0xe74a0)
    p.vm.context_restore(saved_ctx)

    state = {'translator': 0, 'saved': None}

    def runtime_ret(vm, value):
        sp = vm.reg_read(x.UC_X86_REG_RSP)
        ret_pc, = p.get(sp, 'Q')
        vm.reg_write(x.UC_X86_REG_RSP, sp + 8)
        vm.reg_write(x.UC_X86_REG_RAX, value)
        vm.reg_write(x.UC_X86_REG_RIP, ret_pc)

    def on_set_translator(vm, *_):
        prev, state['translator'] = state['translator'], vm.reg_read(x.UC_X86_REG_RCX)
        runtime_ret(vm, prev)

    def on_validate(vm, *_):
        state['saved'] = vm.context_save()

    def on_message(vm, *_):
        runtime_ret(vm, vm.reg_read(x.UC_X86_REG_RCX))

    def on_throw(vm, *_):
        assert state['translator'] == p.base + 0xe70d0 and state['saved'] is not None
        vm.context_restore(state['saved'])
        vm.reg_write(x.UC_X86_REG_RIP, p.base + NEXT)

    hooks = [
        p.vm.hook_add(UC_HOOK_CODE, cb, begin=p.base + site, end=p.base + site)
        for site, cb in (
            (SET_TRANSLATOR, on_set_translator),
            (VALIDATE, on_validate),
            (MESSAGE, on_message),
            (THROW, on_throw),
        )
    ]
    p.run(MARKED, DONE)
    for h in hooks:
        p.vm.hook_del(h)
    assert state['translator'] == 0

    p.run(DONE, writer.DISPATCH_START)


def verify_single_placement(dll, source_path, tables, members, kit, placement_index, *, capture_path=None):
    """Verify one Mono load address through Intel's unbroken 13-pass pipeline, 0x14f410 writer, and 0xe1ba0 relocator."""
    t0 = time.monotonic()

    def log(msg):
        print(f'[{time.monotonic() - t0:6.2f}s] [base {placement_index}] {msg}', flush=True)

    assert placement_index in (0, 1)
    base = pe.BASES[placement_index]
    assert pe.sha(dll.read_bytes()) == pe.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    assert register_candidates(vendor)[1] == JUMP_TABLE_SCRATCH_REGISTERS
    raw = source_path.read_bytes()
    assert pe.sha(raw) == pe.MODULE_HASH
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[5, 6])
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    prior = json.loads((pe.EVIDENCE / 'package-mono-module-discovery.json').read_bytes())
    capture_file = capture_path or (pe.EVIDENCE / 'package-mono-miss-promotion-pass-capture.json')
    capture = json.loads(capture_file.read_bytes())
    assert tuple(capture['load_addresses']) == pe.BASES
    assert capture['dll_sha256'] == pe.REFERENCE_SHA256 and capture['module_sha256'] == pe.MODULE_HASH
    assert capture['parsed_values'] == miss.POLICY

    options = replace(PromotionOptions(), **miss.POLICY)
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = pe.build_encoder(directory)
        source_module, wire, scanned, layout, versions = pe.prepare_profiled_module(
            source_path, tables, members, kit, tool, directory
        )
        assert pe.sha(wire) == prior['shipped_sha256'] == capture['profile_sha256']
        source = pe.build_graph(source_module, scanned, layout, base)
        prediction = pe.predict(source, tool, promotion_options=options)
        blocks, forms, order, stages, _ = prediction
        compare_pass_stages(stages, order, capture['dispatch'])
        output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
        built, ranges = pe.rebuild_with_ranges(
            module, source.discovery, blocks, order, forms, tool, base, output_rva
        )
        log('clean-room prediction and rebuild complete')

        machine = FastModuleCompiler(vendor, module, raw, base)
        writer.initialize_handler_cache(machine, vendor)
        log('ModuleCompiler initialized; running unbroken discovery + lifting to DISPATCH_START')
        fast_replay_to_dispatch(machine, vendor, module, section, wire, prior['result'], base)

        saved_dispatch_regs = machine.vm.context_save()
        context, = machine.get(FRAME + 0x820, 'Q')
        initial_funcs = binary_functions(machine, context)
        assert writer.instruction_shape(machine, initial_funcs) == stages[0]['shape']
        log('DISPATCH_START verified (exact 601-function / 46,185-block / 324,601-inst shape)')

        configure(machine, miss.POLICY, registered=OPTIONS)
        machine.vm.context_restore(saved_dispatch_regs)
        machine.run(writer.DISPATCH_START, writer.DISPATCH_RETURN)
        functions = binary_functions(machine, context)
        final_shape = writer.instruction_shape(machine, functions)
        assert final_shape == stages[-1]['shape']
        fields, _ = writer.layout_fields(machine, functions)
        assert fields['rank_fragment_alignment_sha256'] == stages[-1]['rank_fragment_alignment_sha256']
        log('DISPATCH_RETURN verified (exact 13-pass post-AlignerPass shape and layout fields)')

        output, checksum, records = compare_native_writer(machine, functions, order, section, built)
        assert len(records) == len(ranges)
        for row in records:
            assert ranges[row[0]] == ((row[3], row[4]), (row[5], row[6]) if row[5] < row[6] else None)
        independent_sha256 = pe.sha(built[-1])
        assert checksum == independent_sha256
        cursor_end, = machine.get(CURSOR_SLOT, 'Q')
        log(f'WRITER_RETURN + 0xe1ba0 relocations verified! sha256={checksum} heap_used={(cursor_end - HEAP) // (1024*1024)}MiB')

    return dict(
        dll_sha256=pe.REFERENCE_SHA256,
        module_sha256=pe.MODULE_HASH,
        profile_sha256=prior['shipped_sha256'],
        xed_version=versions[0],
        llvm_version=versions[1],
        parsed_values=miss.POLICY,
        placement_index=placement_index,
        load_address=base,
        independent_linked_sha256=independent_sha256,
        original_linked_sha256=checksum,
        fragment_ranges_compared=len(records),
        post_dispatch_shape=final_shape,
        post_dispatch_rank_fragment_alignment_sha256=fields['rank_fragment_alignment_sha256'],
        writer=output,
    )


def merge_placements(dll, source_path, tables, members, kit, writer_paths, *, capture_path=None):
    """Merge two verified per-placement native writer checkpoints into the full miss-promotion receipt."""
    capture_file = capture_path or (pe.EVIDENCE / 'package-mono-miss-promotion-pass-capture.json')
    capture = json.loads(capture_file.read_bytes())
    writer_captures = [json.loads(Path(p).read_bytes()) for p in writer_paths]
    assert len(writer_captures) == 2
    for item in writer_captures:
        assert item['dll_sha256'] == pe.REFERENCE_SHA256
        assert item['module_sha256'] == pe.MODULE_HASH
        assert item['profile_sha256'] == capture['profile_sha256']
        assert item['parsed_values'] == miss.POLICY
        assert item['original_linked_sha256'] == item['independent_linked_sha256']
    assert writer_captures[0]['writer'] == writer_captures[1]['writer']
    return miss.audit(
        dll, source_path, tables, members, kit,
        capture=capture,
        writer_captures=writer_captures,
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', type=Path, required=True)
    cli.add_argument('--xed-kit', type=Path, required=True)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--recorded-passes', type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--placement-index', type=int, choices=(0, 1),
                      help='run unbroken native 13-pass + writer verification for BASES[index]')
    mode.add_argument('--merge', type=Path, nargs=2, metavar=('BASE0_JSON', 'BASE1_JSON'),
                      help='merge two verified per-placement checkpoints into package-mono-miss-promotion.json')
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    if _UPSTREAM_HARNESS_ERROR is not None:
        raise SystemExit(
            'Error: full Mono Unicorn writer execution requires the complete MCShotty/ibotstuf '
            f'upstream harness modules ({_UPSTREAM_HARNESS_ERROR}).'
        )
    module_path = args.module or args.dll.resolve().parent.parent / pe.MODULE_HASH[:16] / pe.MODULE
    if args.placement_index is not None:
        result = verify_single_placement(
            args.dll, module_path, args.tables, args.members, args.xed_kit,
            args.placement_index, capture_path=args.recorded_passes,
        )
    else:
        result = merge_placements(
            args.dll, module_path, args.tables, args.members, args.xed_kit,
            args.merge, capture_path=args.recorded_passes,
        )
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
