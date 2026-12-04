"""Select and publish an application preset on the initialized Intel compiler."""

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from .audit_intel_application_dispatch import CODEPAGE, IMPORT_NAMES, KEY_READY, PUBLISH, PUBLISHED
from .audit_intel_application_overrides import DEFAULTS as PRESET_SETTINGS, VALUE_LANES, qualified
from .audit_intel_application_presets import INITIALIZE, OPTIONS_POINTER, READY, SELECTED
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_native_decode import TLS


LOOKUP_CLEANED = 0x1FD8AC
INITIALIZED_FLAG = 0x2254670
SCRATCH_BASE = 0xF0100000
SCRATCH_SIZE = 0x10000
CODEPAGE_UTF8 = 65001
PATH_BUFFER_SIZE = 260


def _string(machine, address):
    inline, length, capacity = machine.get(address, '16s2Q')
    assert length <= capacity
    if capacity >= 16:
        pointer = int.from_bytes(inline[:8], 'little')
        inline = machine.vm.mem_read(pointer, length)
    return inline[:length].decode('utf-8')


def _option_values(machine, options):
    count, = machine.get(options + 0x50, 'Q')
    assert count == 103
    values = {}
    for pointer in machine.get(options + 0x80, f'{count}Q'):
        values[_string(machine, pointer + 8)] = pointer + 0x30
    assert len(values) == count
    return values


def _preset_snapshot(machine, values):
    result = {}
    for name in PRESET_SETTINGS:
        value = values[qualified(name)]
        if name in VALUE_LANES:
            result[name], = machine.get(value, VALUE_LANES[name])
        elif name == 'TargetImageList':
            first, end, limit = machine.get(value, '3Q')
            assert first <= end <= limit and (end - first) % 32 == 0
            result[name] = [_string(machine, address) for address in range(first, end, 32)]
        else:
            result[name] = _string(machine, value)
    return result


def _changes(before, after):
    return {name: dict(before=value, after=after[name]) for name, value in before.items() if value != after[name]}


def _scratch_address(vm):
    address = SCRATCH_BASE
    for first, last, _ in sorted(vm.mem_regions()):
        if address + SCRATCH_SIZE <= first:
            break
        if address <= last:
            address = (last + 0x1000) & -0x1000
    return address


def apply_application_preset(machine, image, process_path):
    """Run the DLL's lookup and publisher after ``Compiler.settings()``.

    The process path and UTF-8 codepage are supplied at the Windows pathname
    boundary. The normal compiler's already-constructed options pointer joins
    the native lookup and cleanup to the native publisher.
    """
    path = str(process_path).encode('utf-8')
    if len(path) >= PATH_BUFFER_SIZE or not path or b'\0' in path:
        raise ValueError('Expected a nonempty process path that fits the 260-byte GetModuleFileNameA buffer')
    vm, base = machine.vm, machine.base
    options, = machine.get(base + OPTIONS_GLOBAL, 'Q')
    assert options, 'Call Compiler.settings() before applying the application preset'
    values = _option_values(machine, options)
    gates = {name: (values[qualified(name)], 'B' if name == 'StaticBT' else 'I') for name in DEFAULT_SETTINGS}
    imports = {entry.name.decode(): entry.address for lib in image.DIRECTORY_ENTRY_IMPORT for entry in lib.imports
               if entry.name and entry.name.decode() in IMPORT_NAMES}
    assert set(imports) == set(IMPORT_NAMES)
    bindings = {address: machine.get(address, 'Q')[0] for address in imports.values()}
    settings_before = _preset_snapshot(machine, values)
    gates_before = {name: machine.get(*slot)[0] for name, slot in gates.items()}
    saved_context = vm.context_save()
    stack_bounds = machine.get(TLS + 8, '2Q')
    scratch = _scratch_address(vm)
    path_queries = 0
    callbacks, gate_writes, hooks = [], [], []

    def service(vm, pc, size, name):
        nonlocal path_queries
        rcx, rdx, r8, r9, rsp = (vm.reg_read(reg) for reg in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX,
                                 x.UC_X86_REG_R8, x.UC_X86_REG_R9, x.UC_X86_REG_RSP))
        if name == 'GetModuleFileNameA':
            assert rcx == 0 and r8 == PATH_BUFFER_SIZE
            vm.mem_write(rdx, path + b'\0')
            path_queries += 1
            result = len(path)
        else:
            assert rcx & 0xffffffff == CODEPAGE_UTF8
            destination, capacity = machine.get(rsp + 0x28, 'QI')
            units = r9 & 0xffffffff
            if name == 'MultiByteToWideChar':
                data = vm.mem_read(r8, units).decode('utf-8').encode('utf-16-le')
                result = len(data) // 2
            else:
                data = vm.mem_read(r8, 2 * units).decode('utf-16-le').encode('utf-8')
                result = len(data)
            if destination:
                assert capacity >= result
                vm.mem_write(destination, data)
        vm.reg_write(x.UC_X86_REG_RAX, result)

    def codepage(vm, pc, size, unused):
        rsp = vm.reg_read(x.UC_X86_REG_RSP)
        caller, = machine.get(rsp, 'Q')
        vm.reg_write(x.UC_X86_REG_RAX, CODEPAGE_UTF8)
        vm.reg_write(x.UC_X86_REG_RSP, rsp + 8)
        vm.reg_write(x.UC_X86_REG_RIP, caller)

    def called(vm, pc, size, unused):
        assert vm.reg_read(x.UC_X86_REG_RCX) == base + READY
        assert vm.reg_read(x.UC_X86_REG_RDX) == options
        assert machine.get(base + OPTIONS_GLOBAL, 'Q') == (options,)
        callbacks.append(pc - base)

    def gate_write(vm, access, address, size, value, name):
        gate_writes.append(name)

    vm.mem_map(scratch, SCRATCH_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    try:
        vm.mem_protect(scratch, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for index, (name, address) in enumerate(imports.items()):
            stub = scratch + 16 * index
            vm.mem_write(stub, b'\xc3')
            machine.put(address, 'Q', stub)
            hooks.append(vm.hook_add(UC_HOOK_CODE, service, name, begin=stub, end=stub))
        hooks.append(vm.hook_add(UC_HOOK_CODE, codepage, begin=base + CODEPAGE, end=base + CODEPAGE))
        for name, (address, lane) in gates.items():
            hi = address + (0 if lane == 'B' else 3)
            hooks.append(vm.hook_add(UC_HOOK_MEM_WRITE, gate_write, name, begin=address, end=hi))
        top = scratch + SCRATCH_SIZE
        machine.put(TLS + 8, '2Q', top, scratch + 0x1000)
        vm.reg_write(x.UC_X86_REG_RSP, top - 0xff8)
        vm.ctl_flush_tb()
        machine.run(INITIALIZE, KEY_READY)
        key = _string(machine, vm.reg_read(x.UC_X86_REG_RBP) - 0x50)
        machine.run(KEY_READY, LOOKUP_CLEANED)
        recognized, = machine.get(base + READY, 'B')
        selected, = machine.get(base + SELECTED, 'Q')
        callback = selected - base if selected else None
        assert path_queries == 1 and (not selected or recognized)
        assert machine.get(base + OPTIONS_POINTER, 'Q') == (0,)
        assert machine.get(base + OPTIONS_GLOBAL, 'Q') == (options,)
        machine.put(base + OPTIONS_POINTER, 'Q', options)
        if selected:
            hooks.append(vm.hook_add(UC_HOOK_CODE, called, begin=selected, end=selected))
        machine.run(PUBLISH, PUBLISHED)
        assert callbacks == ([callback] if selected else [])
        assert machine.get(base + INITIALIZED_FLAG, 'B') == (1,)
        assert machine.get(base + OPTIONS_GLOBAL, 'Q') == (options,)
    finally:
        for hook in hooks:
            vm.hook_del(hook)
        for address, original in bindings.items():
            machine.put(address, 'Q', original)
        machine.put(TLS + 8, '2Q', *stack_bounds)
        vm.context_restore(saved_context)
        vm.mem_unmap(scratch, SCRATCH_SIZE)
        vm.ctl_flush_tb()

    settings_after = _preset_snapshot(machine, values)
    gates_after = {name: machine.get(*slot)[0] for name, slot in gates.items()}
    return dict(process_path=str(process_path), module_filename=machine.filename, normalized_key=key,
                recognized=bool(recognized), callback_rva=callback, option_count=len(values),
                settings_before=settings_before, settings_after=settings_after,
                settings_changes=_changes(settings_before, settings_after), pass_gates_before=gates_before,
                pass_gates_after=gates_after, pass_gate_changes=_changes(gates_before, gates_after),
                pass_gate_writes=gate_writes, published=True, codepage=CODEPAGE_UTF8,
                lookup_range=(INITIALIZE, LOOKUP_CLEANED), publish_range=(PUBLISH, PUBLISHED))
