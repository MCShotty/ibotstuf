"""Replay Intel's optional prefetch policy through profiled PE dispatch, linking, and execution."""

import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_module import remove_decoded_nops
from ibot.reference.prefetch import PREFETCH_OPCODES, PrefetchPolicy, apply_decoded_prefetch, prefetch_block_address
from . import audit_intel_zlib_compilation as z
from .audit_intel_debug_function_addresses import AddressFilterCompiler
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_prefetch import OPTION_VECTORS, WORKER
from .audit_intel_scalar_pe_dependency import compile_fixture, trace_calls
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_module_discovery import independent_decode
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .nt_store_profile import FixtureText
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


FIXTURES = Path(__file__).with_name('fixtures')
NAME = 'prefetch-loop.dll'
SETTING, SETTING_SLOT = 'DoRemovePrefetch', 0x270
PASS, SITE, RETURN = 'AngelFireRemovePrefetch', 0x17641E, 0x176423
FORMAT_ADDRESS, CLASSIFIED = 0x335CBB, 0x336093
PROFILE_INPUTS = ((0, 7), (0, 12), (1, 4), (2, 3), (3, 0xFFFFFFF0), (9, 0x80000001), (17, 6), (23, 51)) * 16
EXECUTION_INPUTS = ((0, 0), (0, 0xFFFFFFFF), (1, 6), (2, 7), (17, 14), (23, 0x80000001), (61, 0xFFFFFFFE))
RETARGETED = (-32, 1024)


def expected_result(entry, count, seed):
    values = count * 0x10203040 + 0x9E3779B9 * count * (count - 1) // 2
    adjustment = (-1 if seed & 1 else 1) * count * (count + 1) // 2
    return (seed + values + adjustment + (7 if entry == 'driver' else 0)) & 0xFFFFFFFF


def fixture_calls(directory, image, entries, calls):
    inputs = b''.join(struct.pack('<3I', entries[entry], count, seed) for entry, count, seed in calls)
    with TemporaryDirectory(dir=directory, prefix='prefetch-host-') as temporary:
        scratch = Path(temporary)
        (scratch / 'prefetch-fixture.bin').write_bytes(image)
        runner = scratch / 'check-prefetch-loop'
        subprocess.run(['cc', '-O2', '-o', runner, FIXTURES / 'check_prefetch_loop.S', FIXTURES / 'check_prefetch_loop.c'],
                       cwd=scratch, check=True)
        data = subprocess.run([runner], input=inputs, capture_output=True, check=True).stdout
    result = []
    pos = 0
    for entry, count, seed in calls:
        value, length = struct.unpack_from('<2I', data, pos)
        assert value == expected_result(entry, count, seed)
        path = struct.unpack_from(f'<{length}I', data, pos + 8)
        assert path and path[0] == entries[entry]
        result.append((value, path))
        pos += 8 + 4 * length
    assert pos == len(data)
    return result


def profile_source(directory, module, raw, section, exports):
    memory = module.get_memory_mapped_image()
    observed = fixture_calls(directory, memory, exports, [('driver', *args) for args in PROFILE_INPUTS])
    trace = BranchTrace(0)
    text = FixtureText(0, memory)
    for _, path in observed:
        for pc in path:
            size = trace.instructions[pc][1] if pc in trace.instructions else next(
                trace.decode.disasm(memory[pc:pc+15], pc, count=1)).size
            trace.observe(text, pc, size)
        trace.leave()
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(NAME, hashlib.sha512(raw).digest(), branches, intervals)
    guest_wire, _ = trace_calls(module, raw, section, exports, PROFILE_INPUTS, filename=NAME)
    assert wire == guest_wire
    return wire, dict(calls=len(observed), instructions=trace.visits, branches=branches, intervals=intervals,
                      source_return_sha256=z.sha(b''.join(struct.pack('<I', value) for value, _ in observed)))


def configure_prefetch(machine, policy):
    options, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    gate, = machine.get(options + SETTING_SLOT, 'Q')
    assert machine.get(gate + 0x30, 'I') == (0,)
    for vector, _, _ in OPTION_VECTORS.values():
        begin, end = machine.get(machine.base + vector, '2Q')
        assert begin == end
    if policy is None:
        return
    machine.put(gate + 0x30, 'I', 1)
    for name, values in (('remove-prefetch-bbs', policy.blocks), ('remove-prefetch-ones', policy.decisions),
                         ('remove-prefetch-disps', tuple(map(str, policy.displacements)))):
        if not values:
            continue
        vector = machine.base + OPTION_VECTORS[name][0]
        begin = machine.reserve(32 * len(values))
        end = begin + 32 * len(values)
        for i, value in enumerate(values):
            text = value.encode('ascii')
            assert len(text) < 16
            machine.put(begin + 32 * i, '16s2Q', text, len(text), 15)
        machine.put(vector, '3Q', begin, end, end)


def native_prefetch(machine, image, opcodes):
    names = {number: name for name, number in opcodes.items() if name in PREFETCH_OPCODES}
    observations = {}
    blocks, state, function = None, 0, 0

    def snapshot():
        graph = blocks.snapshot()
        return [(rva, offset, hints) for rva, fn in graph['functions'].items()
                for _, _, _, offset, _, _, _, code in fn[-1]
                if (hints := [(op, operands[3][1]) for i in code for op, _, operands in (graph['forms'][i],)
                              if op in PREFETCH_OPCODES])]

    def watch(vm, pc, size, site):
        nonlocal blocks, state, function
        if site == SITE:
            state = vm.reg_read(x.UC_X86_REG_RCX)
            blocks = EarlyBlocks(machine, image)
            observations.update(before=snapshot(), visits=[], formatted_blocks=[])
        elif site == RETURN:
            observations['after'] = snapshot()
            observations['modified_blocks'], observations['consumed_entries'] = machine.get(state + 0x10, '2I')
        elif site == WORKER:
            function = machine.get(vm.reg_read(x.UC_X86_REG_RDX) + 0x60, 'Q')[0] - machine.loaded
        elif site == FORMAT_ADDRESS:
            offset, = machine.get(vm.reg_read(x.UC_X86_REG_R12) + 0x80, 'I')
            observations['formatted_blocks'].append((function, offset, f'{vm.reg_read(x.UC_X86_REG_R15):x}'))
        elif vm.reg_read(x.UC_X86_REG_AL):
            op, _, _, operands = machine.get(vm.reg_read(x.UC_X86_REG_RDX), 'IIQQ')
            kind, disp = machine.get(operands + 16 * 3, 'B7xq')
            assert kind == 2
            offset, = machine.get(vm.reg_read(x.UC_X86_REG_R12) + 0x80, 'I')
            cursor, = machine.get(state + 0x14, 'I')
            observations['visits'].append((function, offset, names[op], disp, cursor))

    machine.watch((SITE, RETURN, WORKER, FORMAT_ADDRESS, CLASSIFIED), watch)
    return observations


def compare_prefetch_graph(source, observed, policy, decisions):
    if policy is None:
        assert not observed and 'prefetch' not in decisions
        return
    functions = {rva: remove_decoded_nops(fn) for rva, fn in source.functions.items()}
    offsets = {label: header.offset for label, header in source.headers.items()}

    def hints(graph):
        return [(rva, offsets[block.label], rows) for rva, fn in sorted(graph.items()) for block in fn.blocks
                if (rows := [(row.opcode, row.operands[3][1]) for row in block.code if row.opcode in PREFETCH_OPCODES])]

    output = apply_decoded_prefetch(functions, offsets, policy)
    assert observed['before'] == hints(functions) and observed['after'] == hints(output.functions)
    addressed = [(rva, offsets[block.label], prefetch_block_address(rva, offsets[block.label]))
                 for rva, fn in sorted(functions.items()) for block in fn.blocks]
    assert observed['formatted_blocks'] == addressed
    visits, cursor = [], 0
    for rva, offset, rows in observed['before']:
        for name, delta in reversed(rows):
            visits.append((rva, offset, name, delta, cursor))
            if cursor < len(policy.decisions) and (not policy.blocks or prefetch_block_address(rva, offset) in policy.blocks):
                cursor += 1
    assert observed['visits'] == visits and cursor == observed['consumed_entries'] == output.consumed_entries
    assert observed['modified_blocks'] == output.modified_blocks
    assert decisions['prefetch'] == dict(modified_blocks=output.modified_blocks, removed_hints=output.removed_hints,
                                         consumed_entries=output.consumed_entries)


def numerical_paths(raw, loaded, linked, output_rva, entries, calls):
    module = pefile.PE(data=raw)
    guest = Uc(UC_ARCH_X86, UC_MODE_64)
    guest.mem_map(loaded, module.OPTIONAL_HEADER.SizeOfImage)
    guest.mem_write(loaded, module.get_memory_mapped_image(ImageBase=loaded))
    guest.mem_map(loaded + output_rva, (len(linked) + 4095) & -4096)
    guest.mem_write(loaded + output_rva, linked)
    stop, stack, buffer = 0x33330000, 0x33338008, 0x33332100
    guest.mem_map(stop, 0x10000)
    guest.mem_write(stack, struct.pack('<Q', stop))
    words = [(i * 0x9E3779B9 + 0x10203040) & 0xFFFFFFFF for i in range(128)]
    guest.mem_write(buffer, struct.pack(f'<{len(words)}I', *words))
    offsets = []
    guest.hook_add(UC_HOOK_CODE, lambda vm, pc, size, _: offsets.append(pc - loaded))
    for entry, count, seed in calls:
        offsets.clear()
        for register, value in ((x.UC_X86_REG_RSP, stack), (x.UC_X86_REG_ECX, count),
                                (x.UC_X86_REG_EDX, seed), (x.UC_X86_REG_R8, buffer)):
            guest.reg_write(register, value)
        guest.emu_start(loaded + entries[entry], stop, count=2000)
        value = guest.reg_read(x.UC_X86_REG_EAX)
        assert (guest.reg_read(x.UC_X86_REG_RIP), guest.reg_read(x.UC_X86_REG_RSP), guest.reg_read(x.UC_X86_REG_RCX)) == (
            stop, stack + 8, 0)
        assert value == expected_result(entry, count, seed)
        yield value, tuple(offsets)


def linked_execution(directory, raw, loaded, linked, output_rva, ranges, exports):
    module = pefile.PE(data=raw)
    memory = module.get_memory_mapped_image()
    assert len(memory) <= output_rva
    memory = memory.ljust(output_rva, b'\0') + linked
    entries = {name: output_rva + ranges[rva][0][0] for name, rva in exports.items()}
    calls = [(entry, *args) for entry in sorted(entries) for args in EXECUTION_INPUTS]
    original = fixture_calls(directory, memory, exports, calls)
    translated = fixture_calls(directory, memory, entries, calls)
    assert original == list(numerical_paths(raw, loaded, linked, output_rva, exports, calls))
    assert translated == list(numerical_paths(raw, loaded, linked, output_rva, entries, calls))
    assert all(before[0] == after[0] for before, after in zip(original, translated, strict=True))
    assert all(pc < output_rva for _, path in original for pc in path)
    assert all(pc >= output_rva for _, path in translated for pc in path)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    executed = Counter(pc for _, path in translated for pc in path)
    hint_traces = []
    for pc, count in sorted(executed.items()):
        row = next(decoder.disasm(memory[pc:pc+15], pc, count=1))
        name = row.mnemonic.upper()
        if name in PREFETCH_OPCODES:
            hint_traces.append((pc-output_rva, name, row.operands[0].mem.disp, count))
    return dict(calls_per_image=len(calls), inputs=EXECUTION_INPUTS, translated_entries=entries,
                returns_sha256=z.sha(b''.join(struct.pack('<I', value) for value, _ in translated)),
                executed_linked_hints=hint_traces, original_instruction_visits=sum(len(path) for _, path in original),
                linked_instruction_visits=sum(len(path) for _, path in translated))


def compare(image, module, raw, section, exports, wire, decoded, loaded, tool, directory, control):
    source = build(module, section, decoded, wire, tool, loaded)
    offsets = source.headers
    driver, kernel = exports['driver'], exports['kernel']
    kernel_blocks = source.functions[kernel].blocks
    loop, = (b for b in kernel_blocks if any(row.opcode == 'PREFETCHNTA' for row in b.code))
    odd, = (b for b in kernel_blocks if any(row.opcode == 'PREFETCHT0' for row in b.code))
    mixed = PrefetchPolicy(('keep', 'true', 'false', 'false', 'true'), (0, 0, *RETARGETED, 0),
                           (prefetch_block_address(kernel, offsets[odd.label].offset),
                            prefetch_block_address(driver, offsets[driver].offset),
                            prefetch_block_address(kernel, offsets[loop.label].offset)))
    policy = {'disabled': None, 'empty': PrefetchPolicy(), 'mixed': mixed}[control]
    predicted = predict(source, tool, prefetch=policy)
    blocks, forms, order, _, decisions = predicted
    assert source.functions.keys() == set(exports.values()) and decisions['inlined_sites'] == 0
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)

    discovery = z.replay(image, module, section, wire, decoded, loaded, filename=NAME)
    machine = AddressFilterCompiler(image, module, raw, loaded, filename=NAME)
    z.writer.initialize_handler_cache(machine, image)
    z.writer.replay_compiler(machine, image, module, section, wire, decoded, discovery, loaded)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    configure_prefetch(machine, policy)
    observed = native_prefetch(machine, image, source.opcodes)
    compiler = verify_native_prediction(machine, image, module, section, predicted, built, ranges,
                                        settings={SETTING: int(policy is not None)})
    compare_prefetch_graph(source, observed, policy, decisions)
    stages = [s['name'] for s in compiler['stages']]
    assert len(stages) == 14 + int(policy is not None)
    if policy is not None:
        assert stages[1:4] == ['RemoveNops', PASS, 'NormalizeCFG']
    execution = linked_execution(directory, raw, loaded, built[-1], output_rva, ranges, exports)
    assert len(execution['executed_linked_hints']) == {'disabled': 7, 'empty': 0, 'mixed': 5}[control]
    if control == 'mixed':
        assert set(RETARGETED) <= {delta for _, _, delta, _ in execution['executed_linked_hints']}
        assert decisions['prefetch'] == dict(modified_blocks=3, removed_hints=2, consumed_entries=5)
    if control == 'empty':
        assert decisions['prefetch'] == dict(modified_blocks=5, removed_hints=7, consumed_entries=0)
    return dict(policy=policy._asdict() if policy is not None else None, compiler=compiler,
                native_prefetch=observed, execution=execution)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        module, raw, section, exports = compile_fixture(directory, cc, False, False, filename=NAME,
                                                        fixture=FIXTURES / 'prefetch_integer_loop.S', export_prefix='prefetch')
        text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
        decoded = independent_decode(text, section.VirtualAddress)
        wire, trace = profile_source(directory, module, raw, section, exports)
        tool = build_encoder(directory)
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        controls = {}
        for control in ('disabled', 'empty', 'mixed'):
            outcomes = []
            for loaded in z.BASES:
                outcomes.append(compare(image, module, raw, section, exports, wire, decoded, loaded, tool, directory, control))
                gc.collect()
            first, second = outcomes
            assert first == second
            controls[control] = first
    assert len({run['compiler']['linked_sha256'] for run in controls.values()}) == 3
    assert len({run['execution']['returns_sha256'] for run in controls.values()}) == 1
    return dict(dll_sha256=z.REFERENCE_SHA256, llvm_version=version, load_addresses=z.BASES, exports=exports,
                module_sha256=z.sha(raw), text_sha256=z.sha(text), profile_sha256=z.sha(wire), measured_profile=trace,
                scope='The full optional pass runs with original native formatting and decimal parsing in the '
                      'initialized compiler VM. The source profile and executed numerical paths match the x86-64 '
                      'host and Unicorn. At both image addresses native pass fingerprints and unlinked and linked '
                      'bytes match the independent decoded compiler.', controls=controls)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
