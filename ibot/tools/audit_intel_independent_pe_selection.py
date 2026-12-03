"""Exercise section-weighted function selection on a complete, separately linked AMD64 program."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_OID, uuid5

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as reg

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from .audit_intel_cross_section_discovery import DiscoveredSections
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import EMPTY_FUNCTION_INDEX, native_blocks
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pe_switch_profile import PackagedDiscovery
from .audit_intel_retained_profile_exchange import codeview, exchange, match_image
from .audit_intel_wrapper_profile import later_filters
from .audit_package_btf0 import TRACE_AGENT_SHA256
from .audit_package_decoded_function_filter import FILTER
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe


SOURCE = Path(__file__).with_name('fixtures') / 'cross_section_calls.S'
NAME = 'calls.exe'


def build(directory, padding, *, source=SOURCE):
    subprocess.run(['gcc', f'-DLEAF_PADDING={padding}', '-c', str(source), '-o', 'calls.o'], cwd=directory, check=True)
    subprocess.run(['ld', '-m', 'i386pep', '--no-insert-timestamp', '--build-id=none', '--strip-all',
                    '--image-base=0x140000000', '--section-start=.aux=0x140008000',
                    '--subsystem', 'console', '-e', 'driver', '-o', NAME, 'calls.o'], cwd=directory, check=True)
    data = bytearray((directory / NAME).read_bytes())
    image = pefile.PE(data=bytes(data), fast_load=True)
    guid = uuid5(NAMESPACE_OID, hashlib.sha256(data).hexdigest())
    record = b'RSDS' + guid.bytes_le + struct.pack('<I', 1) + b'calls.pdb\0'
    section, = (s for s in image.sections if s.Name.rstrip(b'\0') == b'.cvinfo')
    index = image.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    assert index.Size == 0 and 28 + len(record) <= section.Misc_VirtualSize
    rva, offset = section.VirtualAddress, section.PointerToRawData
    struct.pack_into('<2I', data, index.get_file_offset(), rva, 28)
    struct.pack_into('<IIHHIIII', data, offset, 0, 0, 0, 0, 2, len(record), rva + 28, offset + 28)
    data[offset + 28:offset + 28 + len(record)] = record
    image = pefile.PE(data=bytes(data), fast_load=True)
    struct.pack_into('<I', data, image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'), image.generate_checksum())
    image = pefile.PE(data=bytes(data), fast_load=True)
    image.parse_data_directories(directories=[3, 6])
    assert codeview(image) == (guid, 1) and len(image.DIRECTORY_ENTRY_EXCEPTION) * 12 == image.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size
    assert image.FILE_HEADER.NumberOfSymbols == 0 and image.OPTIONAL_HEADER.CheckSum == image.generate_checksum()
    return bytes(data), image


def sample_entries(image, base, entries):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    vm.mem_write(base, image.get_memory_mapped_image())
    stack, done = 0x7201008, 0x7203000
    vm.mem_map(stack - 0x1008, 0x4000)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {i.address: i for start, size in profile_sections(image, 0)
            for i in decoder.disasm(image.get_data(start, size), start)}
    trace = []
    vm.hook_add(UC_HOOK_CODE, lambda machine, pc, size, data: trace.append(pc - base))
    branches, intervals, returns = Counter(), Counter(), []
    for n, entry in enumerate(entries):
        trace.clear()
        arg = 17 * n - 35
        vm.mem_write(stack, struct.pack('<Q', done))
        vm.reg_write(reg.UC_X86_REG_RSP, stack)
        vm.reg_write(reg.UC_X86_REG_ECX, arg & 0xffffffff)
        vm.reg_write(reg.UC_X86_REG_EAX, 0xdeadbeef)
        vm.emu_start(base + entry, done, count=32)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == done and vm.reg_read(reg.UC_X86_REG_RSP) == stack + 8
        value = vm.reg_read(reg.UC_X86_REG_EAX)
        assert value == (arg + 7) & 0xffffffff
        returns.append(value)
        first = None
        for src, dst in zip(trace, trace[1:] + [None], strict=True):
            ins = code[src]
            if ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_RET):
                if first is not None:
                    intervals[first, src] += 1
                if dst is not None:
                    branches[src, dst] += 1
                first = dst
    calls = [(a, b) for a, b in branches if code[a].group(capstone.CS_GRP_CALL)]
    return branches, intervals, returns, calls


def sample(image, base, runs):
    branches, intervals, returns, calls = sample_entries(image, base, (image.OPTIONAL_HEADER.AddressOfEntryPoint,) * runs)
    assert len(calls) == 2 and len(branches) == 4 and len(intervals) == 4
    assert {runs} == set(branches.values()) == set(intervals.values())
    return branches, intervals, returns, calls


def native_extents(translator, image, base):
    probe = PackagedDiscovery(translator)
    probe.vm.mem_map(base + 0x4000, image.OPTIONAL_HEADER.SizeOfImage - 0x4000)
    probe.vm.mem_write(base, image.get_memory_mapped_image())
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    extents = {}
    for start, _ in profile_sections(image, 0):
        section = image.get_section_by_rva(start)
        found = probe.discover_mapped(base, section, directory.VirtualAddress, directory.Size, True)
        assert found.extents == exception_function_extents(image, section)
        extents[start] = found.extents
    return extents


def select(translator, raw, image, base, extents, response, root, *, observe_section=None):
    wide, narrow = profile_vectors(response, root)
    output, _, ranges = attach_sections(BRANCH.iter_unpack(wide), RANGE.iter_unpack(narrow),
                                        (base,), 0, profile_sections(image, base))
    counts = {(a - base, b - base): n for a, targets in output.items() for b, (n, _) in targets.items()}
    intervals = [(a - base, b - base, n) for a, b, n in ranges]
    sections = []
    for start, size in profile_sections(image, 0):
        probe = DiscoveredSections(translator, raw, start, response, source_image=image, profile_root=root)
        maxima = {}

        def before_filter(vm, pc, length, data):
            for va, function in probe.read_index(FRAME + 0xc0):
                blocks, _ = native_blocks(probe, function, base)
                maxima[va - base] = max(b.initial_count for b in blocks)

        site = probe.base + FILTER
        probe.vm.hook_add(UC_HOOK_CODE, before_filter, begin=site, end=site)
        frequency = probe.apply(bytes(image.get_data(start, size)), base, extents[start], counts, intervals,
                                {}, {}, True)
        surviving = () if probe.post_decode_stop == EMPTY_FUNCTION_INDEX else later_filters(probe, base)['surviving']
        if observe_section is not None:
            observe_section(probe)
        sections.append(dict(section=start, virtual_size=size, exception_extents=extents[start],
                             candidates=[a for a, _, _ in probe.windows], decoded=probe.decoded, windows=probe.window_outputs,
                             block_count_maxima=sorted(maxima.items()), frequency=frequency['retained_rvas'],
                             post_decode_stop=probe.post_decode_stop, final=surviving))
    return sections


def compare_fixture(translator, producer, client, padding):
    with TemporaryDirectory() as temp:
        raw, image = build(Path(temp), padding)
    assert len(image.DIRECTORY_ENTRY_EXCEPTION) == 4
    identity = IdentityProbe(translator, file_view=0x30000000, file_size=len(raw))
    identity.machine.mem_write(identity.file_view, raw)
    guid, age = codeview(image)
    placements = []
    for base in BASES:
        results = []
        extents = native_extents(translator, image, base)
        for n in (10, 11, 20, 21):
            branches, intervals, returns, calls = sample(image, base, n)
            wire = write_codeview_profile(NAME, guid, age, [(*e, v, 0) for e, v in sorted(branches.items())],
                                          [(*e, v) for e, v in sorted(intervals.items())])
            response, proof, module, digest = exchange(producer, client, wire)
            assert module['identity']['guid'] == str(guid) and module['identity']['tail'] == age
            root = proof['profile_root']
            accepted, services = match_image(identity, response, root, NAME)
            assert accepted and services == ('map', 'unmap', 'close', 'close')
            sections = select(translator, raw, image, base, extents, response, root)
            outer, inner = (t for _, t in calls)
            owning, other = sections
            assert owning['candidates'] == [outer, inner]
            expected = [(outer, 2 * n)]
            if padding == 4:
                expected.append((inner, n))
            assert owning['decoded'] == [entry for entry, _ in expected] and owning['block_count_maxima'] == expected
            assert not other['candidates'] and not other['decoded'] and other['post_decode_stop'] == EMPTY_FUNCTION_INDEX
            assert owning['frequency'] == owning['final'] == tuple(r for r, count in expected if count > 20)
            results.append(dict(runs=n, original_calls=calls,
                                input_branch_rows=[[a, b, v] for (a, b), v in sorted(branches.items())],
                                input_intervals=[[a, b, v] for (a, b), v in sorted(intervals.items())], returned_values=returns,
                                btf0_sha256=digest, gtr0_sha256=proof['sha256'], image_matched=accepted, sections=sections))
        placements.append(results)
    assert placements[0] == placements[1]
    return dict(pe_sha256=hashlib.sha256(raw).hexdigest(), module=NAME, guid=str(guid), age=age,
                entry=image.OPTIONAL_HEADER.AddressOfEntryPoint, leaf_size=4 + padding, cases=placements[0])


def audit(dll_path, agent_path):
    dll, agent = dll_path.read_bytes(), agent_path.read_bytes()
    if hashlib.sha256(dll).hexdigest() != REFERENCE_SHA256 or hashlib.sha256(agent).hexdigest() != TRACE_AGENT_SHA256:
        raise ValueError('Expected the pinned translator and trace agent')
    translator = pefile.PE(data=dll, fast_load=True)
    translator.parse_data_directories(directories=[1])
    producer = AgentTraceResponseProbe(pefile.PE(data=agent, fast_load=True))
    client = IntelTraceClientProbe(translator)
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, load_addresses=BASES,
                fixture_source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                fixtures=[compare_fixture(translator, producer, client, padding) for padding in (3, 4)])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--agent', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    agent = args.agent or args.dll.resolve().parent.parent / TRACE_AGENT_SHA256[:16] / 'trace-agent.exe'
    args.out.write_text(json.dumps(audit(args.dll, agent), indent=2) + '\n')


if __name__ == '__main__':
    main()
