"""Replay Intel's whole-section discovery and selection on the matched Windows Mono library."""

import argparse
from collections import Counter, defaultdict
import gc
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x

from ibot.reference.compiler_sections import CompilerSection
from ibot.reference.direct_function_discovery import decoder_window, profiled_candidate_windows, profiled_section_candidates
from ibot.reference.function_frequency import exe_frequency_threshold
from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_leaf_candidate_discovery import CHANGED, SCANNED
from .audit_intel_leaf_decode_windows import EFFECTIVE_WINDOW, FRAME, SCAN_OPTIONS, START_WORKER, STOP, WINDOW_READY, WORKER_RETURN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_thunk_target_discovery import INSTRUCTION_STARTS
from .audit_intel_wrapper_profile import later_filters
from .audit_package_decoded_function_filter import FILTER
from .audit_package_mono_switch_discovery import BASES, BUILD_FRAME, DiscoveryCompiler, FIND_SECTION, READ_SLOT
from .audit_package_profiled_mono_image import MODULE, MODULE_HASH, TRACE
from .audit_package_ranges_to_edges import EXPAND
from .audit_package_trace_catalog import EVIDENCE, read_catalog
from .audit_package_translation_handoff import DEFAULT_FREQUENCY


def fingerprint(values):
    """Count and hash an ordered sequence of unsigned 64-bit module-relative values."""
    values = tuple(values)
    return dict(count=len(values), sha256=hashlib.sha256(struct.pack(f'<{len(values)}Q', *values)).hexdigest())


def independent_decode(raw, start, *, failures=None):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.skipdata = True
    cursor, end = start, start + len(raw)
    previous_failure = False
    heads, calls, jumps, indirect_calls, indirect_jumps = set(), [], [], [], []
    while cursor < end:
        limit = min(cursor + 32768, end)
        # x86 instructions can cross the chunk boundary by at most fourteen bytes.
        for pc, size, name, operand in decoder.disasm_lite(raw[cursor-start:limit-start+14], cursor):
            cursor = pc + size
            if name != '.byte':
                heads.add(pc)
                mnemonic = name.rsplit(' ', 1)[-1]
                if mnemonic == 'call' or mnemonic.startswith(('j', 'loop')):
                    try:
                        target = int(operand, 0)
                    except ValueError:
                        (indirect_calls if mnemonic == 'call' else indirect_jumps).append(pc)
                    else:
                        (calls if mnemonic == 'call' else jumps).append((pc, target))
            elif failures is not None and not previous_failure:
                failures.append(pc)
            previous_failure = name == '.byte'
            if cursor >= limit:
                break
        else:
            raise ValueError(f'Incomplete x86 scan at {cursor:#x}')
    return heads, calls, jumps, indirect_calls, indirect_jumps


class ModuleDiscovery(DiscoveryCompiler):
    arena_size = 1536 * 1024 * 1024

    def run(self, start, stop):
        # The unbroken scan of .text alone exceeds the smaller probes' instruction budget.
        self.vm.emu_start(self.base + start, self.base + stop)
        pc = self.vm.reg_read(x.UC_X86_REG_RIP) - self.base
        assert pc == stop, (hex(start), hex(stop), hex(pc))

    def apply_image_relocations(self, module):
        mapped = bytearray(module.get_memory_mapped_image())
        delta = self.loaded - module.OPTIONAL_HEADER.ImageBase
        counts = Counter()
        for block in getattr(module, 'DIRECTORY_ENTRY_BASERELOC', ()):
            for entry in block.entries:
                if entry.type == 0:
                    continue
                if entry.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_HIGHLOW']:
                    value, = struct.unpack_from('<I', mapped, entry.rva)
                    struct.pack_into('<I', mapped, entry.rva, (value + delta) & 0xffffffff)
                else:
                    assert entry.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_DIR64']
                    value, = struct.unpack_from('<Q', mapped, entry.rva)
                    struct.pack_into('<Q', mapped, entry.rva, (value + delta) & ((1 << 64) - 1))
                    section = module.get_section_by_rva(entry.rva)
                    counts[section.Name.rstrip(b'\0').decode('ascii')] += 1
        self.vm.mem_write(self.loaded, bytes(mapped))
        return dict(sorted(counts.items()))

    def watch(self, sites, callback):
        return [self.vm.hook_add(UC_HOOK_CODE, callback, user_data=rva, begin=self.base+rva, end=self.base+rva)
                for rva in sites]

    def functions(self):
        return {va - self.loaded: ptr for va, ptr in self.read_index(FRAME + 0xc0)}

    def scan(self, module, section, outgoing, incoming, independent):
        loaded = self.loaded
        start, end = section.VirtualAddress, section.VirtualAddress + section.Misc_VirtualSize
        extents = tuple((a-loaded, b-loaded) for a, b in self.read_index(FRAME + 0x150))
        assert extents == exception_function_extents(module, section)
        initial = tuple(a for a, _ in extents)
        assert self.keys(FRAME + 0xb60, loaded) == initial
        stages = []

        def capture(vm, pc, size, rva):
            tree = FRAME + 0xb60 if rva == SCANNED else vm.reg_read(x.UC_X86_REG_RBP) + 0x330
            group = self.keys(tree, loaded)
            if rva == SCANNED or group:
                stages.append(group)

        hooks = self.watch((SCANNED, CHANGED), capture)
        self.run(SCAN_OPTIONS, STOP)
        self.run(0x1a1689, 0x18167a)
        for hook in hooks:
            self.vm.hook_del(hook)
        candidates = self.keys(FRAME + 0xb60, loaded)
        failures = self.keys(FRAME + 0x278, loaded)
        lo, hi = self.get(self.base + INSTRUCTION_STARTS, '2Q')
        heads = tuple(va-loaded for va, in struct.iter_unpack('<Q', self.vm.mem_read(lo, hi-lo)))
        assert all(a < b for a, b in zip(heads, heads[1:]))
        head_set = set(heads)
        other, calls, jumps, indirect_calls, indirect_jumps = independent
        self.intel_only_starts = sorted(head_set - other)
        seeds = profiled_section_candidates(start, end, initial, calls, (), indirect_calls, (), outgoing)
        assert stages[0] == seeds
        expected = profiled_section_candidates(start, end, initial, calls, jumps, indirect_calls, indirect_jumps, outgoing)
        assert candidates == expected and set(candidates) == set().union(*stages)
        windows = profiled_candidate_windows(candidates, end, extents, incoming)
        return windows, failures, dict(
            exception_entries=fingerprint(initial), call_and_exception_seeds=fingerprint(seeds),
            shared_jump_rounds=stages[1:], candidates=fingerprint(candidates), failure_positions=fingerprint(failures),
            intel_instruction_starts=fingerprint(heads), independent_instruction_starts=fingerprint(sorted(other)),
            intel_only=fingerprint(self.intel_only_starts), independent_only=fingerprint(sorted(other - head_set)),
            unindexed_profile_sources=sorted(set(outgoing) - head_set),
            unindexed_profile_destinations=sorted(set(incoming) - head_set))

    def decode(self, windows, failures):
        loaded = self.loaded
        observed, admitted, returns, effective = [], [], [], []
        substitutions = defaultdict(dict)
        self.signed_table_bases = {}

        def capture(vm, pc, size, rva):
            owner, = self.get(FRAME + 0xb50, 'Q')
            owner -= loaded
            if rva == WINDOW_READY:
                observed.append((owner, self.get(FRAME + 0x5f0, 'Q')[0]-loaded))
            elif rva == START_WORKER:
                admitted.append(owner)
            elif rva == WORKER_RETURN:
                returns.append((owner, vm.reg_read(x.UC_X86_REG_AL)))
            elif rva == EFFECTIVE_WINDOW:
                effective.append((owner, vm.reg_read(x.UC_X86_REG_R10)-loaded))
            else:
                frame = vm.reg_read(x.UC_X86_REG_RBP)
                inst, = self.get(frame + 0x2a0, 'Q')
                jump = self.get(inst + 0x50, 'Q')[0] - loaded
                address = vm.reg_read(x.UC_X86_REG_RDI)
                table = vm.reg_read(x.UC_X86_REG_R14) - loaded
                if rva == READ_SLOT:
                    base = vm.reg_read(x.UC_X86_REG_R15) - loaded
                    previous = self.signed_table_bases.setdefault((jump, table), base)
                    assert previous == base
                    return
                assert self.get(address, 'i') == (0,) and vm.reg_read(x.UC_X86_REG_RDX) == frame + 0x50
                target = self.get(frame + 0x50, 'Q')[0] - loaded
                substitutions[jump, table][address-loaded] = target

        hooks = self.watch((WINDOW_READY, START_WORKER, EFFECTIVE_WINDOW, WORKER_RETURN, READ_SLOT, 0x1a525b), capture)
        self.run(0x18167a, 0x1818bd)
        for hook in hooks:
            self.vm.hook_del(hook)
        assert observed == [(a, b) for a, b, _ in windows]
        assert admitted == [a for a, _, ok in windows if ok] == [a for a, _ in returns]
        limits = {a: b for a, b, ok in windows if ok}
        assert all(b == decoder_window(a, limits[a], failures)[0] for a, b in effective)
        return substitutions, dict(windows_checked=len(observed),
                                   window_endpoints=fingerprint(v for pair in observed for v in pair),
                                   admitted=fingerprint(admitted), worker_return_values=dict(sorted(Counter(
                                       str(ok) for _, ok in returns).items())),
                                   effective_windows=len(effective), clipped_windows=sum(b != limits[a] for a, b in effective))

    def select(self, profile, *, observe_frequency=None):
        decoded = self.functions()
        self.finish_section(profile)
        self.run(0x181450, EXPAND)
        structural = self.functions()
        self.run(EXPAND, FILTER)
        counted = self.functions()
        assert structural == counted
        assert self.get(FRAME + 0xd40, '2Q') == (0, 0)
        hottest = {}
        for rva, ptr in counted.items():
            lo, hi = self.get(ptr + 0x40, '2Q')
            hottest[rva] = max((self.get(self.get(p, 'Q')[0] + 0x1c0, 'Q')[0] for p in range(lo, hi, 8)), default=0)
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        setting, = self.get(options + 0x1d0, 'Q')
        cutoff = exe_frequency_threshold(self.get(setting + 0x30, 'I')[0])
        self.run(FILTER, FILTERED)
        retained = self.functions()
        assert tuple(retained) == tuple(rva for rva, freq in hottest.items() if freq > cutoff)
        if observe_frequency is not None:
            observe_frequency(hottest)
        return dict(decoded=fingerprint(decoded), structurally_retained=fingerprint(structural),
                    frequency_retained=fingerprint(retained), default_frequency=DEFAULT_FREQUENCY,
                    exactly_at_threshold=sum(n == cutoff for n in hottest.values()),
                    tables_after_frequency=sum(self.get(ptr + 0xb8, 'Q')[0] for ptr in retained.values()))


def table_sections(probe, vector, module, substitutions, outgoing):
    p, loaded = probe, probe.loaded
    context = p.compiler_context(vector)
    sections, handles = [], []

    def capture(vm, pc, size, rva):
        if rva == 0x13a30e:
            site = p.get(BUILD_FRAME + 0xd8, 'Q')[0] - loaded
            address = p.get(BUILD_FRAME + 0x348, 'Q')[0] - loaded
            node, = p.get(BUILD_FRAME + 0x108, 'Q')
            owner = p.get(node + 0x20, 'Q')[0] - loaded
            dest_vector, = p.get(BUILD_FRAME + 0xe0, 'Q')
            lo, hi = p.get(dest_vector, '2Q')
            targets = [va-loaded for va, in struct.iter_unpack('<Q', vm.mem_read(lo, hi-lo))]
            kind = vm.reg_read(x.UC_X86_REG_EDI)
            assert kind == 0
            words = p.get(loaded + address, f'{len(targets)}i')
            assert words == struct.unpack(f'<{len(targets)}i', module.get_data(address, 4*len(targets)))
            observed_zeros = substitutions.get((site, address), {})
            zeros = [(i, observed_zeros[address + 4*i]) for i, word in enumerate(words) if word == 0]
            replacements = dict(zeros)
            base = p.signed_table_bases[site, address]
            assert targets == [replacements[i] if value == 0 else base + value for i, value in enumerate(words)]
            section = module.get_section_by_rva(address).Name.rstrip(b'\0').decode('ascii')
            sampled = outgoing.get(site, {})
            sections.append(dict(owner=owner, jump=site, table=address, source_section=section,
                                 kind=kind, slots=len(targets), distinct_targets=len(set(targets)),
                                 sampled_targets=len(set(targets).intersection(sampled)),
                                 profiled_executions=sum(n for n, _ in sampled.values()),
                                 zero_replacements=zeros, targets_sha256=fingerprint(targets)['sha256']))
            if base:
                sections[-1]['relative_base_rva'] = base
        else:
            row = sections[-1]
            handle, = p.get(BUILD_FRAME + 0x380, 'Q')
            raw, raw_len, start, length, _, alignment, section_type, flags = p.get(handle + 0x38, '5Q3I')
            buf, = p.get(handle + 8, 'Q')
            name = bytes(vm.mem_read(buf, p.get(handle + 0x18, 'Q')[0])).decode('ascii')
            assert (raw, raw_len, section_type) == (start, length, 1)
            expected = CompilerSection.decoded_table(loaded + row['table'], row['slots'], row['kind'])
            assert CompilerSection(name, start, length, alignment, flags) == expected
            row['section_bytes'] = length
            handles.append(handle)

    hooks = p.watch((0x13a30e, 0x13a518), capture)
    p.vm.reg_write(x.UC_X86_REG_RAX, FRAME + 0xc0)
    p.run(0x139ad9, 0x13a61c)
    for hook in hooks:
        p.vm.hook_del(hook)
    result = p.reserve(24)
    assert len(handles) == len({row['table'] for row in sections}) == len(sections)
    for row, handle in zip(sections, handles, strict=True):
        p.call(FIND_SECTION, context, result, loaded + row['table'])
        assert p.get(result, 'Q') == (handle,) and p.get(result + 0x10, 'B') == (0,)
    return sections


def finish_replay(p, vector, module, substitutions, outgoing):
    # The early builder is an independent observation of the frequency-filter output.
    # Put back the live outer registers before Intel reconciles the function boundaries.
    saved = p.vm.context_save()
    try:
        early = table_sections(p, vector, module, substitutions, outgoing)
    finally:
        p.vm.context_restore(saved)
    later = later_filters(p, p.loaded)
    survivors = p.functions()
    saved = p.vm.context_save()
    try:
        final = table_sections(p, vector, module, substitutions, outgoing)
    finally:
        p.vm.context_restore(saved)
    assert final == [row for row in early if row['owner'] in survivors]
    return dict(tables_after_frequency=early,
                boundary_resizes=later['resized'], boundary_removals=later['removed'],
                nearby_targets=later['nearby_target'], boundary_retained=fingerprint(survivors),
                retained_table_jumps=[row['jump'] for row in final])


def replay(image, module, section, serialized, independent, loaded, *, filename=MODULE):
    p = ModuleDiscovery(image, module, loaded, filename=filename)
    return replay_probe(p, module, section, serialized, independent)


def replay_probe(p, module, section, serialized, independent):
    loaded = p.loaded
    start = section.VirtualAddress
    end = start + section.Misc_VirtualSize
    relocations = p.apply_image_relocations(module)
    vector, root, raw_outgoing, raw_incoming, ranges = p.prepare_discovery(module, serialized, start, end)
    outgoing = {a-loaded: {b-loaded: counts for b, counts in group.items()} for a, group in raw_outgoing.items()}
    incoming = {a-loaded for a in raw_incoming}
    windows, failures, scan = p.scan(module, section, outgoing, incoming, independent)
    substitutions, workers = p.decode(windows, failures)
    filters = p.select(root)
    compiler = finish_replay(p, vector, module, substitutions, outgoing)
    assert filters['tables_after_frequency'] == len(compiler['tables_after_frequency'])
    return dict(dir64_relocations=relocations, profile_sources=len(outgoing), profile_destinations=len(incoming),
                profile_rows=sum(len(dest) for dest in outgoing.values()), profile_ranges=len(ranges),
                section_rva=start, section_bytes=end-start, scan=scan, workers=workers, filters=filters, compiler=compiler)


def audit(dll, module_path, tables, members):
    assert hashlib.sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    assert hashlib.sha256(module_path.read_bytes()).hexdigest() == MODULE_HASH
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = pefile.PE(str(module_path), fast_load=True)
    module.parse_data_directories(directories=[5, 6])
    section, = (s for s in module.sections if s.Characteristics & 0x20000000)
    trace = read_catalog(tables, members)[-1][TRACE + '.bin']
    serialized = (members / trace['member']).read_bytes()
    old = json.loads((EVIDENCE / 'package-mono-switch-discovery.json').read_bytes())
    assert hashlib.sha256(serialized).hexdigest() == old['shipped_sha256']
    independent = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    runs = []
    for loaded in BASES:
        runs.append(replay(image, module, section, serialized, independent, loaded))
        gc.collect()
    return compare(dll, image, old, runs)


def compare(dll, image, old, runs):
    code, verified = observe_instruction_ranges(dll, image, {
        'initial_seeds_and_shared_jumps': (SCANNED, 0x1a0c24),
        'direct_call_seeds': (0x1a0863, 0x1a090c),
        'range_check_sampled_call_target': (0x1a0bb0, 0x1a0bf0),
        'shared_jump_promotion': (0x1a1440, 0x1a146c),
        'invoke_admitted_worker': (START_WORKER, 0x181ccf),
        'zero_word_and_signed_targets': (0x1a5219, 0x1a5262),
        'read_function_table_vectors': (0x139b30, 0x139b9d),
        'register_compiler_section': (0x13a4fb, 0x13a518)})
    assert code[0x1a5232].op_str == '0x1a5251' and code[0x1a5257].op_str == 'rdx, [rbp + 0x50]'
    assert code[0x1a525b].op_str == '0xa0cc0'
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    by_jump = {row['jump']: row for row in runs[0]['compiler']['tables_after_frequency']}
    for case in old['runs'][0]['cases']:
        desc = case['descriptor']
        assert desc['jump_rva'] in runs[0]['compiler']['retained_table_jumps']
        row = by_jump[desc['jump_rva']]
        assert (row['table'], row['section_bytes']) == (desc['table_rva'], desc['section_size'])
        assert row['targets_sha256'] == fingerprint(desc['targets'])['sha256']
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=old['shipped_sha256'], load_addresses=BASES, instructions=verified,
                result=runs[0], scope=[
                    'The entire original Windows Mono code section, exception directory and shipped BTF0 profile '
                    'drive the native candidate scanner, workers and selection. All image DIR64 relocations are applied.',
                    'The optional external candidate file is absent. Windows allocation, synchronization and module '
                    'queries are modeled. Both placements execute Intel x86-64 code in Unicorn.',
                    'The compiler section builder is entered independently on each function tree. Subsequent '
                    'optimization passes and final Mono image emission are outside this replay.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', required=True, type=Path)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, module, args.tables, args.members), indent=2) + '\n')


if __name__ == '__main__':
    main()
