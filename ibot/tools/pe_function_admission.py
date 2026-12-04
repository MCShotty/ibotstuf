"""Derive function boundaries for Intel's AMD64 profile-guided selection."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
import struct

import capstone

from ..reference.direct_function_discovery import decoder_window
from ..reference.function_boundaries import reconcile_function_extent
from ..reference.function_frequency import DEFAULT_EXE_FREQUENCY, exe_frequency_threshold
from ..reference.profile_records import BRANCH, RANGE, U64_MAX, attach_sections, profile_sections, profile_vectors
from .pe_image_switches import image_tables
from .pe_profile_flow import DiscoveryFlow, direct_address, discover
from .pe_profile_intake import candidate_windows
from .xed_section_index import section_index


@dataclass
class ProfiledSection:
    mapped: bytes
    start: int
    end: int
    indexed: set
    failures: list
    extents: dict
    limits: dict
    tables: dict
    outside: dict
    outgoing: dict
    incoming: dict
    flow: DiscoveryFlow


def scan_profiled_section(module, section, profile, decoded, xed):
    mapped = module.get_memory_mapped_image()
    start, size = section.VirtualAddress, section.Misc_VirtualSize
    heads, failures = section_index(xed, mapped, start, size)
    indexed = set(heads)
    root, = struct.unpack_from('<I', profile)
    branches, ranges = profile_vectors(profile, root)
    outgoing, incoming, intervals = attach_sections(BRANCH.iter_unpack(branches), RANGE.iter_unpack(ranges),
                                                    (0,), 0, profile_sections(module, 0))
    extents, candidates = candidate_windows(module, section, decoded, outgoing, incoming)
    limits = {r: end for r, end, admitted in candidates if admitted}
    outside = {}
    tables, _ = image_tables(module, mapped, limits, indexed, failures, rejected=outside)
    flow = discover(mapped, limits, indexed, failures, tables, incoming, outgoing, intervals)
    return ProfiledSection(mapped, start, start + size, indexed, failures, extents, limits,
                           tables, outside, outgoing, incoming, flow)


@dataclass(frozen=True)
class CaseProbe:
    segments: tuple[tuple[int, ...], ...]
    leaves: tuple[tuple[int, int], ...]

    @property
    def marks_window(self):
        return bool(self.leaves) and all(2 <= reason <= 4 for _, reason in self.leaves)


def analyze_outside_case(section, case, decoder):
    """Classify destinations in the bounded linear scan at the first out-of-window table word."""
    pc = case.target
    targets, segments = [], []
    closed = False
    # The first segment can be followed by up to two continuations for an open conditional path.
    for _ in range(3):
        if not section.start <= pc < section.end:
            break
        members = []
        raw = section.mapped[pc:min(pc + 64 * 15, section.end)]
        for at, size, name, operand in decoder.disasm_lite(raw, pc, count=64):
            name = name.rsplit(' ', 1)[-1]
            unconditional = name in ('jmp', 'ljmp') or name.startswith('ret')
            if unconditional or name.startswith('j'):
                if closed:
                    break
                target = None if name.startswith('ret') else direct_address(operand)
                targets.append(target)
                closed = unconditional
            members.append(at)
            pc = at + size
        segments.append(tuple(members))
        if closed or not members or not targets:
            break
    visited = {at for group in segments for at in group}
    leaves = []
    for dest in targets:
        if dest is None:
            leaves.append((U64_MAX, 4))
        elif case.owner <= dest < case.upper and dest in section.indexed:
            leaves.append((dest, 2))
        else:
            leaves.append((dest, 3 if dest in visited else 5))
    return CaseProbe(tuple(segments), tuple(leaves))


def outbound_conditions(section, jumps, decoder):
    conditional = {}
    for pc, target in jumps:
        if pc in section.indexed:
            _, size, name, _ = next(decoder.disasm_lite(section.mapped[pc:pc + 15], pc, count=1))
            name = name.rsplit(' ', 1)[-1]
            if name != 'jmp' and name.startswith('j'):
                conditional[pc] = size, target
    sites = sorted(conditional)
    switches = defaultdict(list)
    for pc, table in section.tables.items():
        switches[table.owner].append(pc)
    marked = []
    for r, end in section.limits.items():
        bound, admit = decoder_window(r, end, section.failures)
        if not admit:
            continue
        nearby = sites[bisect_left(sites, r):bisect_left(sites, bound)]
        for pc in sorted(nearby + switches[r]):
            if pc >= bound:
                break
            if pc in section.tables:
                bound = min(bound, section.tables[pc].address)
            else:
                size, target = conditional[pc]
                if not r <= target < bound and pc + size < bound:
                    marked.append((r, pc))
    return tuple(marked)


@dataclass(frozen=True)
class BoundaryDecision:
    size: int
    calls: bool
    marked: bool
    preserve_size: bool
    final_size: int
    excluded: bool


@dataclass
class FunctionAdmission:
    conditionals: tuple[tuple[int, int], ...]
    probes: dict[int, CaseProbe]
    decisions: dict[int, BoundaryDecision]

    def retained_extents(self):
        return {r: r + d.final_size for r, d in self.decisions.items() if not d.excluded}


def select_functions(module, section, jumps, threshold=DEFAULT_EXE_FREQUENCY, *, speculative=False):
    """Reconcile function extents after applying the configured executable frequency DWORD."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    conditions = outbound_conditions(section, jumps, decoder)
    probes = {pc: analyze_outside_case(section, case, decoder) for pc, case in section.outside.items()
              if section.start <= case.target < section.end}
    marked = {r for r, _ in conditions}
    marked.update(section.outside[pc].owner for pc, probe in probes.items() if probe.marks_window)
    with_tables = {table.owner for table in section.tables.values()}
    extents = tuple(sorted(section.extents.items()))
    decisions = {}
    cutoff = exe_frequency_threshold(threshold)
    for r, count in sorted(section.flow.hottest.items()):
        if count <= cutoff:
            continue
        owner = section.flow.owners[r]
        size = section.flow.ends[r] - r
        calls = r in section.flow.with_calls
        flag, preserve = owner in marked, owner in with_tables
        final_size, excluded = reconcile_function_extent(r, size, extents, module.get_data, call_flag=calls,
                                                        exclusion=flag, preserve_size=preserve, speculative=speculative)
        decisions[r] = BoundaryDecision(size, calls, flag, preserve, final_size, bool(excluded))
    return FunctionAdmission(conditions, probes, decisions)
