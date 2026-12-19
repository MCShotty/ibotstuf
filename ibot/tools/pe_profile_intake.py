"""Construct profiled AMD64 input graphs from Windows PE code, unwind and import directories, and BTF0."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
import struct

import pefile

from ibot.reference.compiler_sections import CompilerSection, section_at
from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.debug_function_addresses import debug_excluded_functions
from ibot.reference.decoded_call_promotion import RIP, annotation_value, set_annotation
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, X86_NOPS
from ibot.reference.decoded_profile_counts import (CountBlock, expand_decoded_ranges, lifted_branch_counts,
                                                   lifted_entry_counts, lifted_successor_words)
from ibot.reference.discovery_cache import cached_layout
from ibot.reference.direct_function_discovery import decoder_window, profiled_candidate_windows, profiled_section_candidates
from ibot.reference.function_boundaries import reconcile_function_extent
from ibot.reference.function_frequency import DEFAULT_EXE_FREQUENCY, exe_frequency_threshold
from ibot.reference.incomplete_function_filter import incomplete_leaf
from ibot.reference.inline_module import DirectTarget
from ibot.reference.inline_traversal import POP_OPCODES
from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import BRANCH, RANGE, U64_MAX, attach_sections, profile_sections, profile_vectors
from ibot.reference.promotion import CallProfileEntry, hardware_call_profile
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.tools.audit_package_mono_module_discovery import fingerprint, independent_decode
from ibot.tools.decoded_dispatch_inputs import SourceBlock
from ibot.tools.llvm19_mc import instruction_flags
from ibot.tools.pe_image_switches import ImageBaseTable, image_tables, source_code_ends, table_clips
from ibot.tools.pe_leaf_graph import ImageSwitch, reachable_leaf


DIRECT_JUMPS = frozenset(('JMP_1', 'JMP_2', 'JMP_4'))
STACK_RESTORES = POP_OPCODES | {'LEAVE', 'LEAVE64'}
# Named annotation identities are private to this graph. Handles are source instruction RVAs.
COUNT, CALL_PROFILE = 16, 17
PIC_LEA, PIC_RELATED, TABLE_ADDRESS, INDEX_REGISTER = 11, 12, 13, 14
SOURCE_TAGS = dict(Count=COUNT, CallProfile=CALL_PROFILE, PICJumpTableLEA=PIC_LEA, PICJumpTableRelatedInstr=PIC_RELATED,
                   JumpTableAddress=TABLE_ADDRESS, JTIndexReg=INDEX_REGISTER)


@dataclass(frozen=True)
class TableRelativeSwitch:
    jump: int
    load: int
    add: int
    lea: int
    address: int
    targets: tuple[int, ...]


def candidate_windows(module, section, decoded, outgoing, incoming):
    _, calls, jumps, indirect_calls, indirect_jumps = decoded
    start = section.VirtualAddress
    end = start + section.Misc_VirtualSize
    extents = dict(exception_function_extents(module, section))
    candidates = profiled_section_candidates(start, end, extents, calls, jumps, indirect_calls, indirect_jumps, outgoing)
    return extents, profiled_candidate_windows(candidates, end, extents.items(), incoming)


def import_slots(module):
    module.parse_data_directories(directories=[1])
    return {imp.address - module.OPTIONAL_HEADER.ImageBase
            for lib in getattr(module, 'DIRECTORY_ENTRY_IMPORT', ()) for imp in lib.imports}


def is_import_jump(source, slots):
    row = source.instruction
    if row.opcode != 'JMP64m' or row.operands[:3] != ((1, RIP), (2, 1), (1, 0)):
        return False
    (kind, displacement), segment = row.operands[3:]
    return kind == 2 and segment == (1, 0) and source.address + source.size + displacement in slots


def memory_tail_operand(row):
    """Recognize an AMD64 fixed pointer slot or a pointer-width indexed slot."""
    if row.opcode != 'JMP64m':
        return False
    base, scale, index, _, segment = row.operands
    return base in ((1, 0), (1, RIP)) and segment == (1, 0) and (index == (1, 0) or scale == (2, 8))


def code_at_load_address(module, section, loaded):
    """Use the loader's instruction operands when the selected PE code has base relocations."""
    directories = module.OPTIONAL_HEADER.DATA_DIRECTORY
    if loaded == module.OPTIONAL_HEADER.ImageBase or len(directories) <= 5 or not directories[5].Size:
        return module
    if not hasattr(module, 'DIRECTORY_ENTRY_BASERELOC'):
        module.parse_data_directories(directories=[5])
    if not any(entry.type and section.contains_rva(entry.rva)
               for block in getattr(module, 'DIRECTORY_ENTRY_BASERELOC', ()) for entry in block.entries):
        return module
    # pefile rebases in place. Keep the input available at its preferred base for other placements.
    copy = pefile.PE(data=module.__data__[:], fast_load=True)
    copy.parse_data_directories(directories=[5])
    copy.relocate_image(loaded)
    return copy


def source_bodies(module, windows, extents, tool, imports, decoded):
    heads, _, _, _, indirect_jumps = decoded
    indexed = {}
    for rva, limit, admitted in windows:
        if admitted and rva in extents:
            i = bisect_left(indirect_jumps, rva)
            if i < len(indirect_jumps) and indirect_jumps[i] < limit:
                indexed[rva] = limit
    image_switches = {}
    code_ends = {}
    if indexed:
        mapped = module.get_memory_mapped_image()
        image_switches, _ = image_tables(module, mapped, indexed, heads, ())
        embedded = {t.owner: indexed[t.owner] for t in image_switches.values()
                    if t.owner < t.address < indexed[t.owner]}
        if embedded:
            code_ends, _ = source_code_ends(mapped, embedded, image_switches, ())
    bodies = {}
    thunks = set()
    for rva, limit, admitted in windows:
        if not admitted:
            continue
        if rva not in extents:
            code = module.get_data(rva, 6)
            if (len(code) == 6 and code[:2] == b'\xff\x25' and rva + 6 <= limit
                    and rva + 6 + struct.unpack_from('<i', code, 2)[0] in imports):
                limit = rva + 6
                thunks.add(rva)
            else:
                bodies[rva], switches = reachable_leaf(module, rva, limit, tool)
                image_switches.update(switches)
                continue
        end = code_ends.get(rva, limit)
        bodies[rva] = decode_source(tool, module.get_data(rva, end - rva), rva)
    return bodies, thunks, image_switches


def signed_dispatch(module, body, index, roots, descriptors):
    """Recognize a bounded switch whose signed entries are relative to the table."""
    if index < 4:
        return None
    load, add, jump = body[index-2:index+1]
    if load.instruction.opcode != 'MOVSX64rm32' or add.instruction.opcode not in ('ADD64rr', 'ADD64rr_REV'):
        return None
    dst, base, scale, subscript, displacement, segment = load.instruction.operands
    if (scale, displacement, segment) != ((2, 4), (2, 0), (1, 0)) or dst == base or subscript[0] != 1:
        return None
    if jump.instruction.operands != (dst,) or add.instruction.operands != (dst, dst, base):
        return None
    # Validate the unsigned bounds check on this dispatch, including register aliases.
    guard_index = index - 3
    while guard_index >= 1:
        row = body[guard_index].instruction
        if row.opcode == 'LEA64r' and row.operands[0] == base and roots[base[1]] != roots[subscript[1]]:
            guard_index -= 1
        elif (row.opcode in ('MOV32rr', 'MOV32rr_REV') and row.operands[0] == row.operands[1]
              and roots[row.operands[0][1]] == roots[subscript[1]]):
            guard_index -= 1
        else:
            break
    if guard_index < 1:
        return None
    cmp, guard = body[guard_index-1:guard_index+1]
    if (cmp.instruction.opcode not in ('CMP32ri8', 'CMP32ri', 'CMP64ri8', 'CMP64ri32')
            or not guard.instruction.opcode.startswith('JCC_') or guard.instruction.operands[1] != (2, 7)):
        return None
    checked, (kind, maximum) = cmp.instruction.operands
    if checked[0] != 1 or roots[checked[1]] != roots[subscript[1]] or kind != 2 or maximum < 0:
        return None
    # Walk backward to the closest definition of the base or one of its aliases.
    for source in reversed(body[:index-2]):
        row = source.instruction
        descriptor = descriptors[row.opcode]
        defined = [v for k, v in row.operands[:descriptor.explicit_definitions] if k == 1]
        if all(roots[v] != roots[base[1]] for v in (*defined, *descriptor.implicit_definitions)):
            continue
        if row.opcode != 'LEA64r' or row.operands[:4] != (base, (1, RIP), (2, 1), (1, 0)):
            return None
        _, _, _, _, (kind, disp), seg = row.operands
        if kind != 2 or seg != (1, 0):
            return None
        table = source.address + source.size + disp
        break
    else:
        return None
    section = module.get_section_by_rva(table)
    if section is None or section.IMAGE_SCN_MEM_EXECUTE:
        return None
    available = min(section.Misc_VirtualSize, section.SizeOfRawData) - (table - section.VirtualAddress)
    if available < 4:
        return None
    words = module.get_data(table, available - available % 4)
    heads = {row.address for row in body}
    end = body[-1].address + body[-1].size
    targets = []
    for (delta,) in struct.iter_unpack('<i', words):
        target = table + delta if delta else end
        if delta and target not in heads:
            break
        targets.append(target)
    if maximum >= len(targets):
        return None
    return TableRelativeSwitch(jump.address, load.address, add.address, source.address, table, tuple(targets))


def dispatch_tables(module, bodies, tool, image_switches, extents):
    roots, descriptors = llvm_lift_tables(tool)
    tables, switches = {}, dict(image_switches)
    for rva, body in bodies.items():
        for i, row in enumerate(body):
            if row.instruction.opcode != 'JMP64r':
                continue
            switch = image_switches.get(row.address)
            if switch is None and rva in extents:
                switch = signed_dispatch(module, body, i, roots, descriptors)
            if switch is not None:
                tables[row.address] = rva, switch.address, switch.targets
                switches[row.address] = switch
    return tables, switches


def partition(bodies, tables, flags):
    references = {dest for body in bodies.values() for row in body if (dest := row.direct_target()) is not None}
    references.update(dest for _, _, targets in tables.values() for dest in targets)
    grouped = {}
    edges = {}
    for rva, body in bodies.items():
        leaders = {rva} | {row.address for row in body if row.address in references or row.instruction.opcode == 'INT3'}
        for row, following in zip(body, body[1:]):
            name = row.instruction.opcode
            if (name.startswith('JCC_') or name == 'INT3') and following.instruction.opcode in DIRECT_JUMPS:
                continue
            if flags[name] & (1 << 9) or name == 'INT3':
                leaders.add(following.address)
        blocks = {}
        for row in body:
            if row.address in leaders:
                at = row.address
                blocks[at] = []
            blocks[at].append(row)
        for pc, rows in blocks.items():
            last = rows[-1]
            name = last.instruction.opcode
            following = last.address + last.size
            if last.address in tables:
                targets = sorted(set(tables[last.address][2]))
            elif name.startswith('JCC_'):
                targets = (last.direct_target(), following)
            elif name in DIRECT_JUMPS:
                targets = [last.direct_target()]
                if len(rows) > 1 and rows[-2].instruction.opcode.startswith('JCC_'):
                    targets.insert(0, rows[-2].direct_target())
            elif flags[name] & (1 << 9) or name == 'INT3':
                targets = ()
            else:
                targets = (following,)
            edges[pc] = tuple(target for target in targets if target in leaders)
        grouped[rva] = blocks
    return grouped, edges


def reachable_code_end(rva, blocks, edges):
    """Find the provisional function end from the local decoded CFG."""
    pending, reached = [rva], set()
    while pending:
        pc = pending.pop()
        if pc not in reached:
            reached.add(pc)
            pending.extend(edges[pc])
    last = blocks[max(reached)][-1]
    return last.address + last.size


def count_profile(rva, blocks, edges, outgoing, incoming, ranges, *, lifted=False, range_misses=U64_MAX):
    last_row = next(reversed(blocks.values()))[-1]
    limit = last_row.address + last_row.size

    def outside_entries(pc):
        return sum(n for origin, (n, _) in incoming.get(pc, {}).items() if not rva <= origin < limit) & U64_MAX

    initial_edges = {}
    scan = []
    for pc, rows in blocks.items():
        last = rows[-1]
        for target in edges[pc]:
            branch = last.address
            if (len(rows) > 1 and last.instruction.opcode in DIRECT_JUMPS
                    and rows[-2].instruction.opcode.startswith('JCC_') and rows[-2].direct_target() == target):
                branch = rows[-2].address
            if target in outgoing.get(branch, {}):
                initial_edges[pc, target] = outgoing[branch][target]
        peak = 0
        for row in rows:
            name = row.instruction.opcode
            target = row.direct_target()
            if lifted and target is None:
                continue
            if name.startswith('CALL') or (name.startswith('JMP') and target not in blocks):
                peak = max(peak, sum(n for n, _ in outgoing.get(row.address, {}).values()) & U64_MAX)
        # Key traversal ranges by block start until they are committed to the final source instruction.
        scan.append(CountBlock(pc, last.address + last.size, pc, edges[pc], peak))
    committed, weights, counts = expand_decoded_ranges(scan, {k: n for k, (n, _) in initial_edges.items()}, ranges)
    if lifted:
        updates = {}
        for pc, target, count in committed:
            branch = blocks[pc][-1].address
            if branch not in updates:
                updates[branch] = outgoing.get(branch, {}).copy()
            previous, misses = updates[branch].get(target, (0, U64_MAX))
            if misses == U64_MAX:
                misses = range_misses
            updates[branch][target] = ((previous + count) & U64_MAX, misses)
        expanded = outgoing | updates
        branches = {pc: lifted_successor_words(rows, edges[pc], expanded) for pc, rows in blocks.items()}
        weights = [tuple(n for n, _ in group) for group in branches.values()]
        visits = lifted_branch_counts(scan, weights, lifted_entry_counts(rva, blocks, incoming))
        return outside_entries(rva), visits, branches, len(committed)
    added = {(a, b) for a, b, _ in committed}
    entering = Counter()
    branches = {}
    for pc, ordered in zip(blocks, weights, strict=True):
        values = []
        for target, n in zip(edges[pc], ordered, strict=True):
            entering[target] += n
            misses = initial_edges.get((pc, target), (0, U64_MAX if (pc, target) in added else 0))[1]
            values.append((n, misses))
        branches[pc] = tuple(values)
    visits = {pc: max(count, (outside_entries(pc) + entering[pc]) & U64_MAX)
              for pc, count in zip(blocks, counts, strict=True)}
    return outside_entries(rva), visits, branches, len(committed)


@dataclass
class ProfiledInput:
    functions: dict[int, DecodedFunction]
    headers: dict[int, SourceBlock]
    symbols: dict[int, DirectTarget]
    targets: dict[int, tuple[str, int]]
    profiles: dict[int, tuple[CallProfileEntry, ...]]
    counts: dict[int, int]
    discovery: dict
    opcodes: dict[str, int]
    evidence: dict
    image_switches: dict[int, ImageSwitch | ImageBaseTable | TableRelativeSwitch]

    def profile_entries(self, row):
        return self.profiles.get(annotation_value(row, CALL_PROFILE), ())


def bind_instruction(source, blocks, selected, table_starts, symbol, import_tail, *, image_switch=None, indirect_tail=False):
    row = source.instruction
    name = row.opcode
    operands = list(row.operands)
    target = source.direct_target()
    tail = import_tail or indirect_tail or (name in DIRECT_JUMPS and target not in blocks)
    if target is not None:
        if not name.startswith('CALL') and target in blocks:
            key = target
        else:
            key = symbol('function' if target in selected else 'source', target)
        operands[0] = (5, key)
    else:
        for i, operand in enumerate(operands[:-3]):
            if operand == (1, RIP):
                scale, index, (kind, disp) = operands[i+1:i+4]
                if (scale[0], index[0], kind) != (2, 1, 2):
                    raise ValueError('Unexpected RIP displacement')
                address = source.address + source.size + disp
                kind = 'source'
                if address in table_starts:
                    kind = 'table'
                elif address in selected:
                    kind = 'function'
                operands[i+3] = (5, symbol(kind, address))
    if image_switch is not None:
        if name not in ('MOV32rm', 'MOVSX64rm32') or operands[4] != (2, image_switch.address):
            raise ValueError('Unexpected image-relative table load')
        name = 'MOVSX64rm32'
        operands[4] = (5, symbol('image_relative_table', image_switch.address))
    if import_tail or indirect_tail:
        name = {'JMP64m': 'JMP32m', 'JMP64r': 'JMP32r'}[name]
    elif tail and name in DIRECT_JUMPS:
        # The builder gives a cross-function jump a full displacement before writer relaxation.
        name = 'JMP_4'
    row = row._replace(opcode=name, operands=tuple(operands))
    return row, tail, target


def lifted_profiles(groups, edges, tables, imports, outgoing, incoming, ranges, *, range_misses=U64_MAX):
    weighted, indirect_tails = {}, set()
    committed = 0
    for rva, blocks in groups.items():
        valid = True
        for rows in blocks.values():
            jump = rows[-1]
            op = jump.instruction
            if op.opcode not in ('JMP64r', 'JMP64m') or jump.address in tables or is_import_jump(jump, imports):
                continue
            restores_stack = any(row.instruction.opcode in STACK_RESTORES for row in rows[:-1])
            if memory_tail_operand(op) or len(blocks) == 1 or restores_stack:
                indirect_tails.add(jump.address)
            else:
                valid = False
                break
        frequency, visits, weights, added = count_profile(
            rva, blocks, edges, outgoing, incoming, ranges, lifted=True, range_misses=range_misses)
        if not valid:
            visits = dict.fromkeys(blocks, U64_MAX)
            visits[rva] = sum(n for n, _ in incoming.get(rva, {}).values()) & U64_MAX
        weighted[rva] = frequency, valid, visits, weights
        committed += added
    return weighted, indirect_tails, committed


def build_from_cached_ranges(module, section, decoded, wire, tool, loaded, records):
    """Lift the selected PE section using identity-matched discovery records and the current BTF0 profile."""
    module = code_at_load_address(module, section, loaded)
    root, = struct.unpack_from('<I', wire)
    branch_bytes, range_bytes = profile_vectors(wire, root)
    outgoing, incoming, ranges = attach_sections(BRANCH.iter_unpack(branch_bytes), RANGE.iter_unpack(range_bytes),
                                                 (0,), 0, profile_sections(module, 0))
    restored, areas = cached_layout(records, 0)
    first = section.VirtualAddress
    windows = [(rva, rva + size, True) for rva, size in restored if first <= rva < first + section.Misc_VirtualSize]
    extents = dict(exception_function_extents(module, section))
    imports = import_slots(module)
    flags = instruction_flags(tool)
    bodies, _, switches = source_bodies(module, windows, extents, tool, imports, decoded)
    tables, switches = dispatch_tables(module, bodies, tool, switches, extents)
    code = CompilerSection.code(section.Name.rstrip(b'\0').decode('ascii', errors='replace'), first, section.Misc_VirtualSize)
    indexed = sorted((code, *areas), key=lambda s: s.start)
    tables = {pc: row for pc, row in tables.items() if (area := section_at(indexed, row[1])) and area.flags & 1}
    switches = {pc: switch for pc, switch in switches.items() if pc in tables}
    groups, edges = partition(bodies, tables, flags)
    weighted, tails, committed = lifted_profiles(groups, edges, tables, imports, outgoing, incoming, ranges, range_misses=0)
    evidence = dict(cached_functions=len(windows), cached_table_sections=len(areas))
    return assemble(groups, edges, tables, switches, weighted, outgoing, imports, flags, loaded, evidence=evidence,
                    range_updates=committed, indirect_tails=tails)


def build(module, section, decoded, wire, tool, loaded, *, leaves_only=False, other_functions=(), filter_incomplete=False,
          speculative=False, debug_no_optimize_func_addresses='', exe_frequency=DEFAULT_EXE_FREQUENCY, decoder_failures=None):
    module = code_at_load_address(module, section, loaded)
    root, = struct.unpack_from('<I', wire)
    branch_bytes, range_bytes = profile_vectors(wire, root)
    profiled_sections = profile_sections(module, 0)
    outgoing, incoming, ranges = attach_sections(BRANCH.iter_unpack(branch_bytes), RANGE.iter_unpack(range_bytes),
                                                 (0,), 0, profiled_sections)
    extents, windows = candidate_windows(module, section, decoded, outgoing, incoming)
    if leaves_only:
        windows = [(r, end, admitted) for r, end, admitted in windows if r not in extents]
    if decoder_failures is None:
        decoder_failures = []
        independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress,
                           failures=decoder_failures)
    admitted_windows = [(r, end) for r, end, admitted in windows if admitted]
    effective = [(r, *decoder_window(r, end, decoder_failures)) for r, end in admitted_windows]
    imports = import_slots(module)
    bodies, thunks, image_switches = source_bodies(module, effective, extents, tool, imports, decoded)
    flags = instruction_flags(tool)
    tables, image_switches = dispatch_tables(module, bodies, tool, image_switches, extents)
    groups, edges = partition(bodies, tables, flags)
    retained, boundary_excluded = [], []
    exception_rows = tuple(extents.items())
    table_owners = {owner for owner, _, _ in tables.values()}
    cutoff = exe_frequency_threshold(exe_frequency)
    for rva, blocks in groups.items():
        _, visits, _, _ = count_profile(rva, blocks, edges, outgoing, incoming, ranges)
        if not any(n > cutoff for n in visits.values()):
            continue
        body = bodies[rva]
        limit = body[-1].address + body[-1].size
        indexed = rva in extents
        end = reachable_code_end(rva, blocks, edges) if indexed else limit
        calls = any(row.address < end and row.instruction.opcode.startswith('CALL') for row in body)
        outbound = [row for row in body if row.instruction.opcode.startswith('JCC_') and row.direct_target() not in blocks
                    and (not indexed or row.address + row.size < limit)]
        final_size, exclusion = reconcile_function_extent(rva, end-rva, exception_rows, module.get_data,
                                                           call_flag=calls, exclusion=bool(outbound),
                                                           preserve_size=rva in table_owners, speculative=speculative)
        if exclusion:
            boundary_excluded.append(dict(rva=rva, calls=calls, outbound_conditions=[
                (row.address, row.direct_target()) for row in outbound]))
            continue
        if rva + final_size < limit:
            bodies[rva] = tuple(row for row in body if row.address < rva + final_size)
        retained.append(rva)
    if filter_incomplete or boundary_excluded or debug_no_optimize_func_addresses:
        other_functions = set(other_functions).difference(row['rva'] for row in boundary_excluded)
    if debug_no_optimize_func_addresses:
        # Intel removes these starts from the reconciled index before creating function symbols.
        if not profiled_sections:
            raise ValueError('A debug address list requires a selected code section')
        first_text = profiled_sections[0][0]
        debug_removed = set(debug_excluded_functions(set(retained) | other_functions, first_text,
                                                     debug_no_optimize_func_addresses))
        retained = [rva for rva in retained if rva not in debug_removed]
        other_functions.difference_update(debug_removed)
    selected = {r: bodies[r] for r in retained}
    tables = {pc: item for pc, item in tables.items() if item[0] in selected and pc <= selected[item[0]][-1].address}
    # Lifting bounds each table by the next registered table in the image. Intel removes the
    # whole owner when the lifted slot count differs from the function decoder's count.
    sites = {pc: (address, len(targets)) for pc, (_, address, targets) in tables.items()}
    lift_exclusions = [(tables[pc][0], pc, expected, actual) for pc, expected, actual in table_clips(sites)]
    if lift_exclusions:
        removed = {owner for owner, _, _, _ in lift_exclusions}
        selected = {r: body for r, body in selected.items() if r not in removed}
        tables = {pc: row for pc, row in tables.items() if row[0] not in removed}
        other_functions = set(other_functions) - removed
    image_switches = {pc: switch for pc, switch in image_switches.items() if pc in tables}
    groups, edges = partition(selected, tables, flags)
    weighted, indirect_tails, committed = lifted_profiles(groups, edges, tables, imports, outgoing, incoming, ranges)
    evidence = dict(branch_rows=len(branch_bytes)//BRANCH.size, range_rows=len(range_bytes)//RANGE.size,
                    candidates=fingerprint(r for r, _, _ in windows), admitted=fingerprint(r for r, _ in admitted_windows),
                    admitted_import_thunks=len(thunks),
                    selected=fingerprint(retained), selected_import_thunks=len(thunks.intersection(retained)))
    rejected = [(r, end) for r, end, large_enough in effective if not large_enough]
    if rejected:
        evidence['short_decode_windows'] = rejected
    if lift_exclusions:
        evidence['table_lift_exclusions'] = lift_exclusions
    if debug_no_optimize_func_addresses:
        evidence['debug_address_filter'] = dict(first_text_rva=first_text, removed=sorted(debug_removed))
    source = assemble(groups, edges, tables, image_switches, weighted, outgoing, imports, flags, loaded,
                      evidence=evidence, range_updates=committed, other_functions=other_functions,
                      indirect_tails=indirect_tails)
    if filter_incomplete:
        removed = {rva: block for rva, function in source.functions.items()
                   if (block := incomplete_leaf(function, flags)) is not None}
        if removed:
            # The native removal keeps the lifted blocks of every surviving caller.
            groups = {rva: blocks for rva, blocks in groups.items() if rva not in removed}
            tables = {pc: item for pc, item in tables.items() if item[0] not in removed}
            image_switches = {pc: switch for pc, switch in image_switches.items() if pc in tables}
            source = assemble(groups, edges, tables, image_switches, weighted, outgoing, imports, flags, loaded,
                              evidence=evidence, range_updates=committed, other_functions=other_functions - removed.keys(),
                              indirect_tails=indirect_tails)
        source.evidence['incomplete_filter'] = dict(removed=removed, retained=fingerprint(source.functions))
    if leaves_only or speculative:
        source.evidence['boundary_exclusions'] = boundary_excluded
    return source


def assemble(groups, edges, tables, image_switches, weighted, outgoing, imports, flags, loaded, *,
             evidence, range_updates, other_functions=(), indirect_tails=()):
    """Bind the selected LLVM instructions, profile records, block metadata and switch symbols."""
    table_starts = {address for _, address, _ in tables.values()}
    table_owners = {r for r, _, _ in tables.values()}
    fetches = {s.load: s for s in image_switches.values() if not isinstance(s, TableRelativeSwitch)}
    switch_tags = {}
    for switch in image_switches.values():
        switch_tags[switch.lea] = (PIC_LEA, TABLE_ADDRESS)
        switch_tags[switch.load] = switch_tags[switch.add] = (PIC_RELATED,)
        switch_tags[switch.jump] = (INDEX_REGISTER,)
    bindings = {}

    def symbol(kind, rva):
        return bindings.setdefault((kind, rva), -1 - len(bindings))

    registry_rvas = groups.keys() | set(other_functions)
    direct = {symbol('function', r): DirectTarget(r, 0) for r in sorted(registry_rvas)}
    registry = {loaded + target.function: key for key, target in direct.items()}
    functions, headers, profiles, counts = {}, {}, {}, {}
    symbolic = 0
    instructions = 0
    for rva, blocks in groups.items():
        fn_count, valid, visits, weights = weighted[rva]
        result = []
        for pc, rows in blocks.items():
            code = []
            for source in rows:
                row, tail, target = bind_instruction(source, blocks, registry_rvas, table_starts, symbol,
                                                     is_import_jump(source, imports), image_switch=fetches.get(source.address),
                                                     indirect_tail=source.address in indirect_tails)
                name = row.opcode
                symbolic += sum(k == 5 for k, _ in row.operands)
                instructions += 1
                for tag in switch_tags.get(source.address, ()):
                    row = set_annotation(row, tag, source.address)
                if name in X86_NOPS:
                    row = set_annotation(row, 8, source.size)
                if tail:
                    row = set_annotation(row, 4, 1)
                if name.startswith('JCC_') and target not in blocks:
                    row = set_annotation(row, 5, loaded + target)
                if source.address == rows[-1].address:
                    row = set_annotation(row, 6, source.address-rva)
                transfers = outgoing.get(source.address, {})
                if transfers and (name.startswith('CALL') or tail) and target is not None:
                    counts[source.address] = sum(n for n, _ in transfers.values()) & U64_MAX
                    row = set_annotation(row, COUNT, source.address)
                elif transfers and (source.address in tables or
                                    target is None and (name.startswith('CALL') or name in ('JMP64r', 'JMP64m') or tail)):
                    absolute = {loaded + dst: sample for dst, sample in transfers.items()}
                    profiles[source.address] = hardware_call_profile(absolute, registry)
                    row = set_annotation(row, CALL_PROFILE, source.address)
                code.append(row)
            indirect = code[-1].opcode.startswith(('JMP64', 'JMP32'))
            targets = edges[pc]
            if indirect:
                kinds = (EdgeKind.INDIRECT,) * len(targets)
            elif len(targets) == 2:
                kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)
            else:
                kinds = (EdgeKind.JUMP,) * len(targets)
            successors = tuple(Edge(dst, k, *pair) for dst, k, pair in zip(targets, kinds, weights[pc], strict=True))
            result.append(DecodedBlock(pc, tuple(code), visits[pc], successors, indirect))
            headers[pc] = SourceBlock(offset=pc-rva)
        functions[rva] = DecodedFunction(rva, tuple(result), tuple(blocks), fn_count, translatable=valid,
                                         inline_candidate_allowed=rva not in table_owners)
    table_info = []
    for pc, (owner, address, targets) in tables.items():
        last = next(reversed(groups[owner].values()))[-1]
        end = last.address + last.size
        info = dict(owner=owner, jump=pc, table=address, slots=len(targets))
        switch = image_switches.get(pc)
        if switch is None or isinstance(switch, TableRelativeSwitch):
            info['relative_base_rva'] = address
        # The image-relative worker substitutes the current window limit at a physical zero.
        # A nonzero case can independently target the same address.
        if isinstance(switch, ImageBaseTable):
            zeros = [(i, switch.upper) for i in switch.zeros]
        else:
            zeros = [(i, end) for i, dest in enumerate(targets) if dest == end]
        info.update(targets_sha256=fingerprint(targets)['sha256'], zero_replacements=zeros)
        table_info.append(info)
    discovery = dict(tables_after_frequency=table_info, retained_table_jumps=list(tables))
    evidence = dict(evidence, blocks=len(headers), edges=sum(map(len, edges.values())), instructions=instructions,
                    symbolic_operands=symbolic, committed_range_edges=range_updates, direct_count_sites=len(counts),
                    indirect_profile_sites=len(profiles), switches=table_info)
    return ProfiledInput(functions, headers, direct, {v: k for k, v in bindings.items()}, profiles, counts,
                         discovery, {name: i for i, name in enumerate(flags)}, evidence, image_switches)
