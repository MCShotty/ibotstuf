"""Replay a shipped Intel profile against a publicly recoverable build of the registered Mono runtime."""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from functools import lru_cache
from hashlib import sha1, sha256
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone as cs
from capstone import x86
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as ucx

from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from ibot.reference.profile_records import BRANCH, RANGE, profile_vectors
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_jump_registry import (
    DRIVER_FRAME, DRIVER_SP, INCOMPATIBLE, LOOKUP, OLD_LABEL, OLD_TABLE, REGISTERED, JumpRegistryProbe,
)
from .audit_intel_icp_jump_validation import BC, CLASSIFY, FUNCTION_TREE, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_pic_classification import INSTRUCTIONS, PicClassifierProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_packaged_switch_discovery import CONTINUE, CallerAdmission
from .audit_intel_packaged_switch_tables import PackagedTableProbe, execute_switch
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pe_switch_profile import PackagedDiscovery
from .audit_intel_retained_profile_exchange import codeview, match_image
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import TRACE_AGENT_SHA256
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_catalog import EVIDENCE, RANGES as CATALOG_RANGES, CatalogProbe, read_catalog
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe, check_response
from .llvm19_mc import build_encoder

MODULE = 'mono-2.0-bdwgc.dll'
MODULE_HASH = '9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed'
GIT_BLOB = '50af43ac97c836a2a457fadcd9e9584e7fa6a92e'
TRACE = '2f1a30e6-35d5-4b5e-bdd4-e3be119db54a'
ORIGINS = (
    'https://github.com/ShimaiLudoed/CollectDrone/blob/b045a035fcc0945aa23537ff4fba02af1ccd3a54/'
    'Build/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll',
    'https://github.com/Gragory55/_JDH_Voise/blob/675522558abbb3dacf3c398ade9f29ad7e937a1b/'
    'Unity_Interface/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll',
    'https://github.com/Puget-Sound-Skills-Center/Totally-Not-Ragebait/blob/e00755f0d663780a39a939d5ac23948b58ef8bc1/'
    'MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll',
)
KINDS = {2: 'direct_jump', 3: 'conditional_jump', 4: 'indirect_call', 6: 'direct_call', 8: 'return', 12: 'indirect_jump'}


def delivered_profile(translator, module, raw, tables, members):
    agent, _, manifests, _, rows, profiles = read_catalog(tables, members)
    path = members / agent['member']
    assert sha256(path.read_bytes()).hexdigest() == TRACE_AGENT_SHA256
    image = pefile.PE(str(path), fast_load=True)
    producer = AgentTraceResponseProbe(image)
    code, _ = observe_instruction_ranges(path, image, CATALOG_RANGES)
    schema, upsert = (image.get_string_at_rva(rip_target(code[pc], 1)).decode('ascii') for pc in (0x4959e, 0x49f3b))
    guid, age = codeview(module)
    info = {'guid': str(guid), 'age': age}
    lookup = CatalogProbe(image)
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute(schema)
        db.executemany(upsert, rows)
        chosen = lookup.lookup(db, [dict(name=MODULE, rsds_info=info)])
        other = lookup.lookup(db, [dict(name=MODULE, rsds_info={**info, 'age': age + 1})])
    assert chosen == TRACE and other is None
    name = chosen + '.bin'
    manifest, = (item for item in manifests.values() if item['profile'] == name)
    assert manifest['module'] == MODULE
    profile = (members / profiles[name]['member']).read_bytes()
    identifier = chosen.encode('ascii')
    response = producer.response(profile, identifier)
    proof = check_response(profile, response, IntelTraceClientProbe(translator).decode(response), identifier)
    checked = dict(input_sha256=sha256(profile).hexdigest(), **proof)
    assert checked == json.loads((EVIDENCE / 'package-trace-response.json').read_bytes())['responses'][name]

    identity = IdentityProbe(translator, file_view=0x30000000, file_size=len(raw))
    identity.machine.mem_write(identity.file_view, raw)
    root = proof['profile_root']
    matched, services = match_image(identity, response, root, MODULE)
    debug, = (entry.struct for entry in module.DIRECTORY_ENTRY_DEBUG if entry.struct.Type == 2
              and raw.startswith(b'RSDS', entry.struct.PointerToRawData))
    age_offset = debug.PointerToRawData + 20
    assert struct.unpack_from('<I', raw, age_offset) == (age,)
    identity.machine.mem_write(identity.file_view + age_offset, struct.pack('<I', age + 1))
    wrong_age, controls = match_image(identity, response, root, MODULE)
    assert matched and not wrong_age and services == controls == ('map', 'unmap', 'close', 'close')

    branches, intervals = profile_vectors(response, root)
    outgoing = defaultdict(dict)
    for src_mod, dst_mod, src, dst, count, misses in BRANCH.iter_unpack(branches):
        assert src_mod == dst_mod == 0 and dst not in outgoing[src]
        outgoing[src][dst] = (count, misses)
    ranges = []
    for src_mod, dst_mod, first, last, count in RANGE.iter_unpack(intervals):
        assert src_mod == dst_mod == 0 and first <= last
        ranges.append((first, last, count))
    evidence = dict(trace=chosen, catalog_entries=len(rows), rsds=info, manifest_sha256=manifest['sha256'],
                    response=checked, original_image_match=matched, wrong_age_image_match=wrong_age,
                    wrong_age_catalog_selection=other, identity_file_services=services)
    return outgoing, ranges, evidence


def discover_extents(translator, module, section):
    directory = module.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    extents = exception_function_extents(module, section)
    assert len(extents) == 10519 and all(b <= c for (_, b), (c, _) in zip(extents, extents[1:]))
    discovery = PackagedDiscovery(translator)
    for base in BASES:
        discovery.vm.mem_map(base + 0x4000, module.OPTIONAL_HEADER.SizeOfImage - 0x4000)
        discovery.vm.mem_write(base, module.get_memory_mapped_image())
        result = discovery.discover_mapped(base, section, directory.VirtualAddress, directory.Size, True,
                                           instruction_limit=500_000_000)
        assert result.extents == extents and result.indexed_table_bytes == directory.Size
    packed = b''.join(struct.pack('<II', start, end) for start, end in extents)
    return extents, dict(placements=BASES, exception_rows=directory.Size // 12, indexed_directory_bytes=directory.Size,
                         selected_extents=len(extents), extents_sha256=sha256(packed).hexdigest())


def capstone_kind(insn):
    if insn.group(cs.CS_GRP_RET):
        return 8
    direct = insn.operands[0].type == x86.X86_OP_IMM
    if insn.group(cs.CS_GRP_CALL):
        return 6 if direct else 4
    if insn.mnemonic == 'jmp':
        return 2 if direct else 12
    assert insn.group(cs.CS_GRP_JUMP) and direct
    return 3


def check_branches(translator, section, extents, outgoing, cap):
    native = NativeX86Decoder(translator)
    code, begin = section.get_data(), section.VirtualAddress
    end = begin + section.Misc_VirtualSize
    totals = defaultdict(Counter)
    jumps, missing = [], Counter()
    digest = sha256()
    for site, targets in sorted(outgoing.items()):
        assert begin <= site < end and all(begin <= dst < end for dst in targets)
        payload = code[site - begin:min(site + 15, end) - begin]
        decoded = next(cap.disasm(payload, site, count=1))
        native.load(payload)
        status, insn = native.decode(0, len(payload), site)
        assert status == 0 and (insn.address, insn.size, insn.kind) == (site, decoded.size, capstone_kind(decoded))
        if insn.kind in (2, 3, 6):
            assert list(targets) == [insn.target] and insn.target == decoded.operands[0].imm
        kind = KINDS[insn.kind]
        count, misses = map(sum, zip(*targets.values()))
        totals[kind].update(sites=1, rows=len(targets), count=count, misses=misses)
        digest.update(struct.pack('<IBBII', site, insn.size, insn.kind, insn.opcode, insn.target or 0))
        digest.update(payload[:insn.size])
        if extent_at(extents, site) is None:
            missing[kind] += 1
        if insn.kind == 12:
            jumps.append((count, site))
    all_branches = sum(totals.values(), Counter())
    direct_rows = sum(totals[k]['rows'] for k in ('conditional_jump', 'direct_call', 'direct_jump'))
    return sorted(jumps, reverse=True), dict(kinds=dict(totals), totals=all_branches, direct_rows_matching_target=direct_rows,
                                             sites_outside_extent=missing, instruction_sha256=digest.hexdigest())


def check_intervals(section, ranges, outgoing, cap):
    code, begin = section.get_data(), section.VirtualAddress
    end = begin + section.Misc_VirtualSize

    @lru_cache(maxsize=None)
    def step(pc):
        assert begin <= pc < end
        i = next(cap.disasm(code[pc - begin:min(pc + 15, end) - begin], pc, count=1))
        to_next = i.mnemonic == 'jmp' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == pc + i.size
        terminal = (i.mnemonic in ('jmp', 'ud2', 'hlt') or
                    any(i.group(group) for group in (cs.CS_GRP_CALL, cs.CS_GRP_RET, cs.CS_GRP_INT, cs.CS_GRP_IRET)))
        return i.size, terminal, to_next

    endings = Counter(internal_jumps_to_next_instruction=0, endpoints_at_recorded_branch_sources=0)
    digest = sha256()
    for first, last, count in ranges:
        pc = first
        while pc < last:
            width, terminal, to_next = step(pc)
            assert not terminal or to_next, hex(pc)
            if to_next:
                endings['internal_jumps_to_next_instruction'] += 1
            pc += width
        assert pc == last
        width, _, _ = step(last)
        digest.update(struct.pack('<IIQB', first, last, count, width))
        endings['endpoints_at_recorded_branch_sources'] += last in outgoing
    return dict(rows=len(ranges), count=sum(count for _, _, count in ranges), **endings,
                decoded_addresses=step.cache_info().currsize, interval_sha256=digest.hexdigest())


def dispatch_prefix(module, owner, site, cap):
    first = owner[0]
    through_site = module.get_data(first, site + 15 - first)
    decoded = []
    for insn in cap.disasm(through_site, first):
        decoded.append(insn)
        if insn.address == site:
            break
    assert decoded[-1].address == site and decoded[-1].mnemonic == 'jmp'
    guard = max(i for i, insn in enumerate(decoded) if insn.mnemonic == 'ja')
    prefix = decoded[guard - 1:]
    compare, above, base = prefix[:3]
    assert compare.mnemonic == 'cmp' and compare.operands[0].reg == x86.X86_REG_EAX
    assert compare.operands[1].type == above.operands[0].type == x86.X86_OP_IMM
    assert base.mnemonic == 'lea' and base.operands[1].mem.base == x86.X86_REG_RIP
    assert base.address + base.size + base.operands[1].mem.disp == 0
    return prefix, compare.operands[1].imm + 1, above.operands[0].imm


def classify_prefix(tool, module, prefix, owner, intel, caller, names):
    start, end = prefix[2].address, prefix[-1].address + prefix[-1].size
    raw = module.get_data(start, end - start)
    records = decode_source(tool, raw, start)
    assert [(r.address, r.size) for r in records] == [(i.address, i.size) for i in prefix[2:]]
    operands, locations, normalized = [], [], []
    for record, src in zip(records, prefix[2:], strict=True):
        row = record.instruction
        opcode = intel.opcodes[row.opcode]
        args = [(kind, intel.registers[names[value]] if kind == 1 and value else value) for kind, value in row.operands]
        encoded = intel.encode(opcode, args)
        if encoded != bytes(src.bytes):
            assert src.mnemonic == 'nop' and row.opcode == 'NOOPL'
            normalized.append(dict(rva=src.address, original=bytes(src.bytes).hex(), encoded=encoded.hex()))
        operands.append((opcode, args))
        locations.append(record.address - owner[0])
    result = caller.run(operands, locations)
    assert result['classifier_kind'] == 3 and result['caller_rva'] == CONTINUE and result['memory_record_index'] == 0
    assert result['preceding_records_read'] == list(range(len(records) - 1))

    marker = intel.classifier
    kind, values = marker.classify(operands[:-1], transfer=operands[-1], locations=locations)
    assert kind == result['classifier_kind']
    lea, add, load = ((address - INSTRUCTIONS) // 32 for address in (values[0], values[5], values[6]))
    source = prefix[2:]
    assert (source[lea].mnemonic, source[add].mnemonic, source[load].mnemonic) == ('lea', 'add', 'mov')
    base_reg = source[lea].reg_name(source[lea].operands[0].reg)
    load_src = source[load].operands[1].mem
    index_reg = source[load].reg_name(load_src.index)
    assert index_reg == 'rax' and source[load].reg_name(source[load].operands[0].reg) == 'ecx'
    marker.mark_pic(kind, values, index=intel.registers[index_reg], lea_register=intel.registers[base_reg],
                    table_displacement=load_src.disp, self_defined=False, start_address=module.OPTIONAL_HEADER.ImageBase)
    marks = dict(lea_rva=source[lea].address, load_rva=source[load].address, add_rva=source[add].address,
                 index_register=index_reg, base_register=base_reg, table_rva=load_src.disp, mov_index_self_defined=False)
    return dict(source_rva=start, source_bytes=raw.hex(), llvm_opcodes=[r.instruction.opcode for r in records],
                native_caller=result, marked_instructions=marks, normalized_nops=normalized)


class SourceTableRegistry(JumpRegistryProbe):
    """Continue from the marked numeric PIC operand through section lookup and table registration."""

    def __init__(self, image):
        super().__init__(image)
        self.start = 0x2979DC
        map_ranges(self.machine, image, ((self.start, 0x2979EC), (0x297D41, 0x297D61), (0x297E89, 0x297EAB)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for pc in (0x2FF940, LOOKUP, CLASSIFY):
            self.machine.hook_add(UC_HOOK_CODE, self.record, begin=pc, end=pc)

    def record(self, machine, pc, size, data):
        self.visited.append(pc)

    def compare(self, owner, table, words, code_section):
        payload = struct.pack(f'<{len(words)}I', *words)
        start = owner[0] + TABLE - table
        results = []
        for existing in ('none', 'absolute', 'relative'):
            self.setup(payload, code=code_section, relocations=((), ()), section_prefix=0)
            assert put_address_tree(self, FUNCTION_TREE, [(start, 0)], stride=0x500)[start] == self.owner
            self.put(self.owner + 0x60, 'QQ', start, owner[1] - owner[0])
            if existing != 'none':
                relative = existing == 'relative'
                self.seed_table(kind=int(relative), width=4 if relative else 8, raw_count=len(words), symbol_count=0)
            self.visited = []
            self.put(DRIVER_SP + 0x70, 'Q', TABLE)
            self.put(DRIVER_FRAME + 0xC0, 'B', 3)
            for reg, value in ((ucx.UC_X86_REG_RSP, DRIVER_SP), (ucx.UC_X86_REG_RBP, DRIVER_FRAME),
                               (ucx.UC_X86_REG_RDX, 0), (ucx.UC_X86_REG_R8, TABLE),
                               (ucx.UC_X86_REG_R13, self.owner), (ucx.UC_X86_REG_RSI, 3), (ucx.UC_X86_REG_RDI, table)):
                self.machine.reg_write(reg, value)
            self.machine.emu_start(self.start, 0, count=30_000)
            pc = self.machine.reg_read(ucx.UC_X86_REG_RIP)
            visited = tuple(self.visited)
            assert visited[0] == 0x2FF940 and LOOKUP in visited and (CLASSIFY in visited) == (existing == 'none')
            assert not self.scans
            assert pc == (REGISTERED if existing == 'relative' else INCOMPATIBLE)
            if existing == 'relative':
                assert self.machine.reg_read(ucx.UC_X86_REG_RAX) == OLD_LABEL
            assert self.invoke(LOOKUP, BC, TABLE) == (0 if existing == 'none' else OLD_TABLE)
            results.append(dict(initial_binding=existing, visited_rvas=visited, stop_rva=pc,
                                reused_binding=pc == REGISTERED, scanner_calls=0))
        return results


def check_switch(tool, module, owner, site, targets, cap, intel, caller, reader, registry, names, relocs, exports):
    prefix, count, fallback = dispatch_prefix(module, owner, site, cap)
    base = prefix[2].operands[0].reg
    selection, = [i for i in prefix if i.mnemonic == 'mov']
    memory = selection.operands[1]
    assert memory.type == x86.X86_OP_MEM and memory.size == 4 and memory.mem.scale == 4
    assert memory.mem.base == base and memory.mem.index == x86.X86_REG_RAX
    table = memory.mem.disp
    selectors = [i for i in prefix if i.mnemonic == 'movzx']
    selector_rva = None
    indices = range(count)
    if selectors:
        selector, = selectors
        memory = selector.operands[1]
        assert selector.operands[0].reg == x86.X86_REG_EAX and memory.type == x86.X86_OP_MEM and memory.size == 1
        assert (memory.mem.base, memory.mem.index, memory.mem.scale) == (base, x86.X86_REG_RAX, 1)
        selector_rva = memory.mem.disp
        indices = module.get_data(selector_rva, count)
        assert len(indices) == count
    slots = max(indices) + 1
    assert set(indices) == set(range(slots))
    words = struct.unpack(f'<{slots}I', module.get_data(table, slots * 4))
    assert all(owner[0] <= dest < owner[1] for dest in (*words, fallback))
    assert set(targets) <= set(words) and fallback in words
    assert not any(table <= rva < table + slots * 4 for rva in relocs)
    section = module.get_section_by_rva(table)
    contains_code = bool(section.Characteristics & 0x20)
    assert contains_code and module.get_section_by_rva(table + slots * 4 - 1) == section
    end = table + slots * 4
    if selector_rva is not None:
        assert selector_rva == end
        end += count
    assert owner[0] <= table < end <= owner[1]
    cases = tuple(words[i] for i in indices)
    dispatch = [execute_switch(module, prefix, owner, table, module.get_data(table, end - table),
                               cases, fallback, base_address) for base_address in BASES]
    admission = classify_prefix(tool, module, prefix, owner, intel, caller, names)
    scan = reader.read_switch(table, owner, words, table, contains_code, words)
    registration = registry.compare(owner, table, words, contains_code)
    return dict(site=site, owner=owner, export=exports.get(owner[0]), table_rva=table, selector_rva=selector_rva,
                in_range_inputs=count, slot_input_counts=sorted(Counter(indices).items()), slot_destinations=words,
                out_of_range_destination=fallback, distinct_destinations=len(set(words)),
                profile_targets=[dict(rva=pc, count=n, misses=m) for pc, (n, m) in sorted(targets.items())],
                destinations_without_profile_row=sorted(set(words) - targets.keys()), classification=admission,
                section=section.Name.rstrip(b'\0').decode(), table_slot_dir64_relocations=0,
                native_table_reader=scan, registration=registration, emulated_dispatches=dispatch)


def audit(dll, module_path, tables, members, tool):
    raw = module_path.read_bytes()
    assert sha256(raw).hexdigest() == MODULE_HASH and sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    git_digest = sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()
    assert git_digest == GIT_BLOB
    translator = pefile.PE(str(dll), fast_load=True)
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[0, 5, 6])
    section, = (s for s in module.sections if s.Characteristics & 0x20000000)
    exports = {r.address: r.name.decode('ascii') for r in module.DIRECTORY_ENTRY_EXPORT.symbols if r.name}
    relocs = {r.rva for block in module.DIRECTORY_ENTRY_BASERELOC for r in block.entries if r.type == 10}
    outgoing, ranges, delivery = delivered_profile(translator, module, raw, tables, members)
    extents, discovery = discover_extents(translator, module, section)
    cap = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    cap.detail = True
    jumps, branches = check_branches(translator, section, extents, outgoing, cap)
    intervals = check_intervals(section, ranges, outgoing, cap)
    assert delivery['response']['rows'] == {'40': branches['totals']['rows'], '32': intervals['rows']}
    intel = DecodedJumpTables(translator)
    caller = CallerAdmission(PicClassifierProbe(translator), translator)
    reader = PackagedTableProbe(translator)
    registry = SourceTableRegistry(translator)
    register_listing = subprocess.check_output([tool, '--registers'], text=True).splitlines()
    names = {int(number): name.lower() for number, name in map(str.split, register_listing)}
    witnesses = [pc for _, pc in jumps[:3]]
    # Also exercise a single-stage switch in an exported routine from the same image.
    routine, = (rva for rva, name in exports.items() if name == 'mono_class_from_mono_type')
    _, example = next(row for row in jumps if extent_at(extents, row[1]) == extent_at(extents, routine))
    witnesses.append(example)
    switches = [check_switch(tool, module, extent_at(extents, pc), pc, outgoing[pc], cap, intel, caller,
                             reader, registry, names, relocs, exports) for pc in witnesses]
    return dict(dll_sha256=REFERENCE_SHA256, agent_sha256=TRACE_AGENT_SHA256,
                module=dict(name=MODULE, bytes=len(raw), sha256=MODULE_HASH, git_blob=git_digest,
                            public_sources=ORIGINS, preferred_base=module.OPTIONAL_HEADER.ImageBase),
                delivery=delivery, discovery=discovery, branches=branches, intervals=intervals, switches=switches,
                scope=['Intel catalog and image acceptance use the PE CodeView GUID and age.',
                       'Native compiler and agent routines run in emulation with modeled services.',
                       'The scanner receives a table extent derived from the decoded input range and selector bytes.',
                       'Registration begins at the marked numeric operand with each of three supplied prior binding states.',
                       'The switch dispatch checks start at the unsigned comparison and stop at the selected target.',
                       'Final optimization and emitted code for these Mono functions remain unverified.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', type=Path, required=True)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--llvm-tool', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    with TemporaryDirectory() as tmp:
        tool = args.llvm_tool or build_encoder(Path(tmp))
        result = audit(args.dll, module, args.tables, args.members, tool)
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
