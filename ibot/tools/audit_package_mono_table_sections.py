"""Follow the original section constructors and three routes to table registration on a shipped Mono profile."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x

from ibot.reference.compiler_sections import CompilerSection, section_at
from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_icp_jump_registry import GENERATE_NAME, INCOMPATIBLE, LOOKUP, REGISTER, REGISTERED, REGISTER_NAME
from .audit_intel_icp_jump_validation import CLASSIFY, SCAN, SIGNED_READ
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_interprocedural_references import SECONDARY_ENTRY
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_section_selection import SectionProfileProbe
from .audit_intel_reference_table_resolution import DATA_LOOKUP, RESOLVE
from .audit_intel_x86_native_decode import NativeX86Decoder, RETURN, STACK
from .audit_package_profiled_mono_image import MODULE, MODULE_HASH, delivered_profile
from .audit_package_trace_catalog import EVIDENCE

SCRATCH, CTX, FRAME, SP = 0x6200000, 0x6201000, STACK + 0x9000, STACK + 0x3500
FIND_SECTION, IS_TEXT, CUT_CFG, ACCEPT_CFG = 0x2ff940, 0x2ef940, 0x2948d9, 0x2949fe
HEAP_ENV = 0x17092cc
RANGES = {
    'source_section_constructor_arguments': (0x18c4ea, 0x18c538),
    'install_source_section': (0x18c540, 0x18c57f),
    'target_for_profile_compiler': (0x18c188, 0x18c1d9),
    'other_compiler_target': (0x13906e, 0x1390b1),
    'windows_target': (0x136c84, 0x136cb1),
    'function_and_table_record_split': (0x18b655, 0x18b6ba),
    'first_remaining_record': (0x18b8cf, 0x18b8d9),
    'table_record_address': (0x18cc60, 0x18cca3),
    'table_constructor_arguments': (0x18cd05, 0x18cd69),
    'decoded_table_slot_count': (0x13a303, 0x13a357),
    'decoded_table_padding': (0x13a38a, 0x13a391),
    'decoded_table_constructor': (0x13a3cc, 0x13a43b),
    'store_type_and_flags': (0x13d8a0, 0x13d8cc),
    'latest_start_and_exclusive_end': (0x2ff9dd, 0x2ffa0c),
    'check_format_tag': (0x3b3ae0, 0x3b3af2),
    'code_flag_in_internal_section': (0x2ef940, 0x2ef960),
    'cfg_table_classification': (0x2949e5, 0x294a02),
    'cfg_table_registration': (0x294b1e, 0x294b35),
    'disassembly_table_registration': (0x298170, 0x2981cc),
    'reference_table_registration': (0x2fe265, 0x2fe29c),
}
EXPECTED_CALLS = {REGISTER: [0x294b30, 0x2981c7, 0x2fe297], CLASSIFY: [0x2949f1, 0x29817c, 0x2fe27b]}


def verify_sites(dll, image):
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    sites = {pc: [] for pc in EXPECTED_CALLS}
    for section in image.sections:
        if section.Characteristics & 0x20000000:
            code = section.get_data()
            for match in re.finditer(b'[\xe8\xe9]', code[:-4]):
                pc = section.VirtualAddress + match.start()
                target = pc + 5 + struct.unpack_from('<i', code, match.start() + 1)[0]
                if target in sites:
                    assert match.group() == b'\xe8' and instructions[pc].op_str == hex(target)
                    sites[target].append(pc)
    assert sites == EXPECTED_CALLS
    for pc, name in ((0x18c188, b'x86_64-pc-linux-gnu'), (0x13906e, b'x86_64-pc-linux-gnu'),
                     (0x136c84, b'x86_64-pc-windows-msvc'),
                     (0x18cd05, b'HWPGO_JUMP_TABLE/'), (0x13a3cc, b'HWPGO_JUMP_TABLE/')):
        assert image.get_string_at_rva(rip_target(instructions[pc], 1)) == name
    return dict(instruction_ranges=ranges, direct_calls={hex(pc): rows for pc, rows in sites.items()})


class SectionCompiler(NativeX86Decoder):
    def __init__(self, image, module, loaded, extents):
        super().__init__(image)
        self.loaded = loaded
        self.vm.mem_map(SCRATCH, 0x40000)
        self.vm.mem_map(loaded, module.OPTIONAL_HEADER.SizeOfImage)
        self.vm.mem_write(loaded, module.get_memory_mapped_image())
        self.symbols = {}
        self.events = []
        self.stops = set()
        self.environment = []
        for rva, callback in ((HEAP_ENV, self.getenv), (GENERATE_NAME, self.generate_name), (REGISTER_NAME, self.intern)):
            self.vm.mem_write(self.base + rva, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=self.base + rva, end=self.base + rva)
        for rva in (FIND_SECTION, IS_TEXT, CLASSIFY, SCAN, SIGNED_READ, LOOKUP, REGISTER, REGISTERED, INCOMPATIBLE,
                    SECONDARY_ENTRY, DATA_LOOKUP, CUT_CFG, ACCEPT_CFG):
            self.vm.hook_add(UC_HOOK_CODE, self.record, begin=self.base + rva, end=self.base + rva, user_data=rva)

        self.run(0x18c188, 0x18c1d9)
        self.elf = self.get(FRAME + 0xd60, '6I')
        self.put(CTX + 0x380, 'Q', FRAME + 0xd40)
        self.run(0x136c84, 0x136cb1)
        self.coff = self.get(FRAME - 0x18, '6I')
        assert self.elf[0] == self.coff[0] == 38 and (self.elf[-1], self.coff[-1]) == (3, 1)

        self.put(CTX, 'Q', loaded)
        self.run(0x2fca3c, 0x2fcb73, ((x.UC_X86_REG_RCX, CTX), (x.UC_X86_REG_RDI, CTX), (x.UC_X86_REG_R15, 0)))
        for field in (0x68, 0x78, 0x88, 0xe8):
            head, count = self.get(CTX + field, 'QQ')
            assert count == 0 and self.get(head, 'QQQH') == (head, head, head, 0x101)
        self.run(0x2fd0bf, 0x2fd11e, ((x.UC_X86_REG_RDI, CTX), (x.UC_X86_REG_RBX, 0), (x.UC_X86_REG_RAX, SCRATCH)))
        assert self.get(CTX + 0x421, 'B') == (0,)
        self.put(CTX + 0x3c0, 'Q', SCRATCH + 0x6200)
        self.put(SCRATCH + 0x6208, 'I', 8)
        self.put(SCRATCH + 0x6210, 'B', 1)
        self.put(CTX + 0x2d8, 'Q', SCRATCH + 0x6000)
        put_address_tree(self, SCRATCH + 0x6000, ())
        tree = SCRATCH + 0x40000
        self.vm.mem_map(tree, ((len(extents) + 2) * 0x500 + 4095) & -4096)
        self.owners = put_address_tree(self, tree, ((loaded + a, 0) for a, _ in extents), stride=0x500)
        self.put(CTX + 0xb0, '2Q', tree, len(extents))
        for a, b in extents:
            owner = self.owners[loaded + a]
            self.put(owner + 0x60, 'QQ', loaded + a, b - a)
            self.put(owner + 0xa0, 'Q', CTX)

    def q(self, address):
        return self.get(address, 'Q')[0]

    def record(self, machine, pc, size, rva):
        self.events.append(rva)
        if rva in self.stops:
            machine.emu_stop()

    def getenv(self, machine, pc, size, data):
        key = bytes(machine.mem_read(machine.reg_read(x.UC_X86_REG_RCX), 32)).split(b'\0')[0]
        assert key == b'INTEL_ISA_DISABLE'
        self.environment.append(key.decode())
        machine.reg_write(x.UC_X86_REG_RAX, 0)

    def generate_name(self, machine, pc, size, data):
        dest, table = (machine.reg_read(r) for r in (x.UC_X86_REG_RDX, x.UC_X86_REG_R9))
        assert machine.reg_read(x.UC_X86_REG_RCX) == CTX and table not in self.symbols
        name = f'JUMP_TABLE/{len(self.symbols)}'.encode()
        self.put(dest, '16sQQ', name, len(name), 15)
        machine.reg_write(x.UC_X86_REG_RAX, dest)

    def intern(self, machine, pc, size, data):
        table = machine.reg_read(x.UC_X86_REG_R8)
        string, length = self.get(machine.reg_read(x.UC_X86_REG_RDX), 'QQ')
        assert bytes(machine.mem_read(string, length)) == f'JUMP_TABLE/{len(self.symbols)}'.encode()
        assert machine.reg_read(x.UC_X86_REG_RCX) == CTX and table not in self.symbols
        symbol = SCRATCH + 0x18000 + len(self.symbols) * 0x80
        self.symbols[table] = symbol
        machine.reg_write(x.UC_X86_REG_RAX, symbol)

    def run(self, first, last, registers=(), *, stops=()):
        for reg, value in ((x.UC_X86_REG_RBP, FRAME), (x.UC_X86_REG_RSP, SP), *registers):
            self.vm.reg_write(reg, value)
        self.stops = set(stops)
        self.events.clear()
        self.vm.emu_start(self.base + first, self.base + last if last else 0, count=3_000_000)
        pc = self.vm.reg_read(x.UC_X86_REG_RIP) - self.base
        assert pc == last or pc in self.stops, hex(pc)
        self.stops.clear()
        return pc

    def invoke(self, pc, *args, stops=()):
        sp = SP - 0x108
        regs = (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9)
        self.put(sp, 'Q', RETURN)
        for reg, value in zip(regs, args):
            self.vm.reg_write(reg, value)
        for i, value in enumerate(args[4:]):
            self.put(sp + 0x28 + i * 8, 'Q', value)
        self.vm.reg_write(x.UC_X86_REG_RSP, sp)
        self.events.clear()
        self.stops = set(stops)
        self.vm.emu_start(self.base + pc, RETURN, count=1_000_000)
        final = self.vm.reg_read(x.UC_X86_REG_RIP)
        self.stops.clear()
        if stops:
            assert final - self.base in stops
            return final - self.base
        assert final == RETURN
        return self.vm.reg_read(x.UC_X86_REG_RAX)

    def lookup_section(self, address):
        out = SCRATCH + 0x3400
        self.vm.mem_write(out, bytes(24))
        self.invoke(FIND_SECTION, CTX, out, address)
        return None if self.get(out + 0x10, 'B')[0] & 1 else self.q(out)

    def section(self, address):
        handle = self.lookup_section(address)
        if handle is None:
            return None
        length, capacity = self.get(handle + 0x18, '2Q')
        text = self.q(handle + 8) if capacity >= 16 else handle + 8
        name = bytes(self.vm.mem_read(text, length)).decode('ascii')
        raw, raw_len, start, size, _, alignment, kind, flags = self.get(handle + 0x38, '5Q3I')
        assert (raw, raw_len, kind) == (start, size, 1) and self.get(handle + 0x28, '2Q') == (0, 0)
        assert self.invoke(IS_TEXT, handle) & 1 == bool(flags & 4)
        return CompilerSection(name, start, size, alignment, flags)

    def register_source(self, record, other_driver):
        slot = SCRATCH + 0x3000
        self.vm.mem_write(slot, record)
        if other_driver:
            vector = SCRATCH + 0x3100
            self.put(vector, '2Q', slot, slot + 0x38)
            self.put(FRAME + 0x428, 'Q', vector)
            self.put(FRAME + 0x360, 'Q', SCRATCH + 0x3220)
            self.put(SCRATCH + 0x3220, 'Q', CTX)
            self.run(0x139365, 0x13943f)
        else:
            self.put(FRAME + 8, '2Q', slot, slot + 0x38)
            self.put(FRAME + 0x820, 'Q', CTX)
            self.run(0x18c4ab, 0x18c57f)
        start, size = self.get(slot + 0x20, 'QQ')
        assert self.section(start) == CompilerSection.code('.text', start, size)
        return self.section(start)

    def discovery_sections(self, functions, tables):
        records, tree = SCRATCH + 0x4200, SCRATCH + 0x6800
        items = [(*row, 1) for row in functions] + [(*row, 0) for row in tables]
        for i, (address, size, tag) in enumerate(items):
            self.put(records + 32*i, 'QQQB', 0, address, size, tag)
        self.put(FRAME + 0xe90, 'Q', self.loaded)
        self.put(FRAME + 0xbf8, 'Q', SCRATCH + 0x6500)
        self.put(FRAME + 0xc0, 'QQ', tree, 0)
        put_address_tree(self, tree, ())
        self.put(FRAME + 0xbd0, 'QQ', records, records + 32*len(items))
        self.run(0x18b655, 0x18b8d9)
        count = self.vm.reg_read(x.UC_X86_REG_R13)
        assert count == len(tables) and self.q(FRAME + 0xc8) == len(functions)
        assert self.q(FRAME + 0xdd8) == (records + 32*len(functions) if count else 0)
        self.put(FRAME + 0xdb8, 'Q', count)
        self.put(FRAME + 0x690, 'Q', self.loaded)
        self.run(0x18cc20, 0x18ce6a)
        return [CompilerSection.table(self.loaded + address, size) for address, size in tables]

    def decoded_section(self, address, targets, kind):
        node, vector, entries = SCRATCH + 0x5200, SCRATCH + 0x5280, SCRATCH + 0x5600
        self.put(FRAME + 0x380, 'Q', node)
        self.put(node + 0x18, 'I', kind)
        self.put(FRAME + 0x348, 'Q', address)
        self.put(FRAME + 0xe0, 'Q', vector)
        self.put(vector, '2Q', entries, entries + len(targets)*8)
        self.put(entries, f'{len(targets)}Q', *(self.loaded + t for t in targets))
        self.run(0x13a303, 0x13a518, ((x.UC_X86_REG_R13, 0xcccccccccccccccd),))
        return CompilerSection.decoded_table(address, len(targets), kind)

    def consumers(self, i, switch, table_expected):
        rva = switch['table_rva']
        addr = self.loaded + rva
        owner = self.owners[self.loaded + switch['owner'][0]]
        local = SCRATCH + 0x1c000 + i*0x100
        put_address_tree(self, local, ())
        self.put(owner + 0x3a8, 'QQ', local, 0)
        assert self.invoke(LOOKUP, CTX, addr) == 0

        # The reference resolver gets the referencing function and permission to register a PIC table.
        end = self.invoke(RESOLVE, CTX, SCRATCH + 0x7000, addr, owner, 1, stops=(DATA_LOOKUP, SECONDARY_ENTRY))
        reference_path = tuple(self.events)
        assert end == (DATA_LOOKUP if table_expected else SECONDARY_ENTRY)
        reference_arg = self.vm.reg_read(x.UC_X86_REG_RDX)
        if table_expected:
            assert reference_arg == addr
        else:
            assert reference_arg == rva - switch['owner'][0] and self.get(owner + 0xfd, 'B') == (1,)
        assert CLASSIFY not in reference_path and REGISTER not in reference_path

        cfg_owner = SCRATCH + 0x7300
        self.put(cfg_owner, 'Q', CTX)
        end = self.run(0x2949e5, None, ((x.UC_X86_REG_R12, cfg_owner), (x.UC_X86_REG_R13, owner),
                       (x.UC_X86_REG_RDX, addr)), stops=(CUT_CFG, ACCEPT_CFG))
        cfg_path = tuple(self.events)
        assert end == CUT_CFG and self.vm.reg_read(x.UC_X86_REG_AL) == 0 and CLASSIFY in cfg_path
        assert self.invoke(LOOKUP, CTX, addr) == 0

        disposition = []
        for repeat in range(2):
            self.put(FRAME + 0xc0, 'B', 3)
            self.put(SP + 0x70, 'Q', addr)
            end = self.run(0x2979dc, None, ((x.UC_X86_REG_RDX, 0), (x.UC_X86_REG_R8, addr),
                           (x.UC_X86_REG_R13, owner), (x.UC_X86_REG_RSI, 3), (x.UC_X86_REG_RDI, rva)),
                           stops=(INCOMPATIBLE, REGISTERED))
            path = tuple(self.events)
            assert end == (REGISTERED if table_expected else INCOMPATIBLE)
            assert (CLASSIFY in path) == (not repeat or not table_expected)
            binding = self.invoke(LOOKUP, CTX, addr)
            assert bool(binding) == table_expected
            if binding:
                assert self.get(binding + 0x70, 'QQB') == (4, 4, 1)
                assert self.get(binding + 0x28, '2Q') == (self.lookup_section(addr), addr)
                assert addr in self.symbols
            disposition.append(dict(stop_rva=end, classifier_calls=path.count(CLASSIFY), slot_reads=path.count(SIGNED_READ),
                                    registry_size=self.q(CTX + 0xf0), registered=bool(binding)))
        result = dict(reference_stop=reference_path[-1], reference_called_classifier=CLASSIFY in reference_path,
                      cfg_stop=cfg_path[-1], cfg_slot_reads=cfg_path.count(SIGNED_READ), disassembly=disposition)
        if table_expected:
            out, flag = SCRATCH + 0x7200, SCRATCH + 0x7240
            self.vm.mem_write(out, bytes(0x80))
            success = self.invoke(SCAN, CTX, addr, 1, owner, rva, 0, out, flag) & 255
            first, last, _ = self.get(out, '3Q')
            actual = [v - self.loaded for v, in struct.iter_unpack('<Q', self.vm.mem_read(first, last-first))]
            assert success and actual == switch['slot_destinations'] and self.get(flag, 'B') == (0,)
            result.update(scanner_slots=actual, scanner_signed_reads=self.events.count(SIGNED_READ))
        return result


def run_case(image, module, loaded, raw_record, switches, extents, mode):
    vm = SectionCompiler(image, module, loaded, extents)
    decoded = mode.startswith('decoded')
    code = vm.register_source(raw_record, decoded)
    functions = [(s['owner'][0], s['owner'][1] - s['owner'][0]) for s in switches]
    if decoded:
        kind = 1 if mode == 'decoded_kind_1' else 0
        added = [vm.decoded_section(loaded + s['table_rva'], s['slot_destinations'], kind) for s in switches]
    else:
        tables = [(s['table_rva'], 4*len(s['slot_destinations'])) for s in switches] if mode == 'recorded_extents' else []
        added = vm.discovery_sections(functions, tables)
    ordered = sorted((code, *added), key=lambda s: s.start)
    addresses = {code.start - 1, code.start, code.start + 1, code.start + code.size - 1, code.start + code.size}
    for s in switches:
        table = loaded + s['table_rva']
        addresses.update((loaded + s['site'], table-1, table, table+1, table+4*len(s['slot_destinations'])))
    for section in added:
        addresses.update((section.start+section.size-1, section.start+section.size, section.start+section.size+1))
    bounds = []
    for address in sorted(addresses):
        found = vm.section(address)
        assert found == section_at(ordered, address)
        bounds.append((address - loaded, found.name if found else None))
    selector_bytes = {}
    for switch in switches:
        if switch['selector_rva'] is None:
            continue
        coverage = Counter()
        start = loaded + switch['selector_rva']
        for address in range(start, start + switch['in_range_inputs']):
            found = vm.section(address)
            assert found == section_at(ordered, address)
            kind = 'uncovered' if found is None else 'code' if found == code else 'table'
            coverage[kind] += 1
        selector_bytes[hex(switch['site'])] = dict(coverage)
    decisions = {hex(s['site']): vm.consumers(i, s, bool(added)) for i, s in enumerate(switches)}
    assert vm.q(CTX + 0xf0) == len(added)
    assert len(vm.symbols) == len(added)
    return dict(mode=mode, loaded=loaded, target_triples={'compiler': vm.elf, 'windows_control': vm.coff},
                input_record_hex=raw_record.hex(), sections=[s._asdict() for s in ordered],
                section_lookup_by_rva=bounds, selector_bytes=selector_bytes, transfers=decisions,
                resulting_registry_entries=len(added))


def audit(dll, module_path, tables, members):
    raw = module_path.read_bytes()
    assert sha256(raw).hexdigest() == MODULE_HASH and sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[6])
    pinned = (EVIDENCE / 'package-profiled-mono-image.json').read_bytes()
    previous = json.loads(pinned)
    outgoing, _, delivery = delivered_profile(image, module, raw, tables, members)
    assert delivery['response'] == previous['delivery']['response']
    switches = previous['switches']
    for s in switches:
        words = s['slot_destinations']
        assert list(struct.unpack(f'<{len(words)}I', module.get_data(s['table_rva'], 4*len(words)))) == words
        assert outgoing[s['site']] == {t['rva']: (t['count'], t['misses']) for t in s['profile_targets']}
    code, = (s for s in module.sections if s.Characteristics & 0x20000000)
    extents = exception_function_extents(module, code)
    assert sha256(b''.join(struct.pack('<II', a, b) for a, b in extents)).hexdigest() == previous['discovery']['extents_sha256']
    sites = verify_sites(dll, image)
    modes = ('code_only', 'recorded_extents', 'decoded_kind_0', 'decoded_kind_1')
    selector = SectionProfileProbe(image)
    runs = []
    for loaded in BASES:
        vector, selected = selector.sections(module, raw[:module.OPTIONAL_HEADER.SizeOfHeaders], loaded)
        start, end, _ = selector.get(vector, '3Q')
        assert end - start == 0x38 and selected == [(loaded + code.VirtualAddress, code.Misc_VirtualSize, code.Characteristics)]
        record = bytes(selector.vm.mem_read(start, end - start))
        for mode in modes:
            runs.append(run_case(image, module, loaded, record, switches, extents, mode))
    for a, b in zip(runs[:len(modes)], runs[len(modes):], strict=True):
        assert a['transfers'] == b['transfers']
        assert a['selector_bytes'] == b['selector_bytes']
    return dict(dll_sha256=REFERENCE_SHA256, source_sha256=MODULE_HASH, profile=delivery['trace'],
                baseline_receipt_sha256=sha256(pinned).hexdigest(), source_extents=len(extents),
                sites=sites, runs=runs, scope=[
                    'Original x86-64 Windows and compiler triples, empty registry initialization, PE section selection, '
                    'section construction, registration, lookup, and relative-table scanning execute in emulation.',
                    'The original code-only route, explicit discovery extents, and two prepared target-vector kinds '
                    'are compared using the same four original input tables and delivered branch profile.',
                    'Existing function extents are supplied from the verified exception index. The discovery-record '
                    'and target-vector inputs are controls. Their production for this application remains open.',
                    'The address resolver stops at the local entry or ordinary data lookup. The CFG check receives '
                    'the table address and runs to its decision. Disassembly continues from its marked numeric operand.',
                    'The emulator models allocations, loaded-module information, an unset Intel ISA override, and '
                    'symbol naming and interning. The original registrar creates and stores each binding.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', type=Path, required=True)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, module, args.tables, args.members), indent=2) + '\n')


if __name__ == '__main__':
    main()
