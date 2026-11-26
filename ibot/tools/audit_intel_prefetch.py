"""Replay the original sequential AngelFire prefetch pass and its shared policy cursor."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_R15, UC_X86_REG_RSP,
)

from ibot.reference.prefetch import PREFETCH_OPCODES, rewrite_prefetch_block
from ibot.reference.x86_shortening import Instruction
from .audit_intel_ext_tsp_inputs import NO_THREADS
from .audit_intel_icp_aggressive_index import RAX, RCX
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import RANGES as CLONE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_split_scheduler import BATCHES, RANGES as SCHEDULER_RANGES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, INST, OPCODE_COUNT, VTABLE, map_ranges


PASS, WORKER = 0x336CB0, 0x335930
PASS_TABLE, CALLBACK_TABLE, SUMMARY_TABLE = 0x1EC79F8, 0x1B6E678, 0x1753D98
RETARGET, CLASSIFY, IS_PSEUDO = 0x39BA20, 0x39BA30, 0x39A110
ARENA, STACK = 0x5C00000, 0x59B0000
CONTEXT, STATE, RESULT, ERRNO, ADDRESS_TEXT = (ARENA + offset for offset in (0, 0x800, 0x840, 0x880, 0x900))
OPTION_VECTORS = {
    "remove-prefetch-bbs": (0x22072E8, 0x20FAAD, 0x20FAB9),
    "remove-prefetch-ones": (0x22071D0, 0x20FBDD, 0x20FBE9),
    "remove-prefetch-disps": (0x2207400, 0x20FD0D, 0x20FD19),
    "fault-bbs": (0x2207518, 0x20FE3D, 0x20FE49),
}
METHODS = ((0x68, IS_PSEUDO), (0x100, RETARGET), (0x108, CLASSIFY))
RANGES = {
    "construct_prefetch_pass": (0x1763CD, 0x176423),
    "initialize_serial_scheduler": (0x20C2B8, 0x20C2F7),
    "initialize_scheduler_batch_count": (0x20C3F3, 0x20C3FD),
    **{name: (name_site, vector_site + 8) for name, (_, name_site, vector_site) in OPTION_VECTORS.items()},
    "run_prefetch_pass": (PASS, 0x336E93),
    "visit_function_blocks": (WORKER, 0x336CA2),
    "copy_scheduler_callable": (0x337050, 0x337066),
    "invoke_prefetch_worker": (0x337070, 0x337079),
    "destroy_scheduler_callable": (0x28D1D0, 0x28D1DF),
    "create_address_set": (0x336EA0, 0x336F86),
    "insert_selected_addresses": (0x2F1F10, 0x2F220C),
    "lookup_string_in_bucket": (0x2F1CD0, 0x2F1D9F),
    "destroy_address_set": (0x2F0D40, 0x2F0DAD),
    "copy_option_list": (0x336F90, 0x337041),
    "copy_string": (0x360F0, 0x361B3),
    "assign_string": (0x3F780, 0x3F8BC),
    "erase_prefetch_at_index": (0x3358D0, 0x335926),
    "classify_prefetch_opcode": (CLASSIFY, 0x39BA53),
    "replace_displacement": (RETARGET, 0x39BA2C),
    "append_prefetch_summary": (0x2C06A0, 0x2C07F6),
    **{name: CLONE_RANGES[name] for name in (
        "erase_original_call_instruction", "account_for_pseudo_instruction", "x86_is_pseudo", "destroy_vector",
    )},
    **{name: SCHEDULER_RANGES[name] for name in (
        "calculate_and_dispatch_function_batches", "run_function_range", "release_event_name",
    )},
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
}
DATA = ((COOKIE, COOKIE + 8), (0x1902A80, 0x1902A90), (0x1753750, 0x1753760), (0x1753F00, 0x1753F04),
        (0x1EC85FC, 0x1EC860C), (0x1F39218, 0x1F39257), (0x1FAB4F0, 0x1FAB503))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert vtable_class(image, PASS_TABLE) == ".?AVAngelFireRemovePrefetch@bolt@llvm@@"
    for table, offset, target in ((PASS_TABLE, 0x20, PASS), (CALLBACK_TABLE, 0x10, 0x337070),
                                  (SUMMARY_TABLE, 8, 0x28FE70), *((VTABLE, *method) for method in METHODS)):
        assert struct.unpack("<Q", read_rva(image, table + offset, 8)) == (base + target,)
    for name, (vector, name_site, vector_site) in OPTION_VECTORS.items():
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)).decode("ascii") == name
        assert rip_target(instructions[vector_site], 0) == vector
    assert rip_target(instructions[0x20C2F0], 0) == NO_THREADS
    assert instructions[0x20C2F0].operands[1].imm == 1
    assert rip_target(instructions[0x20C3F3], 0) == BATCHES
    assert instructions[0x20C3F3].operands[1].imm == 20
    for site, mnemonic, operands in (
        (0x1763DB, "cmp", "dword ptr [rcx + 0x30], 0"), (0x176407, "mov", "qword ptr [rcx + 0x10], 0"),
        (0x336DC6, "mov", "edx, 2"), (0x336DCE, "call", "0x3208d0"),
        (0x320CD3, "call", "0x320f50"), (0x321063, "call", "qword ptr [rax + 0x10]"),
        (0x33608D, "call", "qword ptr [rax + 0x108]"), (0x3360C4, "cmp", "qword ptr [rbp + 0x260], 0"),
        (0x33616A, "inc", "dword ptr [r13 + 0x14]"), (0x33622E, "inc", "dword ptr [r13 + 0x14]"),
        (0x33691F, "inc", "dword ptr [r13 + 0x10]"), (0x39BA24, "movsxd", "rcx, r8d"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS, initialized_no_threads=True, initialized_batches=20,
                fixtures=["decoded x86 functions, blocks, option strings and pass output stream",
                          "CRT allocation, decimal parsing and diagnostic formatting"])


class PrefetchProbe(IndexVectorProbe):
    stack_pointer = STACK + 0x7808

    def __init__(self, image):
        super().__init__(image)
        services = {
            0x57D9E0: self.open_scope, 0x57D9A0: self.close_scope,
            0x2F0A90: self.prepare_address_stream, 0x430C0: self.format_address, 0x3B6C0: self.ignore,
            0x3B44B4: self.empty_locale, 0x39C80: self.release_address_stream, 0x3B41B0: self.ignore,
            0x170057C: self.errno_address, 0x170E638: self.parse_displacement,
            0x172C660: self.compare_bytes, 0x28FE70: self.format_summary,
        }
        static_slices = ("construct_prefetch_pass", "initialize_serial_scheduler", "initialize_scheduler_batch_count", *OPTION_VECTORS)
        map_ranges(self.machine, image, (*(span for name, span in RANGES.items() if name not in static_slices),
                                          *((address, address + 1) for address in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slots in ((CALLBACK_TABLE, 6), (SUMMARY_TABLE, 2)):
            map_ranges(self.machine, image, ((table, table + slots * 8),), UC_PROT_READ, reuse_pages=True)
            pointers = struct.unpack(f"<{slots}Q", read_rva(image, table, slots * 8))
            self.put(table, f"{slots}Q", *(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in pointers))
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for page, length in ((ARENA, 0x1000), (STACK, 0x8000), (NO_THREADS & -0x1000, 0x1000),
                             (0x2207000, 0x1000)):
            self.machine.mem_map(page, length, UC_PROT_READ | UC_PROT_WRITE)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(NO_THREADS, "B", 1)
        self.put(BATCHES, "I", 20)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        for address, callback in services.items():
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.note_function, begin=WORKER, end=WORKER)
        self.machine.hook_add(UC_HOOK_CODE, self.note_hint, begin=0x336093, end=0x336093)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}

    def ignore(self, uc, address, size, data):
        pass

    def open_scope(self, uc, address, size, data):
        self.scopes += 1
        text, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert bytes(uc.mem_read(text, length)) == b"AngelFireRemovePrefetch"

    def close_scope(self, uc, address, size, data):
        self.scopes -= 1

    def prepare_address_stream(self, uc, address, size, data):
        stream = uc.reg_read(UC_X86_REG_RCX)
        self.put(stream + 0x98 + 0x18, "I", 0x201)

    def format_address(self, uc, address, size, data):
        frame = uc.reg_read(UC_X86_REG_RBP)
        return_address, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        primary = return_address == 0x335CC0
        assert primary or return_address == 0x33640E
        flags, = self.get(frame + (0x140 if primary else 0x40), "I")
        assert flags == 0x801
        encoded = f"{uc.reg_read(UC_X86_REG_R15):x}".encode("ascii")
        uc.mem_write(ADDRESS_TEXT, encoded)
        self.put(frame + (0xB8 if primary else -0x48), "Q", ADDRESS_TEXT)
        self.put(frame + (0xD8 if primary else -0x28), "Q", ADDRESS_TEXT + len(encoded))
        self.put(uc.reg_read(UC_X86_REG_RCX) + 8, "B", 0)

    def empty_locale(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, 0)

    def release_address_stream(self, uc, address, size, data):
        locale, = self.get(uc.reg_read(UC_X86_REG_RCX) + 0x60, "Q")
        assert self.allocations.pop(locale) == 0x10

    def errno_address(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, ERRNO)

    def parse_displacement(self, uc, address, size, data):
        text = uc.reg_read(UC_X86_REG_RCX)
        assert uc.reg_read(UC_X86_REG_R8) == 10 and self.get(ERRNO, "I") == (0,)
        raw = bytes(uc.mem_read(text, 16)).split(b"\0", 1)[0]
        match = re.match(rb"[\t\n\v\f\r ]*[+-]?\d+", raw)
        assert match is not None
        value = int(match[0])
        assert -(1 << 31) <= value < 1 << 31
        self.put(uc.reg_read(UC_X86_REG_RDX), "Q", text + match.end())
        uc.reg_write(UC_X86_REG_RAX, value & 0xFFFFFFFF)

    def compare_bytes(self, uc, address, size, data):
        left, right, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        a, b = bytes(uc.mem_read(left, length)), bytes(uc.mem_read(right, length))
        uc.reg_write(UC_X86_REG_RAX, ((a > b) - (a < b)) & 0xFFFFFFFF)

    def format_summary(self, uc, address, size, data):
        record, buffer, capacity = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        fmt, count = self.get(record + 8, "QI")
        assert self.image.get_string_at_rva(fmt) == b" modified %zu BB.\n"
        encoded = f" modified {count} BB.\n".encode("ascii")
        assert len(encoded) < capacity
        uc.mem_write(buffer, encoded + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(encoded))

    def note_function(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STATE
        function = uc.reg_read(UC_X86_REG_RDX)
        source, = self.get(function - 8, "Q")
        self.order.append((source, *self.get(STATE + 0x10, "2I")))

    def note_hint(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RAX) & 0xFF:
            location, = self.get(uc.reg_read(UC_X86_REG_RDX) + 8, "Q")
            self.hints.append((location, self.get(STATE + 0x14, "I")[0]))

    def install_option(self, name, values):
        vector, _, _ = OPTION_VECTORS[name]
        data = self.reserve(32 * len(values)) if values else 0
        for i, value in enumerate(values):
            raw = value.encode("ascii")
            assert len(raw) <= 15
            self.put(data + 32 * i, "16s2Q", raw, len(raw), 15)
        limit = data + 32 * len(values)
        self.put(vector, "3Q", data, limit, limit)

    def write_block(self, block, function, offset, rows, spare):
        capacity = len(rows) + spare
        code = self.reserve(32 * capacity + 16) if capacity else 0
        self.put(block, "3Q", code, code + 32 * len(rows), code + 32 * capacity)
        self.put(block + 0x68, "Q", function)
        self.put(block + 0x80, "I", offset)
        self.put(block + 0xA8, "I", sum(row.opcode == "CFI_INSTRUCTION" for row in rows))
        for index, row in enumerate(rows):
            address = code + 32 * index
            data = self.reserve(16 * len(row.operands)) if row.operands else address + 32
            self.put_instruction(address, data, self.opcodes[row.opcode], row.flags, row.location, row.operands)

    def execute_pass(self, functions, decisions, displacements, selected, spare, initial):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.order, self.hints, self.scopes = [], [], 0
        self.install_option("remove-prefetch-bbs", selected)
        self.install_option("remove-prefetch-ones", decisions)
        self.install_option("remove-prefetch-disps", tuple(str(value) for value in displacements))
        self.install_option("fault-bbs", ())
        self.put(STATE + 0x10, "2I", initial, 0)
        self.put(RESULT, "Q", 1)
        self.put(CONTEXT, "Q", 0x140000000)
        stream, buffer = self.reserve(0x40), self.reserve(0x800)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        self.put(CONTEXT + 0x410, "Q", stream)
        header = self.reserve(0x500 * (1 + len(functions)))
        nodes = put_address_tree(self, header, ((source, 0) for source, _, _ in functions), stride=0x500)
        self.put(CONTEXT + 0xB0, "2Q", header, len(functions))
        blocks = {}
        for source, heat, entries in functions:
            function = nodes[source]
            owned = self.reserve(8 * len(entries)) if entries else 0
            self.put(function + 0x60, "Q", source)
            self.put(function + 0xA0, "Q", CONTEXT)
            self.put(function + 0x1A8, "Q", heat)
            self.put(function + 0x3E0, "Q2I", owned, len(entries), len(entries))
            blocks[source] = []
            for index, (offset, rows) in enumerate(entries):
                block = self.reserve(0xC0)
                self.put(owned + 8 * index, "Q", block)
                self.write_block(block, function, offset, rows, spare)
                blocks[source].append(block)
        inputs = self.allocations.copy()
        returned = self.call(PASS, ((UC_X86_REG_RCX, STATE), (UC_X86_REG_RDX, RESULT), (UC_X86_REG_R8, CONTEXT)), count=900_000)
        assert returned == RESULT and self.get(RESULT, "Q") == (0,) and self.scopes == 0
        assert self.allocations.keys() <= inputs.keys()
        actual = []
        for source, _, entries in sorted(functions):
            for block, (_, original) in zip(blocks[source], entries, strict=True):
                begin, end, capacity = self.get(block, "3Q")
                assert end <= capacity == begin + 32 * (len(original) + spare)
                assert self.get(block + 0xA8, "I") == (sum(row.opcode == "CFI_INSTRUCTION" for row in original),)
                rows = tuple(Instruction(*self.instruction(slot)) for slot in range(begin, end, 32))
                actual.append(rows)
        end, = self.get(stream + 0x20, "Q")
        output = bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")
        return tuple(actual), self.get(STATE + 0x10, "2I"), output


def instruction_rows(source, offset, pattern):
    forms = {
        "0": "PREFETCHT0", "1": "PREFETCHT1", "2": "PREFETCHT2", "N": "PREFETCHNTA",
        "W": "PREFETCHW", "w": "PREFETCHWT1", "i": "PREFETCHIT0", "I": "PREFETCHIT1", "p": "PREFETCH",
        "M": "MOV64rr", "C": "CFI_INSTRUCTION", "X": "NOOP",
    }
    rows = []
    for index, token in enumerate(pattern):
        opcode = forms[token]
        operands = ((REGISTER, RAX), (IMMEDIATE, 2), (REGISTER, RCX), (IMMEDIATE, index * 4 - 8), (REGISTER, 0))
        if token == "I":
            operands = (*operands[:3], (SYMBOL, 0x140120), operands[4])
        elif token == "M":
            operands = ((REGISTER, RAX), (REGISTER, RCX))
        elif token == "C":
            operands = ((IMMEDIATE, index),)
        elif token == "X":
            operands = ()
        rows.append(Instruction(opcode, 0, source + offset + 6 * index, operands))
    return tuple(rows)


def compare(image):
    probe = PrefetchProbe(image)
    assert len(probe.opcodes) == OPCODE_COUNT
    classified = []
    for name, opcode in probe.opcodes.items():
        probe.put(INST, "I", opcode)
        result = probe.call(CLASSIFY, ((UC_X86_REG_RDX, INST),)) & 0xFF
        assert result == int(name in PREFETCH_OPCODES), name
        if result:
            classified.append((opcode, name))
    encoder = EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    totals, witnesses = Counter(opcodes=OPCODE_COUNT), []
    patterns = (("0M1CN", "", "p2M"), ("0X1CNp2M",), ("",), ("iWINw10M2",), ())
    policies = ((), ("true", "false"), ("false",) * 20, ("TRUE", "False", "true", "false", "?") * 2)
    displacements = (101, -202, 303, -404, 505, 606, 0, -1, 0x7FFFFFFF, -0x80000000) * 2
    address_a, address_b = 0x140002000, 0x14000ABC0
    for pattern, decisions, selected, reverse_heat, spare in product(
        patterns, policies, ((), (f"{address_b:x}",), (f"{address_a + 0x80:x}", f"{address_b:x}"), (f"{address_b:X}",)),
        (False, True), (0, 2),
    ):
        counts = (800, 300) if reverse_heat else (300, 800)
        functions = tuple((source, heat, tuple((offset, instruction_rows(source, offset, rows))
                                               for offset, rows in zip(range(0, 0x200, 0x40), pattern)))
                          for source, heat in zip((address_b, address_a), counts, strict=True))
        initial = 0xFFFFFFFE if spare else 0
        actual, statistics, output = probe.execute_pass(functions, decisions, displacements, selected, spare, initial)
        expected, order, observed = [], [], []
        modified, cursor = 0, 0
        for source, _, blocks in sorted(functions):
            order.append((source, (initial + modified) & 0xFFFFFFFF, cursor))
            for block_offset, rows in blocks:
                selected_block = not selected or f"{source + block_offset:x}" in selected
                start = cursor
                for row in reversed(rows):
                    if row.opcode in PREFETCH_OPCODES:
                        observed.append((row.location, cursor))
                        if selected_block and cursor < len(decisions):
                            cursor += 1
                rewritten, expected_cursor, changed = rewrite_prefetch_block(rows, decisions, displacements, start, selected_block)
                assert expected_cursor == cursor
                modified += changed
                expected.append(rewritten)
                totals.update(removed_hints=len(rows) - len(rewritten), blocks=1)
                for row in rewritten:
                    if row.opcode in ("PREFETCHNTA", "PREFETCHT0", "PREFETCHT1", "PREFETCHT2"):
                        encoder.set_instruction(probe.opcodes[row.opcode], row.operands)
                        encoded, fixup = encoder.encode()
                        decoded, = decoder.disasm(encoded, 0)
                        assert fixup is None and decoded.mnemonic.upper() == row.opcode
                        assert decoded.operands[0].mem.disp == row.operands[3][1]
                        totals["encoded_hints"] += 1
        total_count = (initial + modified) & 0xFFFFFFFF
        assert actual == tuple(expected), (pattern, selected, decisions, actual, expected)
        assert statistics == (total_count, cursor)
        assert probe.order == order and probe.hints == observed, (pattern, selected, probe.hints, observed)
        assert output == f"IBOT-INFO: AngelFireRemovePrefetch modified {total_count} BB.\n"
        totals.update(cases=1, functions=len(order), visited_hints=len(observed), modified_blocks=modified, consumed_entries=cursor)
        if pattern == patterns[0] and policies[2] == decisions and not reverse_heat and not spare:
            witnesses.append(dict(selected=selected, order=order, statistics=statistics, output=output.rstrip(),
                                  displacements=[[row.operands[3][1] for row in rows if row.opcode in PREFETCH_OPCODES]
                                                 for rows in actual]))
    return dict(comparison=dict(totals), classified=classified, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
