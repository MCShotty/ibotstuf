"""Replay explicit Intel function orders from file lines through native image writer records."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.function_order import LTO_MARKERS, FunctionPlacement, ProfiledFunction, function_emission_order, user_function_placement
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_function_order_options import EVENT, FUNCTION_WORKER, FunctionOrderOptionsProbe
from .audit_intel_hfsort_placement import APPLIED, APPLY, CONTEXT, INVALID_INDEX, PASS, VERBOSITY
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_layout_modes import FUNCTION_MODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_translation_file import TranslationFileProbe
from .audit_intel_x86_shortening import map_ranges


MODE = 7
READ_ORDER, CANDIDATES, ASSIGN_INDEX = 0x384760, 0x383859, 0x383A17
HASH_NAME = 0x32ED20
ERROR_RETURN, FILE_ERROR = EVENT + 0x280, EVENT + 0x2C0
MARKER_SITES = (0x5793B3, 0x5793C5, 0x5793D3, 0x5793DE)
MARKER_RVAS = (0x1F9B6C8, 0x1F9A118, 0x1F9B770, 0x1EE2B98)
WARNING_RANGES = ((0x1FA62B8, 0x35), (0x1FA54F8, 0x2A), (0x1FA55E0, 0x3A), (0x1FAA3E8, 0x21),
                  (0x1EE3060, 4), (0x1EE34F8, 1))
RANGES = {
    "enumerate_function_names_and_group_lto_variants": (0x382D6F, 0x38309D),
    "load_explicit_order_and_handle_file_error": (0x38309D, 0x383234),
    "resolve_exact_names_numbered_aliases_and_lto_groups": (0x383234, CANDIDATES),
    "assign_user_order_and_report_invalid_entries": (CANDIDATES, 0x383D1D),
    "extract_lto_common_name": (0x579390, 0x579480),
    "retrieve_function_symbol_names": (0x2A8F40, 0x2A9206),
    "resolve_symbol_to_function": (0x2FFC00, 0x2FFD28),
    "open_function_order_file": (READ_ORDER, 0x3848AC),
}
SUPPORT = ((0x005240, 0x0053ED), (0x034B40, 0x034B51), (0x09F220, 0x09F281), (0x273C50, 0x27402C),
           (0x275A50, 0x275ABC), (0x281AD0, 0x281B21), (0x28F580, 0x28F5DB), (0x28FB00, 0x28FC00),
           (0x292330, 0x2923CA), (0x2BE370, 0x2BE515), (0x2C0590, 0x2C0693), (0x2C1100, 0x2C118C),
           (0x2EF630, 0x2EF72C), (0x2EF9A0, 0x2EFA13),
           (0x32E850, 0x32EAE0), (0x32EAE0, 0x32EB95), (HASH_NAME, 0x32ED44), (0x34AB30, 0x34AD08),
           (0x384A70, 0x384AC4), (0x384CA0, 0x384D2E), (0x3BAB10, 0x3BAB2E), (0x56F4D0, 0x56FAE6),
           (0x172C660, 0x172C727))
DATA_RANGES = ((0x1BF79B0, 0x1BF7AD0), (0x1EE2B6C, 0x1EE2B6E),
               *((start, start + size) for start, size in WARNING_RANGES),
               *((start, start + len(marker) + 1) for start, marker in zip(MARKER_RVAS, LTO_MARKERS, strict=True)))


def seed_primary_symbol_name(probe, function, name):
    entry = probe.reserve(0x19 + len(name))
    symbol = probe.reserve(0x18) + 8
    vector = probe.reserve(8)
    probe.put(entry, "Q", len(name))
    probe.machine.mem_write(entry + 0x18, name + b"\0")
    probe.put(symbol - 8, "Q", entry)
    probe.put(symbol + 8, "B", 1)
    probe.put(vector, "Q", symbol)
    probe.put(function + 0x30, "QI", vector, 1)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert tuple(rip_target(instructions[site], 1) for site in MARKER_SITES) == MARKER_RVAS
    assert tuple(image.get_string_at_rva(site) for site in MARKER_RVAS) == LTO_MARKERS
    for site, mnemonic, operands in (
        (0x382DDD, "call", "0x2a8f40"), (0x382E15, "call", "0x579390"), (0x3830C8, "call", hex(READ_ORDER)),
        (0x3832B6, "call", "0x2ef9a0"), (0x3837B2, "call", "0x579390"), (0x383849, "call", "0x34ab30"),
        (0x3839F6, "call", "0x2ffc00"), (0x383A04, "cmp", "dword ptr [rax + 0x290], -1"),
        (ASSIGN_INDEX, "mov", "dword ptr [rax + 0x290], ecx"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, lto_markers=[marker.decode() for marker in LTO_MARKERS],
                support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                for start, end in (*SUPPORT, *DATA_RANGES)},
                components=["function-order-options.json", "hfsort-placement.json", "function-emission-order.json"],
                synthetic_inputs=["decoded function names, BinaryData records and symbol map", "lines from the function order file",
                                  "runtime allocation, byte copying, symbol map locks and warning number formatting",
                                  "verbosity reset before the shared placement statistics"])


class UserFunctionOrderProbe(FunctionOrderOptionsProbe):
    put_string = TranslationFileProbe.put_string
    native_file_reader = False

    def __init__(self, image):
        super().__init__(image)
        services = ((0x281280, self.allocate), (0x281290, self.release),
                    (0x1706DC0, self.calloc), (0x172D390, self.strlen), (0x2C0110, self.append_number))
        if not self.native_file_reader:
            services = ((READ_ORDER, self.read_order), *services)
        map_ranges(self.machine, image, (*tuple(RANGES.values())[:-1], *SUPPORT, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA_RANGES, UC_PROT_READ, reuse_pages=True)
        for site, callback in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        for site, callback in ((CANDIDATES, self.record_candidates), (ASSIGN_INDEX, self.record_assignment),
                               (APPLY, self.disable_placement_statistics)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328 and not self.locked
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328 and self.locked
        self.locked = False

    def calloc(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX) * uc.reg_read(UC_X86_REG_RDX)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(length))

    def zero(self, uc, address, size, data):
        destination, fill, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert length < 0x8000
        uc.mem_write(destination, bytes((fill & 0xFF,)) * length)
        uc.reg_write(UC_X86_REG_RAX, destination)

    def strlen(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        value = self.image.get_string_at_rva(pointer)
        assert pointer in MARKER_RVAS
        uc.reg_write(UC_X86_REG_RAX, len(value))

    def append_number(self, uc, address, size, data):
        stream = uc.reg_read(UC_X86_REG_RCX)
        limit, end = self.get(stream + 0x18, "2Q")
        number = str(uc.reg_read(UC_X86_REG_RDX) & 0xFFFFFFFF).encode("ascii")
        assert end + len(number) <= limit
        uc.mem_write(end, number)
        self.put(stream + 0x20, "Q", end + len(number))
        uc.reg_write(UC_X86_REG_RAX, stream)

    def read_order(self, uc, address, size, data):
        status, vector = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        start = self.reserve(0x20 * len(self.order)) if self.order else 0
        for i, name in enumerate(self.order):
            self.put_string(start + 0x20 * i, name)
        end = start + 0x20 * len(self.order)
        self.put(vector, "3Q", start, end, end)
        self.put(status, "Q", self.read_error)
        uc.reg_write(UC_X86_REG_RAX, status)

    def record_candidates(self, uc, address, size, data):
        self.candidates.append(self.ordinals(uc.reg_read(UC_X86_REG_RBP) + 0x10F0))

    def record_assignment(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_RAX)
        self.assignments.append((self.get(function + 0x60, "Q")[0], uc.reg_read(UC_X86_REG_RCX) & 0xFFFFFFFF))

    def disable_placement_statistics(self, uc, address, size, data):
        self.put(VERBOSITY, "I", 0)

    def seed_names(self, functions, names, symbols, resolved_functions):
        for address, function in functions.items():
            aliases = names.get(address, ())
            start = self.reserve(0x20 * len(aliases)) if aliases else 0
            for i, name in enumerate(aliases):
                self.put_string(start + 0x20 * i, name)
            self.put(function + 0x30, "QI", 0, 0)
            self.put(function + 0x48, "QI", start, len(aliases))

        addresses = sorted(set(symbols.values()) | set(functions))
        objects = {address: self.reserve(0x40) for address in addresses}
        tree = self.reserve(0x30 * (len(addresses) + 1))
        put_address_tree(self, tree, objects.items(), stride=0x30)
        self.put(CONTEXT + 0x2D8, "2Q", tree, len(addresses))
        head, buckets = self.reserve(0x20), self.reserve(0x10)
        links = tuple(self.reserve(0x20) for _ in resolved_functions)
        for address, obj in objects.items():
            self.put(obj + 0x10, "3Q", obj + 0x20, obj + 0x28, obj + 0x30)
            self.put(obj + 0x20, "Q", obj + 0x30)
            self.put(obj + 0x30, "Q", address)
        for (address, function), link, following in zip(resolved_functions.items(), links, (*links[1:], head)):
            self.put(link + 8, "3Q", following, objects[address] + 0x30, functions[function])
        self.put(buckets, "2Q", links[-1] if links else head, links[0] if links else head)
        self.put(CONTEXT + 0x2F0, "6Q", head, len(links), buckets, buckets + 16, buckets + 16, 0)

        count = max(16, 1 << (2 * len(symbols)).bit_length())
        table, key = self.reserve(12 * (count + 1)), self.reserve(0x10)
        self.put(table + count * 8, "Q", 2)
        self.put(CONTEXT + 0x2C0, "Q4I", table, count, len(symbols), 0, 0x10)
        for name, address in symbols.items():
            node = self.reserve(0x11 + len(name))
            self.put(node, "2Q", len(name), objects[address])
            self.machine.mem_write(node + 0x10, name + b"\0")
            self.put(key, "2Q", node + 0x10, len(name))
            digest = self.invoke(HASH_NAME, key) & 0xFFFFFFFF
            slot, step = digest & (count - 1), 1
            while self.get(table + slot * 8, "Q")[0]:
                slot = (slot + step) & (count - 1)
                step += 1
            self.put(table + slot * 8, "Q", node)
            self.put(table + (count + 1) * 8 + slot * 4, "I", digest)

    def prepare_order(self, rows, order, names, symbols, resolved_functions, verbosity):
        self.order, self.candidates, self.assignments = order, [], []
        self.cursor, self.allocations = HEAP, {}
        self.observed, self.node_count, self.locked = None, 0, False
        self.read_error = 0
        functions = self.seed_functions(rows)
        self.seed_names(functions, names, symbols, resolved_functions)
        buffer_size = 0x2000
        stream = self.reserve(buffer_size)
        self.put(EVENT + 0x18, "2Q", stream + buffer_size, stream)
        self.put(CONTEXT + 0x418, "Q", EVENT)
        self.put(CONTEXT + 0x424, "B", 0)
        self.put(PASS + 0x10, "3Q", 0, 0, 0)
        self.put(FUNCTION_MODE, "B", MODE)
        self.put(VERBOSITY, "I", verbosity)
        return functions, stream

    def place_order(self, rows, order, names, symbols, resolved_functions, verbosity):
        functions, stream = self.prepare_order(rows, order, names, symbols, resolved_functions, verbosity)
        return functions, *self.place_prepared_order(functions, stream)

    def place_prepared_order(self, functions, stream):
        allocations = self.allocations.copy()
        self.run_span(FUNCTION_WORKER, APPLIED, ((UC_X86_REG_RSP, SP - 8), (UC_X86_REG_RCX, PASS),
                                               (UC_X86_REG_RDX, 0), (UC_X86_REG_R8, CONTEXT)), instruction_limit=2_000_000)
        assert self.get(CONTEXT + 0x424, "B") == (1,) and self.allocations == allocations and not self.locked
        indices = {address: self.get(function + 0x290, "I")[0] for address, function in functions.items()}
        placement = FunctionPlacement({address: None if index == INVALID_INDEX else index for address, index in indices.items()},
                                      *self.observed)
        end, = self.get(EVENT + 0x20, "Q")
        return placement, bytes(self.machine.mem_read(stream, end - stream))

    def fail_order_read(self, rows, names, symbols, resolved_functions):
        functions, _ = self.prepare_order(rows, (), names, symbols, resolved_functions, 0)
        self.read_error = FILE_ERROR
        self.put(ERROR_RETURN, "Q", 0)
        allocations = self.allocations.copy()
        assert self.invoke(FUNCTION_WORKER, PASS, ERROR_RETURN, CONTEXT) == ERROR_RETURN
        assert self.allocations == allocations and self.get(ERROR_RETURN, "Q") == (FILE_ERROR,)
        assert not self.candidates and not self.assignments and self.get(CONTEXT + 0x424, "B") == (0,)
        assert self.observed is None
        for row in rows:
            assert self.get(functions[row.address] + 0x290, "I") == (INVALID_INDEX if row.index is None else row.index,)


def cases():
    first = ORIGINAL_BASE + 0x4000
    addresses = tuple(first + 0x80 * i for i in range(12))
    names = dict(zip(addresses, (
        (b"exact", b"mixed.llvm.4", b"longer_function_name"), (b"local/1", b"merged.llvm.3"),
        (b"local/2", b"merged.llvm.1", b"merged.llvm.2"), (b"local/4",), (b"gap/1",), (b"gap/3",),
        (b"mixed.llvm.9", b"merged.llvm.x", b"preferred.lto_priv.5.llvm.1"),
        (b"preferred.lto_priv.6", b"priority.llvm.2.__uniq.3"), (b"chain/1",), (b"chain/3",),
        (b"fallback",), (b"UNRELATED",),
    ), strict=True))
    nonfunction = first + 0x1250
    alias_address = first + 0x1258
    symbols = {name: address for address, aliases in names.items() for name in aliases}
    symbols.update({b"chain/2": nonfunction, b"has_data_only": nonfunction, b"secondary_entry": alias_address,
                    b"merged.llvm.z/1": addresses[11]})
    targets = {address: address for address in addresses} | {alias_address: addresses[2]}
    lines = (b"merged.llvm.z", b"exact", b"mixed.llvm.4", b"mixed.llvm.z", b"local", b"gap", b"chain",
             b"longer_function_name", b"preferred.lto_priv.X.llvm.1", b"priority.llvm.2.__uniq.A", b"has_data_only",
             b"secondary_entry", b"", b"unknown", b"local/4", b"UNRELATED", b"exact ", b"unrelated")
    yield (), (), {}, {}, {}
    yield addresses, (), names, symbols, targets
    yield addresses, lines, names, symbols, targets
    yield addresses, tuple(reversed(lines)), names, symbols, targets
    yield addresses, (b"secondary_entry", b"local", b"merged.llvm.3", b"merged.llvm.z"), names, symbols, targets
    large = tuple(first + i * 0x80 for i in range(42))
    large_names = {address: (f"f{i}.constprop.0".encode(), f"g{i}.llvm.1".encode()) for i, address in enumerate(large)}
    large_symbols = {name: address for address, aliases in large_names.items() for name in aliases}
    yield large, tuple(f"g{i}.llvm.9".encode() for i in reversed(range(len(large)))), large_names, large_symbols, dict(zip(large, large))


def expected_warnings(diagnostics, verbosity):
    messages = []
    if verbosity:
        for kind, name in diagnostics:
            if kind == "missing":
                messages.append(b"BOLT-WARNING: Reorder functions: can't find function for " + name + b"\n")
            else:
                messages.append(b"BOLT-WARNING: Duplicate reorder entry for " + name + b"\n")
    count = sum(kind == "missing" for kind, _ in diagnostics)
    if count:
        messages.append(f"BOLT-WARNING: Reorder functions: can't find functions for {count} entries in -function-order list\n".encode())
    return b"".join(messages)


def compare(image):
    probe = UserFunctionOrderProbe(image)
    totals, examples = Counter(), []
    rng, digest = Random(0x382D6F), hashlib.sha256()
    for addresses, order, names, symbols, targets in cases():
        for existing in (False, True):
            rows = tuple(ProfiledFunction(addr, rng.choice((None, None, 18, 38)) if existing else None,
                                         rng.choice((None, 0, 31)), rng.choice((0.75, 1.0))) for addr in addresses)
            for verbosity in (0, 1):
                expected = user_function_placement(rows, order, names, symbols, targets)
                records, placement, warnings = probe.place_order(rows, order, names, symbols, targets, verbosity)
                assert (tuple(probe.candidates), tuple(probe.assignments), placement) == (
                    expected.candidates, expected.assignments, expected.placement)
                assert warnings == expected_warnings(expected.diagnostics, verbosity), warnings
                emitted = probe.emit(records, (), True)
                assert emitted == function_emission_order(placement.indices, ())
                totals.update(runs=1, file_lines=len(order), candidate_addresses=sum(map(len, expected.candidates)),
                              user_assignments=len(expected.assignments), duplicate_symbols=sum(k == "duplicate" for k, _ in expected.diagnostics),
                              invalid_entries=sum(k == "missing" for k, _ in expected.diagnostics), fallback_indices=placement.next_index,
                              writer_records=len(emitted.emitted), duplicate_writer_indices=emitted.duplicate_indices)
                digest.update(repr((expected, warnings, emitted)).encode("ascii"))
                if len(order) == 18 and verbosity and not existing:
                    examples.append(dict(lines=[line.decode() for line in order], candidates=expected.candidates,
                                         assignments=expected.assignments, warnings=warnings.decode(), writer_order=emitted.emitted))
        probe.fail_order_read(rows, names, symbols, targets)
        totals["file_error_returns"] += 1
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
    args.out.write_text(json.dumps(dict(sha256=digest, **observe(args.dll, image), comparison=compare(image)), indent=2) + "\n")


if __name__ == "__main__":
    main()
