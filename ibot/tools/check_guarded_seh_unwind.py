"""Check the language-handler and scope-table pointers returned for a reordered AMD64 caller."""

import argparse
import base64
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import zlib

import capstone as cs
import pefile

from .check_guarded_stack_unwind import Execution, WineLookup
from .check_prefetch_unwind import BASES, WINE_NTDLL


def compose(raw, case):
    image = bytearray(raw)
    pe = pefile.PE(data=raw)
    record = bytes.fromhex(case["record"])
    start, end, info = struct.unpack_from("<3I", record)
    origin = case["origin"]
    text, directory = pe.sections[-2:]
    assert info == origin + 12 and directory.VirtualAddress + directory.Misc_VirtualSize <= origin
    assert origin + len(record) <= directory.VirtualAddress + directory.SizeOfRawData
    entry, = (e.struct for e in pe.DIRECTORY_ENTRY_EXCEPTION if e.struct.BeginAddress == start)
    assert entry.EndAddress == end
    offset = directory.PointerToRawData + origin - directory.VirtualAddress
    image[offset:offset + len(record)] = record
    image[entry.get_file_offset():entry.get_file_offset() + 12] = record[:12]
    struct.pack_into("<I", image, directory.get_field_absolute_offset("Misc_VirtualSize"), origin - directory.VirtualAddress + len(record))

    # The fixture supplies local RVAs for a personality and filters. This test
    # observes the ABI's returned addresses without transferring control to them.
    text_end = text.VirtualAddress + text.Misc_VirtualSize
    for rva, stub in ((case["personality"], bytes.fromhex("b801000000c3")),
                      (start + 0x210, bytes.fromhex("31c0c3")), (start + 0x240, bytes.fromhex("31c0c3"))):
        assert text_end < rva and rva + len(stub) <= text.VirtualAddress + text.SizeOfRawData
        pos = text.PointerToRawData + rva - text.VirtualAddress
        image[pos:pos + len(stub)] = stub
        text_end = rva + len(stub)
    struct.pack_into("<I", image, text.get_field_absolute_offset("Misc_VirtualSize"), text_end - text.VirtualAddress)
    result = pefile.PE(data=bytes(image))
    assert result.get_data(start, end - start) == pe.get_data(start, end - start)
    assert result.get_data(origin, len(record)) == record
    return result


class ScopeLookup(WineLookup):
    def configure(self, pe, case, totals):
        self.case, self.totals = case, totals
        record = bytes.fromhex(case["record"])
        self.start, self.end, unwind = struct.unpack_from("<3I", record)
        header = bytes.fromhex(case["header"])
        skip = 12 + len(header) + 4
        self.scope_rva = unwind + len(header) + 4
        self.scope_bytes = record[skip:]
        self.prologue_end = self.start + header[1]
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        body = decoder.disasm(pe.get_data(self.start, self.end - self.start), self.start)
        self.epilogue = {i.address for i in body if i.mnemonic in ("pop", "ret") or
                         (i.mnemonic == "add" and i.op_str.startswith("rsp,"))}
        self.body_seen, self.exposed = set(), set()

    def unwind_context(self, base, table, pc, rsp, saved_registers):
        state, handler, data = self.unwind_with_handler(base, table, pc, rsp, saved_registers, 1)
        for mask in (0, 2):
            control, pointer, _ = self.unwind_with_handler(base, table, pc, rsp, saved_registers, mask)
            assert control == state and pointer == 0
        self.totals["type_controls"] += 2
        rva = pc - base
        if not self.start <= rva < self.end:
            assert handler == 0
            self.totals["plain_states"] += 1
            return state
        self.body_seen.add(rva)
        if rva < self.prologue_end or rva in self.epilogue:
            assert handler == 0, ("frame transition", hex(rva - self.start), hex(handler))
            self.totals["frame_transition_states"] += 1
            return state
        assert handler == base + self.case["personality"], ("body", hex(rva - self.start), hex(handler))
        assert data == base + self.scope_rva
        contents = bytes(self.vm.mem_read(data, len(self.scope_bytes)))
        assert contents == self.scope_bytes
        count, = struct.unpack_from("<I", contents)
        matches = {action for lo, hi, action, _ in struct.iter_unpack("<4I", contents[4:4 + 16 * count]) if lo <= rva < hi}
        site, = (site for (_, lo, hi), site in zip(self.case["bounds"], self.case["sites"], strict=True) if lo <= rva < hi)
        actions = ({1}, {self.start + 0x240}, {self.start + 0x210}, set())
        if self.case["shared_landing"]:
            actions = ({1}, {self.start + 0x210, self.start + 0x240}, {self.start + 0x210, self.start + 0x240}, set())
        assert matches == actions[site]
        self.exposed.add(rva)
        self.totals.update(handler_states=1, shared_action_states=len(matches) == 2)
        return state


def compare(dll, receipt):
    metadata = json.loads(receipt.read_bytes())
    source = receipt.with_name("guarded-stack-frames.json")
    assert hashlib.sha256(source.read_bytes()).hexdigest() == metadata["frame_receipt_sha256"]
    source_cases = {r["file_sha256"]: r for r in json.loads(source.read_bytes())["images"]}
    wine = ScopeLookup(dll)
    totals, results = Counter(), []
    for case in metadata["cases"]:
        frame = source_cases[case["file_sha256"]]
        raw = zlib.decompress(base64.b64decode(frame["pe_zlib_base64"], validate=True))
        assert hashlib.sha256(raw).hexdigest() == case["file_sha256"]
        pe = compose(raw, case)
        original = sorted(dict(frame["translated_entries"]))
        source_targets = sorted(e.struct.BeginAddress for e in pe.DIRECTORY_ENTRY_EXCEPTION
                                if original[0] < e.struct.BeginAddress < pe.sections[-2].VirtualAddress)
        before = totals.copy()
        for base in BASES:
            wine.configure(pe, case, totals)
            app = Execution(wine, base, pe, pe.get_memory_mapped_image(), totals)
            targets = [base + rva for rva in source_targets]
            for choices in product(targets[:4], repeat=3):
                pointers = (*choices, targets[-1])
                assert app.run(original[0], pointers, 17) == app.run(frame["caller_rva"], pointers, 17)
            wanted = {pc - base for pc in app.decoded if wine.start <= pc - base < wine.end}
            assert wine.body_seen == wanted
            totals.update(caller_instruction_positions=len(wanted), exposed_instruction_positions=len(wine.exposed), pe_loads=1)
        results.append(dict(pe_sha256=hashlib.sha256(pe.__data__).hexdigest(), frame_sha256=case["file_sha256"],
                            gs=case["gs"], shared_landing=case["shared_landing"], counts=dict(totals - before)))
    return dict(wine_version="10.0~repack-6 (Debian amd64)", ntdll_sha256=WINE_NTDLL,
                intel_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), load_bases=BASES,
                totals=dict(totals), cases=results,
                scope=["section placement of the Intel output record and its row into the recorded PE supplied by the harness",
                       "Wine RtlLookupFunctionEntry and RtlVirtualUnwind on actual program counters and stack contents",
                       "handler identity and complete scope data read through the returned pointer"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ntdll", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(compare(args.ntdll, args.receipt), indent=2) + "\n")
