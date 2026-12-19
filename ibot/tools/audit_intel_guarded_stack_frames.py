"""Emit profiled PE modules with genuine AMD64 stack allocation and saved-register prologues."""

import argparse
import base64
from collections import Counter
from functools import partial
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import zlib

from ibot.reference.x86_shortening import Instruction
from .audit_intel_guarded_caller_image import MODULE_RVA, RBX, RSP
from .audit_intel_guarded_function_order import FunctionOrderModule
from .audit_intel_guarded_module_unwind import guarded_cases
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_optimized_static_execution import BASES


def frame_ops(allocation, saved, marker, value):
    stack = (REGISTER, RSP)
    adjust = (stack, stack, (IMMEDIATE, allocation))
    entry = [Instruction("SUB64ri8", 0, marker + 1, adjust)]
    exit_ops = [Instruction("ADD64ri8", 0, marker + 8, adjust)]
    if saved:
        rbx = (REGISTER, RBX)
        entry.insert(0, Instruction("PUSH64r", 0, marker, (rbx,)))
        entry.append(Instruction("MOV64ri", 0, marker + 2, (rbx, (IMMEDIATE, value))))
        exit_ops.append(Instruction("POP64r", 0, marker + 9, (rbx,)))
    return entry, exit_ops


class FramedModule(FunctionOrderModule):
    def __init__(self, image, *, saved):
        super().__init__(image)
        self.saved = saved

    def join_calls(self):
        super().join_calls()
        # Both functions can make calls. Each has its own aligned outgoing shadow space.
        for n, owner in enumerate((self.owners[0], self.owners[2])):
            blocks = self.vector(owner + 0x410)
            value = (0x1234AABBCCDD1111, 0x5678EEFF99882222)[n]
            allocation = (32, 96)[n] if self.saved else (40, 104)[n]
            entry, exit_ops = frame_ops(allocation, self.saved, 0x6000 + 32 * n, value)
            for block in blocks:
                start, end = self.get(block, "2Q")
                rows = list(entry) if block == blocks[0] else []
                for ptr in range(start, end, 32):
                    row = self.read_row(ptr, False)
                    if row.opcode == "RET64":
                        rows.extend(exit_ops)
                    rows.append(row)
                self.write_block(block, rows)
        self.source = self.snapshot()


def audit(dll):
    totals, images = Counter(), []
    covered = (0, 1, 2, 3, 4, 5)
    with TemporaryDirectory() as directory:
        for saved in (False, True):
            headers = {0: bytes.fromhex("0105020005320130"), 1: bytes.fromhex("0105020005b20130")} if saved else {
                0: bytes.fromhex("0104010004420000"), 1: bytes.fromhex("0104010004c20000")}
            cases = product((False, True), (0, 99), (100, 5000), (7,), (covered,))
            runs = guarded_cases(dll, Path(directory), module_type=partial(FramedModule, saved=saved), cases=cases,
                                 frame_headers=headers, shape="returns")
            for sha, case, pe, rva, selected, vm, native, pcs, calls, file_hash in runs:
                entries = [e.struct for e in pe.DIRECTORY_ENTRY_EXCEPTION]
                root = BASES[0] + MODULE_RVA
                caller = rva + native.metadata[root, 0][0]
                offsets = {vm.rvas[f]: rva + native.metadata[BASES[0] + vm.rvas[f], 0][0] for f in selected}
                for n, f in enumerate((vm.owners[0], vm.owners[2])):
                    source = vm.rvas[f]
                    for start in (source, offsets[source]):
                        row, = (e for e in entries if e.BeginAddress == start)
                        header = headers[n]
                        assert pe.get_data(row.UnwindData, len(header)) == header
                        size = (32, 96)[n] if saved else (40, 104)[n]
                        instructions = (b"\x53" if saved else b"") + bytes((0x48, 0x83, 0xec, size))
                        assert pe.get_data(start, len(instructions)) == instructions
                        assert header[1] == len(instructions)
                data = bytes(pe.__data__)
                assert hashlib.sha256(data).hexdigest() == file_hash
                images.append(dict(saved_rbx=saved, inline=case[0], promotion_percentage=case[1], caller_count=case[2],
                                   caller_rva=caller, translated_entries=sorted(offsets.items()), file_sha256=file_hash,
                                   pe_zlib_base64=base64.b64encode(zlib.compress(data, 9)).decode("ascii")))
                totals.update(images=1, regular_executions=calls["executions"], verified_source_and_translated_frames=4,
                              caller_after_first_function=caller != rva, copied_instructions=sum(
                                  f != origin for f, origin, _, _ in pcs.values() if origin is not None))
    assert totals["copied_instructions"] and totals["caller_after_first_function"]
    return dict(sha256=sha, totals=dict(totals), images=images,
                scope=["generated PE files with 32-byte outgoing argument space in both non-leaf functions",
                       "source unwind operations supplied for each prologue, matched against the prologue instructions in both emitted functions",
                       "complete private PE bytes provided for independent unwind replay"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
