"""Check packed register preservation in Intel's emitted Windows callers with distinct live constants."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import x86

from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_constant_pressure import constant_loop
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_integer_lanes import IntegerProbe
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .llvm19_mc import build_encoder


HIGH_VECTORS = tuple(range(6, 16))
CASES = {
    "one": ((1,), ()),
    "six": (tuple(range(1, 7)), ()),
    "thirteen": (tuple(range(1, 14)), ()),
    "fourteen": (tuple(range(1, 15)), ()),
    "repeat_eighteen": ((1,) * 18, ()),
    "cycle_fourteen": (tuple(i % 14 + 1 for i in range(28)), ()),
    "fourteen_with_earlier_reads": (tuple(range(1, 15)), ("vtestps %ymm1, %ymm2",)),
}


class FrameProbe(IntegerProbe):
    def frame(self, block):
        sp = (1, self.register_ids["RSP"])
        stack = (sp, (2, 1), (1, 0), (2, 0), (1, 0))
        rows = self.read_block_code(block)
        depth = peak = 0
        stores, loads = [], []
        for i, row in enumerate(rows):
            if row.opcode == "PUSH64r":
                depth += 8
            elif row.opcode == "POP64r":
                depth -= 8
            elif row.opcode in ("SUB64ri32", "ADD64ri32") and row.operands[:2] == (sp, sp):
                depth += row.operands[2][1] * (1 if row.opcode == "SUB64ri32" else -1)
            elif row.opcode == "VMOVDQUYmr" and row.operands[:-1] == stack:
                assert i > 0 and rows[i - 1].opcode == "SUB64ri32" and rows[i - 1].operands == (sp, sp, (2, 32))
                stores.append(self.names[row.operands[-1][1]])
            elif row.opcode == "VMOVDQUYrm" and row.operands[1:] == stack:
                assert rows[i + 1].opcode == "ADD64ri32" and rows[i + 1].operands == (sp, sp, (2, 32))
                loads.append(self.names[row.operands[0][1]])
            peak = max(peak, depth)
        return dict(net_stack_bytes=depth, peak_extra_bytes=peak, vector_stores=stores, vector_loads=loads)

    def plan_report(self):
        binding = self.prediction.allocation
        assert binding is not None
        saved = [self.names[r] for r in binding.saved]
        self.saved_vectors = [r for r in saved if r.startswith("YMM")]
        frame_bytes = 8 * (len(saved) - len(self.saved_vectors)) + 32 * len(self.saved_vectors)
        regions = ("join", "vector_exit", "scalar_tail", "short_bypass", "vector_setup", "vector_body")
        layout = self.pointer_vector(self.function + 0x410)
        frames = {r: self.frame(b) for r, b in zip(regions, layout[-6:], strict=True)}
        for name in ("short_bypass", "vector_setup"):
            f = frames[name]
            assert f["net_stack_bytes"] == frame_bytes and f["vector_stores"] == self.saved_vectors and not f["vector_loads"]
        for name in ("vector_exit", "scalar_tail"):
            f = frames[name]
            assert f["net_stack_bytes"] == -frame_bytes and f["vector_loads"] == list(reversed(self.saved_vectors)) and not f["vector_stores"]
        for name in ("join", "vector_body"):
            assert frames[name] == dict(net_stack_bytes=0, peak_extra_bytes=0, vector_stores=[], vector_loads=[])
        assert frames["short_bypass"]["peak_extra_bytes"] == frame_bytes
        assert frames["vector_setup"]["peak_extra_bytes"] == frame_bytes + 16
        self.machine_frames = []
        return dict(**super().plan_report(), region_frame_bytes=frame_bytes, frame_blocks=frames, emitted_frames=self.machine_frames)

    def emit(self, encoder, cs, entry, helper, layout):
        result = super().emit(encoder, cs, entry, helper, layout)
        code = list(cs.disasm(bytes.fromhex(result["code"]), entry))
        stores, loads = [], []
        for i, ins in enumerate(code):
            if ins.mnemonic != "vmovdqu":
                continue
            left, right = ins.operands
            if left.type == x86.X86_OP_MEM:
                mem, reg, direction = left, right, "store"
            elif right.type == x86.X86_OP_MEM:
                mem, reg, direction = right, left, "load"
            else:
                continue
            if mem.mem.base != x86.X86_REG_RSP:
                continue
            assert mem.mem.index == 0 and mem.mem.disp == 0 and mem.size == 32 and reg.type == x86.X86_OP_REG
            if direction == "store":
                assert i > 0 and (code[i - 1].mnemonic, code[i - 1].op_str) == ("sub", "rsp, 0x20")
                stores.append(ins.reg_name(reg.reg).upper())
            else:
                assert (code[i + 1].mnemonic, code[i + 1].op_str) == ("add", "rsp, 0x20")
                loads.append(ins.reg_name(reg.reg).upper())
        assert stores == self.saved_vectors * 2 and loads == list(reversed(self.saved_vectors)) * 2
        self.machine_frames.append(dict(placement=entry, stores=stores, loads=loads))
        return result


def run_image(name, dll, directory, tool):
    constants, prefix = CASES[name]
    vendor, regs, factory, admit = arithmetic_target(dll, tool, FrameProbe)
    work = directory / name
    work.mkdir()
    total = sum(constants)

    def oracle(xs, _):
        return [from_bits((bits(x) + total) & 0xFFFFFFFF) for x in xs]

    result = programs(vendor, work, tool, "rsi", "r10", regs, source_text=constant_loop(constants, prefix=prefix), admission=admit,
                      packed_probe=factory, observed_vector=3, array_results=oracle, float_inputs=signed_inputs,
                      preserved_vectors=HIGH_VECTORS, instruction_limit=55_000_000)
    wide, scalar = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    assert wide["lowered"] and not scalar["lowered"] and scalar["result_used_after_loop"]
    allocation = result["allocation"]
    assert [c["unsigned_word"] for c in allocation["constant_setup"]] == list(dict.fromkeys(constants))
    assert len(allocation["emitted_frames"]) == 2
    pool = {int(c["vector_register"][3:]) for c in allocation["constant_setup"]}
    high_saved = {int(r[3:]) for r in allocation["saved"] if r.startswith("YMM")} & set(HIGH_VECTORS)
    assert pool & set(HIGH_VECTORS) == high_saved
    witnesses = sum(result["final_eight_lane_loads"].values())
    assert witnesses == 56 and result["full_register_checks"] == 10 * result["hardware_calls"]
    result.update(source_addends=constants, high_constant_registers=sorted(pool & set(HIGH_VECTORS)),
                  saved_high_registers=sorted(high_saved), full_vector_results=witnesses,
                  saved_high_checks_at_full_vector_lengths=witnesses * len(high_saved))
    return name, result


def audit(dll, directory, tool):
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = dict(workers.starmap(run_image, [(n, dll, directory, tool) for n in CASES], chunksize=1))
    assert len({c["source_pe_sha256"] for c in cases.values()}) == len(cases)
    main = cases["fourteen"]["allocation"]
    early = cases["fourteen_with_earlier_reads"]["allocation"]
    assert set(early["saved"]) - set(main["saved"]) == {"YMM1", "YMM2"}
    assert early["region_frame_bytes"] == main["region_frame_bytes"] + 64
    assert cases["cycle_fourteen"]["allocation"]["region_frame_bytes"] == main["region_frame_bytes"]
    totals = Counter()
    for c in cases.values():
        alloc = c["allocation"]
        outputs = [o for caller in c["cases"].values() for o in caller["outputs"]]
        totals.update(images=1, callers=2, widened=1, scalar=1, placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs),
                      vector_stack_stores=sum(len(p["stores"]) for p in alloc["emitted_frames"]),
                      vector_stack_loads=sum(len(p["loads"]) for p in alloc["emitted_frames"]),
                      hardware_calls=c["hardware_calls"], full_register_checks=c["full_register_checks"],
                      eight_lane_results=c["full_vector_results"], saved_high_checks_at_full_vector_lengths=c["saved_high_checks_at_full_vector_lengths"])
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        report = audit(args.dll, work, build_encoder(work))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
