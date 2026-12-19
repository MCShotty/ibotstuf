"""Compare the packed values produced by integer and SIMD register copies in linked numerical loops."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as reg

from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.vector_opcodes import admits_packed_opcode, lookup_packed_opcode
from ibot.reference.vector_register_interference import VIRTUAL_BASE
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_integer_lanes import IntegerProbe
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .audit_intel_vector_register_discovery import program
from .audit_intel_vectorizer_entry_values import REG_CLASS_TABLE
from .audit_intel_vectorizer_opcode_tables import ADMIT, LOOKUP, VectorizerOpcodeTableProbe
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT
from .llvm19_mc import build_encoder


TO_INT = "vmovd %xmm0, %r11d"
COPY_INT = "movl %r11d, %ebx"
COPY_BACK = "movl %ebx, %r11d"
TO_RESULT = "vmovd %ebx, %xmm3"
VECTOR_ADD = "vaddss %xmm0, %xmm3, %xmm3"
MOVE_ENCODINGS = {"MOV32rr": "4489db", "MOV32rr_REV": "418bdb", "VMOVAPSrr": "c5f828d8", "VMOVAPSrr_REV": "c5f829c3"}
COPY_OPCODES = {"VMOVDQUYrr", "VMOVAPSYrr"}
FORK = (TO_INT, COPY_INT, "addl $5, %ebx", "shrl $31, %r11d", "vmovd %r11d, %xmm2", TO_RESULT,
        "vorps %xmm2, %xmm3, %xmm3")
# Keep the one-bit count in an immediate. The shorter implicit-one instruction has a different LLVM opcode.
SHARED = (TO_INT, COPY_INT, "addl $3, %r11d", "addl $3, %ebx", ".byte 0xc1, 0xeb, 0x01", "vmovd %r11d, %xmm2", TO_RESULT,
          "vandps %xmm2, %xmm3, %xmm3")
OVERWRITE = (TO_INT, COPY_INT, "addl $7, %ebx", COPY_BACK, "addl $3, %ebx", "vmovd %ebx, %xmm2",
             "vmovd %r11d, %xmm3", "vxorps %xmm2, %xmm3, %xmm3")


def doubled(word):
    return bits(2 * from_bits(word))


def fork_word(word):
    return (word + 5) | (word >> 31)


CASES = {
    "integer_copy": ((TO_INT, COPY_INT, TO_RESULT), lambda w: w),
    "independent_updates": (FORK, fork_word),
    "integer_live_at_exit": (FORK, fork_word),
    "shared_constant": (SHARED, lambda w: (w + 3) & ((w + 3) >> 1)),
    "copy_back_and_overwrite": (OVERWRITE, lambda w: (w + 7) ^ (w + 10)),
    "vector_forward": (("vmovaps %xmm0, %xmm3", VECTOR_ADD), doubled),
    "vector_reverse": ((".byte 0xc5, 0xf8, 0x29, 0xc3", VECTOR_ADD), doubled),
}


def copy_policy(dll, tool):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    p = VectorizerOpcodeTableProbe(pefile.PE(str(dll), fast_load=True))
    p.heap_cursor, p.allocations = p.heap_base, {}
    info, instruction = p.reserve(0x80), p.reserve(0x20)
    p.put(info + 0x18, "Q", REG_CLASS_TABLE)
    p.initialize_opcode_tables(info)
    ids = {p.opcode_name(i): i for i in range(OPCODE_COUNT)}
    records = {}
    for name, encoding in MOVE_ENCODINGS.items():
        row, = decode_source(tool, bytes.fromhex(encoding), 0)
        assert row.instruction.opcode == name
        p.put(instruction, "I", ids[name])
        member = bool(p.call(ADMIT, ((reg.UC_X86_REG_RCX, BUILDER), (reg.UC_X86_REG_RDX, instruction)), count=200) & 255)
        p.put(p.stack_pointer + 0x28, "Q", 0)
        op = p.call(LOOKUP, ((reg.UC_X86_REG_RCX, BUILDER), (reg.UC_X86_REG_RDX, ids[name]),
                             (reg.UC_X86_REG_R8, 32), (reg.UC_X86_REG_R9, 256)), count=300)
        packed = p.opcode_name(op) if op else None
        assert member == admits_packed_opcode(name) and packed == lookup_packed_opcode(name, 32, 256)
        records[name] = dict(encoding=encoding, operands=row.instruction.operands, member=member, packed=packed)
    for name in ("MOV32rr", "VMOVAPSrr"):
        assert records[name]["operands"] == records[name + "_REV"]["operands"]
    assert [r["packed"] for r in records.values()] == ["VMOVDQUYrr", None, "VMOVAPSYrr", "VMOVAPSYrr"]
    return records


class CopyProbe(IntegerProbe):
    def plan_report(self):
        body = self.plan.function.blocks[-1].code[1:-4]
        copies = [dict(position=i, destination=row.operands[0][1], source=row.operands[1][1])
                  for i, row in enumerate(body) if row.opcode in COPY_OPCODES]
        return dict(**super().plan_report(), virtual_copies=copies)


def run_image(name, dll, directory, tool):
    body, transform = CASES[name]
    vendor, registers, factory, admit = arithmetic_target(dll, tool, CopyProbe)
    src = program("rsi", 0)
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert src.count(load) == src.count(store) == 1
    src = src.replace(load, "\n".join((load, *("    " + row for row in body)))).replace(store, "    vmovss %xmm3, 8(%r15)")
    if name == "integer_live_at_exit":
        count_store = "    movq %rax, (%r15)"
        assert src.count(count_store) == 1
        src = src.replace(count_store, "    testq %rbx, %rbx\n" + count_store)
    scalar_rows = []

    def observe_input(helper, caller, helper_rva, rva, image, cs):
        header, = (i for i, parents in enumerate(caller.predecessors) if i in parents
                   and not any(r.instruction.opcode == "CALL64pcrel32" for r in caller.blocks[i]))
        rows = caller.blocks[header][1:-3]
        assert len(rows) == len(body)
        scalar_rows.append([dict(opcode=r.instruction.opcode, encoding=image.get_data(r.address, r.size).hex()) for r in rows])
        return admit(helper, caller, helper_rva, rva, image, cs)

    def lanes(xs, _):
        return [from_bits(transform(bits(x)) & 0xFFFFFFFF) for x in xs]

    work = directory / name
    work.mkdir()
    result = programs(vendor, work, tool, "rsi", "r10", registers, source_text=src, admission=observe_input, packed_probe=factory,
                      observed_vector=3, array_results=lanes, float_inputs=signed_inputs)
    assert len(scalar_rows) == 2 and scalar_rows[0] == scalar_rows[1]
    result["source_arithmetic"] = scalar_rows[0]
    if name == "copy_back_and_overwrite":
        words = [bits(v) for a in result["alignments_mod_32"] for v in lanes(signed_inputs(a), None)]
        assert all(words)
        result["inputs_with_distinct_xor_operands"] = len(words)
    read, keep = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    assert not keep["lowered"] and keep["result_used_after_loop"]
    a = result["allocation"]
    if name == "integer_live_at_exit":
        assert a is None and read["result_used_after_loop"] and not read["lowered"]
        assert any(verdict[-1] == ("loop_outputs", 0) for _, verdict in read["filter_returns"])
    else:
        assert read["lowered"] and not read["result_used_after_loop"]
        assert [op for op, _ in a["allocated_operations"]] == [lookup_packed_opcode(r["opcode"], 32, 256) for r in scalar_rows[0]]
        assert sum(result["final_eight_lane_loads"].values()) == 56
        copies = {c["position"]: c for c in a["virtual_copies"]}
        for i, r in enumerate(scalar_rows[0]):
            if r["opcode"] == "MOV32rr":
                assert copies[i]["destination"] >= VIRTUAL_BASE and copies[i]["source"] >= VIRTUAL_BASE
                assert copies[i]["destination"] != copies[i]["source"]
            if r["opcode"].startswith("VMOVAPSrr"):
                assert copies[i]["destination"] == registers["YMM3"] and copies[i]["source"] == registers["YMM0"]
    return name, result


def audit(dll, directory, tool):
    policy = copy_policy(dll, tool)
    with get_context("fork").Pool(1, maxtasksperchild=1) as worker:
        cases = dict(worker.starmap(run_image, [(name, dll, directory, tool) for name in CASES], chunksize=1))
    assert len({c["source_pe_sha256"] for c in cases.values()}) == len(cases)
    assert cases["integer_copy"]["source_arithmetic"][1] == dict(opcode="MOV32rr", encoding=MOVE_ENCODINGS["MOV32rr"])
    assert cases["shared_constant"]["allocation"]["constant_setup"][0]["unsigned_word"] == 3
    assert len(cases["shared_constant"]["allocation"]["constant_setup"]) == 1
    assert cases["shared_constant"]["source_arithmetic"][4] == dict(opcode="SHR32ri", encoding="c1eb01")
    for name, op in (("vector_forward", "VMOVAPSrr"), ("vector_reverse", "VMOVAPSrr_REV")):
        assert cases[name]["source_arithmetic"][0] == dict(opcode=op, encoding=MOVE_ENCODINGS[op])
    forward, reverse = (cases[n]["allocation"] for n in ("vector_forward", "vector_reverse"))
    assert forward["allocated_operations"] == reverse["allocated_operations"]
    totals = Counter()
    for case in cases.values():
        a = case["allocation"]
        outputs = [o for mode in case["cases"].values() for o in mode["outputs"]]
        totals.update(images=1, widened=int(a is not None), scalar=2 - int(a is not None), placements=len(outputs),
                      matched_bytes=sum(o["matched_bytes"] for o in outputs), hardware_calls=case["hardware_calls"],
                      complete_eight_lane_results=sum(case["final_eight_lane_loads"].values()))
        if a is not None:
            totals.update(packed_copies=len(a["virtual_copies"]), hoisted_constants=len(a["constant_setup"]), live_intervals=a["live_intervals"])
    return dict(sha256=REFERENCE_SHA256, opcode_policy=policy, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        report = audit(args.dll, work, build_encoder(work))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
