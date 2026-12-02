"""Execute a generated caller that immediately uses its branched helper's result in a multiply."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_registers import register_broadcast
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_float_calls import (
    DATA, ENTRIES, SEED2, SEED3, ArithmeticArms, assembly, caller_case, execute, float_words,
)
from .audit_intel_vectorizer_float_execution import ALL_BITS, doubled_bits
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import VTABLE, map_ranges
from .check_profiled_scalar_image import require_avx_host


BASELINE = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-float-calls.json"
TYPE_SIZE_READY, BROADCAST_DONE = 0x3A60FE, 0x3A6171


def register_rows(p, output):
    first, end, _ = p.get(output, "3Q")
    rows = []
    for addr in range(first, end, 32):
        opcode, flags, location, operands = p.instruction(addr)
        assert not flags and not location and all(kind == REGISTER for kind, _ in operands)
        rows.append((opcode, tuple(value for _, value in operands)))
    return tuple(rows)


class LiveResult(ArithmeticArms):
    expected_outputs = ("ZMM0", "ZMM1")

    def __init__(self, image):
        super().__init__(image)
        method = 0x3A60E0
        assert image.get_qword_at_rva(VTABLE + 0x248) == image.OPTIONAL_HEADER.ImageBase + method
        map_ranges(self.machine, image, ((method, 0x3A6177),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x248, "Q", method)
        self.observing = False
        for site in (TYPE_SIZE_READY, BROADCAST_DONE):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_broadcast, begin=site, end=site)

    def observe_broadcast(self, vm, pc, size, data):
        if not self.observing:
            return
        stack = vm.reg_read(x86.UC_X86_REG_RSP)
        output = vm.reg_read(x86.UC_X86_REG_RBX)
        if pc == TYPE_SIZE_READY:
            assert not register_rows(self, output)
            width, = self.get(stack + 0x90, "I")
            dest, = self.get(stack + 0x80, "H")
            source, = self.get(stack + 0x88, "H")
            self.broadcast_args = (vm.reg_read(x86.UC_X86_REG_RAX), width, dest, source)
        else:
            rows = register_rows(self, output)
            assert rows == register_broadcast(*self.broadcast_args)
            self.broadcasts.append((self.broadcast_args, rows))

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        block = self.pointer_vector(self.function + 0x3E0)[2]
        rows = list(self.read_block_code(block))
        index, = [i for i, r in enumerate(rows) if r.location == 0x134]
        load, multiply = rows[index:index + 2]
        assert load.opcode == "VMOVSSrm" and multiply.opcode == "VMULSSrm_Int"
        assert load.operands[0] == multiply.operands[1] == (REGISTER, self.register_ids["XMM0"])
        rows[index] = load._replace(operands=((REGISTER, self.register_ids["XMM6"]), *load.operands[1:]))
        self.write_block_code(block, rows, 0)
        self.source_caller = self.source_graph(self.function)


def broadcast_controls(p):
    # Replay the machine-code decision after the native type-size query.
    vm, rows = p.machine, []
    context = vm.context_save()
    stack, output, data = p.stack_pointer - 0x400, p.reserve(24), p.reserve(32)
    try:
        for element, width in product((8, 16, 32, 64, 128, (1 << 32) + 32), (64, 128, 256, 512, (1 << 32) + 256)):
            dest, source = p.register_ids["YMM7"], p.register_ids["XMM4"]
            p.put(output, "3Q", data, data, data + 32)
            p.put(stack + 0x80, "2Q", dest, source)
            p.put(stack + 0x90, "Q", width)
            vm.reg_write(x86.UC_X86_REG_RSP, stack)
            vm.reg_write(x86.UC_X86_REG_RBX, output)
            vm.reg_write(x86.UC_X86_REG_RAX, element)
            p.advance(TYPE_SIZE_READY, BROADCAST_DONE)
            actual = register_rows(p, output)
            assert actual == register_broadcast(element, width, dest, source)
            rows.append(dict(element_bits=element, width=width, instructions=actual))
    finally:
        vm.context_restore(context)
    return rows


def compare_bytes(decoder, case, old):
    assert (case["header_loads"], case["condition"], case["double_on_taken"]) == (
        old["header_loads"], old["condition"], old["double_on_taken"])
    assert case["scalar_helper"] == old["scalar_helper"] and case["packed_helper"] == old["packed_helper"]
    for key in ("scalar_calls", "packed_calls"):
        assert case["caller"][key] == old["caller"][key]
    for key, prefix in (("scalar_math", "xmm"), ("packed_math", "ymm")):
        left, right = (list(decoder.disasm(bytes.fromhex(c["caller"][key]), ENTRIES[key])) for c in (old, case))
        differences = [(a, b) for a, b in zip(left, right, strict=True) if a.bytes != b.bytes]
        (original, live), = differences
        assert original.address == live.address and original.mnemonic == live.mnemonic
        assert original.reg_name(original.operands[0].reg) == prefix + "0"
        assert live.reg_name(live.operands[0].reg) == prefix + "6"
        assert live.address == right[-3].address
        mul = right[-2]
        assert mul.mnemonic == ("vmulss" if key == "scalar_math" else "vmulps")
        assert mul.reg_name(mul.operands[1].reg) == prefix + "0"


def input_word(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def semantic_check(cases, words):
    inputs = []
    for array in DATA:
        lanes = float_words(array)
        storage = ctypes.create_string_buffer(struct.pack("<25I", 0x7FAABBCC, *lanes, *SEED2, *SEED3))
        inputs.append((array, storage))
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    zero_tail = (0,) * 7
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "live.S").write_text(assembly(cases, words))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "live.so", "live.S"], cwd=work, check=True)
        library = ctypes.CDLL(str(work / "live.so"))
        totals = Counter()
        for i, case in enumerate(cases):
            functions = {name: getattr(library, f"{name}_{i}") for name in ENTRIES}
            for fn in functions.values():
                fn.argtypes, fn.restype = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], None
            counts = Counter()
            for j, word in enumerate(words):
                x, = struct.unpack("<f", word.to_bytes(4, "little"))
                doubled = doubled_bits(word)
                taken = (x == 2 * x) if case["condition"] == 4 else (x != 2 * x)
                scalar_word = doubled if taken == case["double_on_taken"] else word
                packed_word = word if case["double_on_taken"] else doubled
                s, v = (struct.unpack("<f", bits.to_bytes(4, "little"))[0] for bits in (scalar_word, packed_word))
                for n, (values, storage) in enumerate(inputs):
                    old_s, old_v = [execute(functions[k], j, storage) for k in ("scalar_calls", "packed_calls")]
                    assert old_s == ((scalar_word, *zero_tail), (doubled, *zero_tail), SEED2, SEED3)
                    assert old_v == ((packed_word,) * 8, (ALL_BITS,) * 8, SEED2, SEED3)
                    after_s, after_v = [execute(functions[k], j, storage) for k in ("scalar_math", "packed_math")]
                    scalar_product = (input_word(s * values[0]), *zero_tail)
                    vector_product = float_words([v * lane for lane in values])
                    assert after_s == (old_s[0], scalar_product, scalar_product, SEED3)
                    assert after_v == (old_v[0], vector_product, vector_product, SEED3)
                    counts.update(caller_pairs=1, different_helper_low_words=int(old_s[0][0] != old_v[0][0]),
                                  different_product_low_words=int(after_s[1][0] != after_v[1][0]))
                    if x == 1.0 and n == 0:
                        case["example"] = dict(helper_input=x, multiplier=values[0], scalar_return=s, packed_return=v,
                                               scalar_product=s * values[0], packed_product=v * values[0])
            case["hardware"] = dict(counts)
            totals.update(counts)
    return dict(totals)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe, encoder = LiveResult(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    baseline = BASELINE.read_bytes()
    old = json.loads(baseline)
    assert old["sha256"] == REFERENCE_SHA256
    cases = []
    for original in old["cases"]:
        h, c, t = (original[key] for key in ("header_loads", "condition", "double_on_taken"))
        probe.observing, probe.broadcasts = True, []
        case = caller_case(probe, encoder, decoder, h, c, t)
        probe.observing = False
        (args, emitted), = probe.broadcasts
        assert args == (32, 256, probe.register_ids["YMM0"], probe.register_ids["ZMM0"])
        blocks = probe.pointer_vector(probe.function + 0x3E0)
        (block, pos, row), = [(i, j, r) for i, b in enumerate(blocks) for j, r in enumerate(probe.read_block_code(b))
                             if r.opcode == "VBROADCASTSSYrr"]
        assert probe.pointer_vector(blocks[block] + 0x28) == (blocks[-1],) and block != len(blocks) - 1
        assert tuple(n for kind, n in row.operands if kind == REGISTER) == emitted[0][1]
        case["native_broadcast"] = dict(element_bits=args[0], width=args[1], instructions=emitted,
                                        block=block, instruction=pos, successor=len(blocks) - 1)
        compare_bytes(decoder, case, original)
        cases.append(case)
    assert len(cases) == 12
    words = [input_word(n / 16) for n in range(-32, 33)] + [input_word(-0.0)]
    return dict(sha256=REFERENCE_SHA256, baseline_sha256=hashlib.sha256(baseline).hexdigest(),
                literal_words=[f"{v:08x}" for v in words], input_vectors=DATA, totals=semantic_check(cases, words),
                broadcast_controls=broadcast_controls(probe), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
