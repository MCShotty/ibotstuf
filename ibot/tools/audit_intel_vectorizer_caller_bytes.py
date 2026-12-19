"""Stream scalar and packed caller instructions through Intel's fragment emitter."""

import argparse
import hashlib
from itertools import product
import json
import math
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_MEM
import pefile

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_fragment_emission import FragmentEmissionProbe
from .audit_intel_vectorizer_caller_opcodes import VectorizerCallerOpcodeProbe


RANGES = {
    "skip_a_pseudo_before_the_native_streamer": (0x7E2D80, 0x7E2DA6),
    "classify_an_x86_pseudo": (0x39A110, 0x39A12B),
    "stream_a_non_pseudo_x86_instruction": (0x7E3173, 0x7E3191),
}
INPUTS = (1.75, -1.75, 1.5, -1.5, 2.5, -2.5, 4.25, -4.25)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x7E2D8A, "qword ptr [rax + 0x68]"), (0x7E3187, "qword ptr [rax + 0x4b0]")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", target), hex(site)
    return dict(ranges=ranges, fixtures=["original scalar and packed rows from the FMA and byte-store replay",
                                         "linear body between the leading calls and trailing conditional branch",
                                         "original fragment streamer and x86 encoder with initialized assembler state"])


def emit_body(probe, rows):
    instructions = tuple((row.opcode, row.operands) for row in rows)
    (boundaries, fragments), = probe.emit((((0, 0, 0, instructions),),))
    (offset, payload), = fragments
    code = bytes.fromhex(payload)
    assert offset == 0 and boundaries == (0, len(code), 0)
    return code


def decode_body(decoder, code):
    instructions = tuple(decoder.disasm(code, 0))
    assert sum(instruction.size for instruction in instructions) == len(code)
    stored_bytes = sum(operand.size for instruction in instructions for operand in instruction.operands
                       if operand.type == X86_OP_MEM and operand.access & capstone.CS_AC_WRITE)
    return instructions, stored_bytes


def check_emission(probe, emitter, decoder, taken_exit, invariant_fma):
    decisions = probe.check_opcodes(taken_exit, invariant_fma)
    blocks = probe.pointer_vector(probe.function + 0x3E0)
    scalar, packed = (probe.read_block_code(block)[3:-1] for block in (blocks[2], blocks[-1]))
    scalar_code, packed_code = (emit_body(emitter, rows) for rows in (scalar, packed))
    retained = tuple(row for row in packed if row.opcode != "PHI")
    assert packed_code == emit_body(emitter, retained)
    originals, scalar_stores = decode_body(decoder, scalar_code)
    converted, packed_stores = decode_body(decoder, packed_code)
    assert len(originals) == len(scalar) == 13 and scalar_stores == 1
    assert len(converted) == len(retained) == (14 if invariant_fma else 12) and packed_stores == 0
    truncating, = (instruction for instruction in originals if instruction.mnemonic.startswith("vcvt"))
    rounding, = (instruction for instruction in converted if instruction.mnemonic.startswith("vcvt"))
    assert truncating.mnemonic == "vcvttss2si" and rounding.mnemonic == "vcvtps2dq"
    assert bytes(truncating.bytes) == bytes.fromhex("c57a2cdd")
    assert bytes(rounding.bytes) == bytes.fromhex("c5fd5bd5")
    assert ("vfmadd231ps" in {instruction.mnemonic for instruction in converted}) == invariant_fma
    return dict(taken_exit=taken_exit, invariant_fma=invariant_fma, skipped_rows=decisions["placeholders"],
                scalar=dict(code=scalar_code.hex(), instructions=len(originals), stored_bytes=scalar_stores,
                            conversion=bytes(truncating.bytes).hex()),
                packed=dict(code=packed_code.hex(), instructions=len(converted), stored_bytes=packed_stores,
                            conversion=bytes(rounding.bytes).hex()))


def compare(probe, emitter):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = [check_emission(probe, emitter, decoder, *args) for args in product((False, True), repeat=2)]
    rounding_modes = {"nearest_even": round, "down": math.floor, "up": math.ceil, "toward_zero": math.trunc}
    scalar = tuple(map(math.trunc, INPUTS))
    packed = {name: tuple(map(convert, INPUTS)) for name, convert in rounding_modes.items()}
    assert packed["toward_zero"] == scalar and packed["nearest_even"][0] == 2 and scalar[0] == 1
    return dict(cases=len(witnesses), zero_byte_rows=sum(row["skipped_rows"] for row in witnesses), witnesses=witnesses,
                conversion_reference=dict(inputs=INPUTS, vcvttss2si=scalar, vcvtps2dq=packed))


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCallerOpcodeProbe(image), FragmentEmissionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
