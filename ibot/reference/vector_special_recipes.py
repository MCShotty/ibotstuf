"""The x86 vectorizer's separate builder for scalar round and signed integer conversion."""

from collections.abc import Sequence

from .vector_immediates import REGISTER
from .x86_shortening import IMMEDIATE, Instruction


ROUND_SCALAR = "VROUNDSSri_Int"
CONVERT_SIGNED = "VCVTSI2SSrr_Int"


def special_packed_operation(opcode: str, width: int, destination: int, arguments: Sequence[int],
                             *, replay_original_round_source: bool = False) -> Instruction | None:
    """Build a 256-bit instruction from resolved scalar inputs. Replay can select Intel's observed round operand."""
    if width != 256 or opcode not in (ROUND_SCALAR, CONVERT_SIGNED):
        return None
    required = 3 if opcode == ROUND_SCALAR else 2
    if len(arguments) < required:
        raise ValueError(f"Expected at least {required} resolved arguments for {opcode}")
    result = (REGISTER, destination & 0xFFFFFFFF)
    if opcode == CONVERT_SIGNED:
        return Instruction("VCVTDQ2PSYrr", 0, 0, (result, (REGISTER, arguments[1] & 0xFFFFFFFF)))
    source = arguments[0 if replay_original_round_source else 1] & 0xFFFFFFFF
    immediate = ((arguments[2] + (1 << 63)) % (1 << 64)) - (1 << 63)
    return Instruction("VROUNDPSYri", 0, 0, (result, (REGISTER, source), (IMMEDIATE, immediate)))
