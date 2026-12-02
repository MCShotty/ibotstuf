"""x86 immediate and register broadcasts used during iBOT vector instruction emission."""

from .vector_registers import register_broadcast as register_broadcast_operands
from .x86_shortening import IMMEDIATE, Instruction


REGISTER = 1


def keeps_vector_immediate(opcode: str) -> bool:
    """These machine opcode name prefixes preserve the immediate as an instruction operand."""
    return opcode.startswith(("SHR", "SHL", "VROUND"))


def register_broadcast(element_bits: int, vector_bits: int, destination: int, source: int) -> tuple[Instruction, ...]:
    selected = register_broadcast_operands(element_bits, vector_bits, destination, source)
    return tuple(Instruction(opcode, 0, 0, ((REGISTER, dest), (REGISTER, src)))
                 for opcode, (dest, src) in selected)


def immediate_broadcast(element_bits: int, vector_bits: int, destination: int, vector_temp: int,
                        integer_temp: int, immediate: int) -> tuple[Instruction, ...]:
    """Build the integer move, low-lane transfer and eight-way bit broadcast in that order."""
    broadcast = register_broadcast(element_bits, vector_bits, destination, vector_temp)
    if not broadcast:
        return ()
    vector_reg = (REGISTER, vector_temp & 0xFFFF)
    integer_reg = (REGISTER, integer_temp & 0xFFFF)
    signed = ((immediate + (1 << 63)) % (1 << 64)) - (1 << 63)
    return (Instruction("MOV32ri", 0, 0, (integer_reg, (IMMEDIATE, signed))),
            Instruction("VMOVDI2PDIrr", 0, 0, (vector_reg, integer_reg)),
            *broadcast)
