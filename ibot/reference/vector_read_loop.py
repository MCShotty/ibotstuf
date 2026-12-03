"""Build the post-allocation x86 graph for an admitted, zero-start, unit-stride float read."""

from collections.abc import Mapping
from dataclasses import dataclass, replace

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_module import DecodedBlock, DecodedFunction
from .guarded_block_layout import SYMBOL, fix_guarded_branches
from .vector_immediates import REGISTER
from .vector_registers import vector_memory_opcode
from .x86_shortening import IMMEDIATE, Instruction


@dataclass(frozen=True)
class ReadLoopAllocation:
    rounded64: int
    rounded32: int
    resume_index: int
    packed_count32: int
    packed_index: int
    packed_result: int
    saved: tuple[int, ...]
    divisor: int | None = None
    remainder: int | None = None


def lower_float_read(function: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int],
                     allocation: ReadLoopAllocation, *, replay_original_saves: bool = False) -> DecodedFunction:
    """Lower an already admitted VMOVSS indexed self-loop using its assigned physical registers.

    The scalar source provides the bound, induction variable and x86 memory operand.
    This form expects the counter to start at zero and a taken JNE backedge.
    Register allocation and loop admission take place before this operation.
    Exact DLL replays can request the original restore of a saved induction register.
    """
    by_label = {block.label: block for block in function.blocks}
    predecessor, loop = by_label[preheader], by_label[header]
    incoming = {b.label for b in function.blocks if any(edge.target == header for edge in b.successors)}
    if (not predecessor.code or len(loop.code) != 4 or len(loop.successors) != 2
            or tuple(e.target for e in predecessor.successors) != (header,) or incoming != {preheader, header}):
        raise ValueError("Expected a four-instruction read loop with a single-entry preheader")
    load, increment, compare, branch = loop.code
    if (load.opcode, increment.opcode, compare.opcode) != ("VMOVSSrm", "ADD64ri8", "CMP64rr"):
        raise ValueError("Unsupported read, increment or comparison")
    if branch.opcode not in ("JCC_1", "JCC_4") or branch.operands[:2] != ((SYMBOL, header), (IMMEDIATE, 5)):
        raise ValueError("Expected JNE to the read loop header")
    scalar_index, bound = compare.operands
    if (scalar_index[0] != REGISTER or bound[0] != REGISTER or increment.operands != (scalar_index, scalar_index, (IMMEDIATE, 1))
            or len(load.operands) != 6 or load.operands[2:4] != ((IMMEDIATE, 4), scalar_index)):
        raise ValueError("Expected a unit-stride index into four-byte elements")
    if load.operands[4:] != ((IMMEDIATE, 0), (REGISTER, 0)):
        raise ValueError("Expected an unsegmented base and index with zero displacement")
    if loop.successors[0].target != header or loop.successors[1].target == header:
        raise ValueError("Expected the first successor to be the self-loop")
    zero = predecessor.code[-1]
    if zero.opcode != "XOR64rr" or zero.operands != (scalar_index,) * 3:
        raise ValueError("Expected the preheader to clear the scalar index")

    def reg(number):
        return REGISTER, number

    def inst(opcode, *operands):
        return Instruction(opcode, 0, 0, operands)

    def jump(target, condition):
        return inst("JCC_1", (SYMBOL, target), (IMMEDIATE, condition))

    def one(target, count=0):
        return (Edge(target, EdgeKind.FALLTHROUGH, count, 0),)

    def two(taken, fallthrough, taken_count=0, fallthrough_count=0):
        return (Edge(taken, EdgeKind.TAKEN, taken_count, 0), Edge(fallthrough, EdgeKind.FALLTHROUGH, fallthrough_count, 0))

    first = max(by_label) + 1
    join, restore_exit, restore_scalar, scalar_setup, vector_setup, packed = range(first, first + 6)
    exit_label = loop.successors[1].target
    count = predecessor.count
    eight, zero_imm = (IMMEDIATE, 8), (IMMEDIATE, 0)
    rax, rdx, edx = (reg(registers[name]) for name in ("RAX", "RDX", "EDX"))
    rounded, low, resume = reg(allocation.rounded64), reg(allocation.rounded32), reg(allocation.resume_index)
    divisor = rounded if allocation.divisor is None else reg(allocation.divisor)
    remainder = resume if allocation.remainder is None else reg(allocation.remainder)
    counter, index = reg(allocation.packed_count32), reg(allocation.packed_index)
    pushes = tuple(inst("PUSH64r", reg(r)) for r in allocation.saved)

    def restore(r):
        if replay_original_saves or reg(r) != scalar_index:
            return inst("POP64r", reg(r))
        # The join has committed the new index. Release its old stack slot without changing flags.
        sp = reg(registers["RSP"])
        return inst("LEA64r", sp, sp, (IMMEDIATE, 1), reg(0), (IMMEDIATE, 8), reg(0))

    pops = tuple(restore(r) for r in reversed(allocation.saved))
    guard = replace(predecessor, code=(*predecessor.code, inst("CMP64ri32", bound, eight), jump(scalar_setup, 6)),
                    successors=two(scalar_setup, vector_setup))
    setup = (*pushes, inst("PUSH64r", rax), inst("PUSH64r", rdx), inst("MOV32ri", edx, zero_imm),
             inst("MOV64rr", rax, bound), inst("MOV64ri", divisor, eight), inst("DIV64r", divisor),
             inst("MOV64rr", remainder, rdx), inst("POP64r", rdx), inst("POP64r", rax),
             inst("MOV64rr", rounded, bound), inst("SUB64rr", rounded, rounded, remainder),
             inst("IMUL64rri32", resume, rounded, (IMMEDIATE, 1)), inst("MOV32ri", counter, zero_imm),
             inst("MOV64rr", index, scalar_index))
    memory = (*load.operands[1:3], index, *load.operands[4:])
    body = (inst(vector_memory_opcode(256, 1), reg(allocation.packed_result), *memory),
            inst("ADD32ri", counter, counter, eight), inst("ADD64ri32", index, index, eight),
            inst("CMP32rr", counter, low), jump(join, 4))
    new = (DecodedBlock(join, (inst("MOV64rr", scalar_index, resume), inst("CMP64rr", bound, rounded), jump(restore_exit, 4)),
                        count, two(restore_exit, restore_scalar, 0, count)),
           DecodedBlock(restore_exit, pops, UNKNOWN_COUNT, one(exit_label)),
           DecodedBlock(restore_scalar, pops, count, one(header, count)),
           DecodedBlock(scalar_setup, pushes, UNKNOWN_COUNT, one(restore_scalar)),
           DecodedBlock(vector_setup, setup, count, one(packed)),
           DecodedBlock(packed, body, count, two(join, packed, count, 0)))
    original = tuple(guard if b.label == preheader else b for b in function.blocks)
    result = replace(function, blocks=(*original, *new), layout=(*function.layout, *(b.label for b in new)))
    return fix_guarded_branches(result)
