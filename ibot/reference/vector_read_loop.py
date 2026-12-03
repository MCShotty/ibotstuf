"""Build x86 graphs for an admitted, unit-stride float read and its dependent register arithmetic."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import NamedTuple

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_module import DecodedBlock, DecodedFunction
from .guarded_block_layout import SYMBOL, fix_guarded_branches
from .vector_immediates import REGISTER
from .vector_opcodes import lookup_packed_opcode
from .vector_registers import X86VectorRegisterAllocator, vector_memory_opcode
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


class ReadLoopTemporaries(NamedTuple):
    divisor: int
    remainder: int
    rounded: int
    resume_index: int
    packed_count: int
    packed_index: int


@dataclass(frozen=True)
class VirtualReadLoop:
    function: DecodedFunction
    preheader: int
    header: int
    temporaries: ReadLoopTemporaries


def _instruction(opcode, *operands):
    return Instruction(opcode, 0, 0, operands)


def _one(target, count=0):
    return (Edge(target, EdgeKind.FALLTHROUGH, count, 0),)


def _two(taken, fallthrough, taken_count=0, fallthrough_count=0):
    return (Edge(taken, EdgeKind.TAKEN, taken_count, 0), Edge(fallthrough, EdgeKind.FALLTHROUGH, fallthrough_count, 0))


_FLOAT_BINARY = {"VADDSSrr_Int", "VMULSSrr_Int", "VSUBSSrr_Int", "VDIVSSrr_Int"}
_FLOAT_FUSED = {"VFMADD213SSr_Int", "VFMADD231SSr_Int"}


def _widen_register_chain(rows, registers, scalar_input, packed_input):
    if not rows:
        return ()
    xmm_to_ymm = {number: registers["YMM" + name[3:]] for name, number in registers.items()
                  if name.startswith("XMM") and "YMM" + name[3:] in registers}
    available = {scalar_input: packed_input}
    result = []
    for row in rows:
        opcode = row.opcode
        if opcode in _FLOAT_BINARY:
            operand_count = 3
        elif opcode in _FLOAT_FUSED:
            operand_count = 4
        elif opcode == "VMOVAPSrr":
            operand_count = 2
        else:
            raise ValueError(f"Unsupported indexed float operation {opcode}")
        if len(row.operands) != operand_count or any(k != REGISTER or r not in xmm_to_ymm for k, r in row.operands):
            raise ValueError(f"Expected scalar register operands for {opcode}")
        destination, *sources = (r for _, r in row.operands)
        if opcode in _FLOAT_FUSED and sources[0] != destination:
            raise ValueError(f"Expected a tied accumulator for {opcode}")
        if any(r not in available for r in sources):
            raise ValueError("The scalar operation needs a value outside the indexed loop")
        operands = ((REGISTER, xmm_to_ymm[destination]), *((REGISTER, available[r]) for r in sources))
        if opcode != "VMOVAPSrr":
            operands += ((REGISTER, registers["MXCSR"]),)
        result.append(_instruction(lookup_packed_opcode(opcode, 32, 256), *operands))
        available[destination] = xmm_to_ymm[destination]
    return tuple(result)


def plan_float_read(function: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int], *,
                    allocator: X86VectorRegisterAllocator | None = None, packed_result: int | None = None) -> VirtualReadLoop:
    """Construct the machine instructions and CFG handed to register discovery, before branch repair."""
    by_label = {block.label: block for block in function.blocks}
    predecessor, loop = by_label[preheader], by_label[header]
    incoming = {b.label for b in function.blocks if any(edge.target == header for edge in b.successors)}
    if (not predecessor.code or len(loop.code) < 4 or len(loop.successors) != 2
            or tuple(e.target for e in predecessor.successors) != (header,) or incoming != {preheader, header}):
        raise ValueError("Expected an indexed read loop with a single-entry preheader")
    load, *operations, increment, compare, branch = loop.code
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

    if packed_result is None:
        scalar = next((name for name, number in registers.items() if (REGISTER, number) == load.operands[0]), "")
        if not scalar.startswith("XMM") or "YMM" + scalar[3:] not in registers:
            raise ValueError("Expected a scalar XMM destination with a YMM alias")
        packed_result = registers["YMM" + scalar[3:]]
    arithmetic = _widen_register_chain(operations, registers, load.operands[0][1], packed_result)
    if allocator is None:
        allocator = X86VectorRegisterAllocator()
    roles = ReadLoopTemporaries(*(allocator.allocate(0x0D) for _ in ReadLoopTemporaries._fields))
    divisor, remainder, rounded, resume, counter, index = ((REGISTER, r) for r in roles)
    first = max(by_label) + 1
    join, scalar_setup, vector_setup, packed = range(first, first + 4)
    exit_label = loop.successors[1].target
    count = predecessor.count
    eight, zero_imm = (IMMEDIATE, 8), (IMMEDIATE, 0)
    rax, rdx = ((REGISTER, registers[name]) for name in ("RAX", "RDX"))

    def jump(target, condition):
        return _instruction("JCC_1", (SYMBOL, target), (IMMEDIATE, condition))

    guard = replace(predecessor, code=(*predecessor.code, _instruction("CMP64ri32", bound, eight), jump(scalar_setup, 6)),
                    successors=_two(scalar_setup, vector_setup))
    setup = (_instruction("PUSH64r", rax), _instruction("PUSH64r", rdx), _instruction("MOV32ri", rdx, zero_imm),
             _instruction("MOV64rr", rax, bound), _instruction("MOV64ri", divisor, eight), _instruction("DIV64r", divisor),
             _instruction("MOV64rr", remainder, rdx), _instruction("POP64r", rdx), _instruction("POP64r", rax),
             _instruction("MOV64rr", rounded, bound), _instruction("SUB64rr", rounded, rounded, remainder),
             _instruction("IMUL64rri32", resume, rounded, (IMMEDIATE, 1)), _instruction("MOV32ri", counter, zero_imm),
             _instruction("MOV64rr", index, scalar_index))
    memory = (*load.operands[1:3], index, *load.operands[4:])
    body = (_instruction(vector_memory_opcode(256, 1), (REGISTER, packed_result), *memory), *arithmetic,
            _instruction("ADD32ri", counter, counter, eight), _instruction("ADD64ri32", index, index, eight),
            _instruction("CMP32rr", counter, rounded), jump(packed, 4))
    # The original Jcc names the packed block until the writer repairs it from the ordered edges.
    new = (DecodedBlock(join, (_instruction("MOV64rr", scalar_index, resume), _instruction("CMP64rr", bound, rounded),
                               jump(exit_label, 4)), count, _two(exit_label, scalar_setup, 1, count)),
           DecodedBlock(scalar_setup, (), count, _one(header, count)),
           DecodedBlock(vector_setup, setup, count, _one(packed)), DecodedBlock(packed, body, count, _two(join, packed, count)))
    original = tuple(guard if b.label == preheader else b for b in function.blocks)
    graph = replace(function, blocks=(*original, *new), layout=(*function.layout, *(b.label for b in new)))
    return VirtualReadLoop(graph, preheader, header, roles)


def assign_float_read(plan: VirtualReadLoop, registers: Mapping[str, int], allocation: ReadLoopAllocation, *,
                      replay_original_saves: bool = False) -> DecodedFunction:
    """Substitute physical operands, split the two preservation edges and repair branches in layout order."""
    function, roles = plan.function, plan.temporaries
    join, tail, setup, packed = function.blocks[-4:]
    restored_exit, restored_tail, bypass, new_setup, new_packed = range(join.label + 1, join.label + 6)
    if packed.code[0].operands[0] != (REGISTER, allocation.packed_result):
        raise ValueError("The physical vector result must match the planned YMM destination")
    exit_label = join.successors[0].target
    count = join.count
    scalar_index = join.code[0].operands[0]
    physical = {roles.divisor: allocation.rounded64 if allocation.divisor is None else allocation.divisor,
                roles.remainder: allocation.resume_index if allocation.remainder is None else allocation.remainder,
                roles.rounded: allocation.rounded64, roles.resume_index: allocation.resume_index,
                roles.packed_count: allocation.packed_count32, roles.packed_index: allocation.packed_index}

    def substitute(row):
        mapping = physical
        if row.opcode == "CMP32rr":
            mapping = {**physical, roles.rounded: allocation.rounded32}
        elif row.opcode == "MOV32ri":
            mapping = {**physical, registers["RDX"]: registers["EDX"]}
        return row._replace(operands=tuple((k, mapping.get(v, v) if k == REGISTER else v) for k, v in row.operands))

    pushes = tuple(_instruction("PUSH64r", (REGISTER, r)) for r in allocation.saved)
    pops = []
    for r in reversed(allocation.saved):
        if replay_original_saves or (REGISTER, r) != scalar_index:
            pops.append(_instruction("POP64r", (REGISTER, r)))
        else:
            # The join has committed the index. Release its old stack slot without changing flags.
            sp = (REGISTER, registers["RSP"])
            pops.append(_instruction("LEA64r", sp, sp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 8), (REGISTER, 0)))
    new = (replace(join, code=tuple(map(substitute, join.code)), successors=_two(restored_exit, restored_tail, 0, count)),
           DecodedBlock(restored_exit, tuple(pops), UNKNOWN_COUNT, _one(exit_label)),
           replace(tail, label=restored_tail, code=tuple(pops)),
           DecodedBlock(bypass, pushes, UNKNOWN_COUNT, _one(restored_tail)),
           replace(setup, label=new_setup, code=(*pushes, *map(substitute, setup.code)), successors=_one(new_packed)),
           replace(packed, label=new_packed, code=tuple(map(substitute, packed.code)), successors=_two(join.label, new_packed, count)))
    original = tuple(replace(b, successors=_two(bypass, new_setup)) if b.label == plan.preheader else b
                     for b in function.blocks[:-4])
    result = replace(function, blocks=(*original, *new), layout=(*function.layout[:-4], *(b.label for b in new)))
    return fix_guarded_branches(result)


def lower_float_read(function: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int],
                     allocation: ReadLoopAllocation, *, replay_original_saves: bool = False) -> DecodedFunction:
    """Lower an admitted indexed read using the supplied physical register assignments."""
    plan = plan_float_read(function, preheader, header, registers, packed_result=allocation.packed_result)
    return assign_float_read(plan, registers, allocation, replay_original_saves=replay_original_saves)
