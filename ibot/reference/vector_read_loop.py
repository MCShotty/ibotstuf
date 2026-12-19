"""Build x86 graphs for an admitted, unit-stride float read and its dependent register arithmetic."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import NamedTuple

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_module import DecodedBlock, DecodedFunction
from .guarded_block_layout import SYMBOL, fix_guarded_branches
from .vector_immediates import REGISTER, register_broadcast
from .vector_integer_recipes import FLOAT_KIND, emit_i32_immediate_operation, has_packed_accumulator_result
from .vector_lift_operands import LiftedOperands
from .vector_lift_values import Producer, Value
from .vector_masks import branch_condition_for_integer_predicate, integer_compare_register_opcode
from .vector_opcodes import lookup_packed_opcode
from .vector_register_interference import VIRTUAL_BASE
from .vector_registers import X86VectorRegisterAllocator, vector_memory_opcode
from .vector_special_recipes import CONVERT_SIGNED, ROUND_SCALAR, special_packed_operation
from .x86_shortening import IMMEDIATE, Instruction, prime_operand_count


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
    broadcast_registers: tuple[int, ...] = ()
    arithmetic_registers: tuple[int, ...] = ()


class ReadLoopTemporaries(NamedTuple):
    divisor: int
    remainder: int
    rounded: int
    resume_index: int
    packed_count: int
    packed_index: int


class ReadStackAlignment(NamedTuple):
    scratch: int
    padding: int


def plan_read_stack_alignment(candidates: Sequence[int], saved: Sequence[int],
                              widths: Sequence[int] | Mapping[int, int]) -> ReadStackAlignment:
    """Choose the first unsaved GPR ID and pad the sum of the saved register widths to 16 bytes."""
    scratch = min(set(candidates).difference(saved), default=None)
    if scratch is None:
        raise NotImplementedError("Read-loop stack alignment requires a GPR outside the save vector")
    return ReadStackAlignment(scratch, -sum(widths[r] for r in saved) & 15)


def plan_integer_stack_alignment(candidates: Sequence[int], saved: Sequence[int]) -> ReadStackAlignment:
    """Calculate alignment for a save vector containing only full-width integer registers."""
    if not set(candidates).issuperset(saved):
        raise NotImplementedError("Mixed register saves require register widths")
    return plan_read_stack_alignment(candidates, saved, dict.fromkeys(candidates, 8))


@dataclass(frozen=True)
class VirtualReadLoop:
    function: DecodedFunction
    preheader: int
    header: int
    temporaries: ReadLoopTemporaries
    broadcasts: tuple[int, ...] = ()
    arithmetic_temporaries: tuple[int, ...] = ()


def _instruction(opcode, *operands):
    return Instruction(opcode, 0, 0, operands)


def _one(target, count=0):
    return (Edge(target, EdgeKind.FALLTHROUGH, count, 0),)


def _two(taken, fallthrough, taken_count=0, fallthrough_count=0):
    return (Edge(taken, EdgeKind.TAKEN, taken_count, 0), Edge(fallthrough, EdgeKind.FALLTHROUGH, fallthrough_count, 0))


FLOAT_REGISTER_BINARY = frozenset({"VADDSSrr_Int", "VMULSSrr_Int", "VSUBSSrr_Int", "VDIVSSrr_Int"})
_FLOAT_FUSED = {"VFMADD213SSr_Int", "VFMADD231SSr_Int"}
_VECTOR_LOGICAL = {"VANDPSrr", "VORPSrr", "VXORPSrr"}
_MEMORY_BINARY = {"VADDSSrm_Int", "VMULSSrm_Int", "VMINSSrm_Int", "VMAXSSrm_Int"}
_MEMORY_FUSED = {"VFMADD213SSm_Int", "VFMADD231SSm_Int"}
_INTEGER_IMMEDIATE = {"ADD32ri8", "AND32ri", "SHL32ri", "SHR32ri"}
_GPR32_NAMES = ("EAX", "EBX", "ECX", "EDX", "EBP", "ESP", "ESI", "EDI", *(f"R{i}D" for i in range(8, 32)))


def read_loop_invariants(header: int, entry_values: Sequence[Producer],
                         lifted: Mapping[int, Sequence[tuple[int, LiftedOperands]]],
                         registers: Mapping[str, int], roots: Sequence[int]) -> dict[int, int]:
    """Find the physical register written by each single reaching SIMD definition outside this loop."""
    definitions = {(block, i): op for block, rows in lifted.items() for i, op in rows}
    vector_registers = {r for name, r in registers.items() if name.startswith(("XMM", "YMM"))}
    sources = {}
    for name, scalar in registers.items():
        if not name.startswith("XMM"):
            continue
        root = roots[scalar]
        value = entry_values[root]
        if isinstance(value, Value) and value.kind == "instruction" and value.block != header:
            definition = definitions[value.block, value.index]
            if definition.primary == root and definition.raw_definition in vector_registers:
                sources[scalar] = definition.raw_definition
    return sources


def _widen_float_operations(rows, registers, scalar_input, packed_input, scalar_index, packed_index, allocator, invariant_sources,
                            replay_original_round_source, replay_original_float_to_int):
    if not rows:
        return (), (), (), ()
    xmm_to_ymm = {number: registers["YMM" + name[3:]] for name, number in registers.items()
                  if name.startswith("XMM") and "YMM" + name[3:] in registers}
    vector_roots = {number: registers["ZMM" + name[3:]] for name, number in registers.items()
                    if name.startswith("YMM") and "ZMM" + name[3:] in registers}
    integers = {registers[name] for name in _GPR32_NAMES if name in registers}
    unary_classes = {
        "MOV32rr": (integers, integers),
        "VMOVPDI2DIrr": (integers, xmm_to_ymm),
        "VMOVDI2PDIrr": (xmm_to_ymm, integers),
        "VMOVAPSrr": (xmm_to_ymm, xmm_to_ymm),
        "VMOVAPSrr_REV": (xmm_to_ymm, xmm_to_ymm),
        "VCVTTSS2SIrr_Int": (integers, xmm_to_ymm),
    }
    available = {scalar_input: packed_input}
    result, broadcasts, setup = [], [], []
    constants = {}

    def packed_source(r):
        if r not in available:
            if r not in invariant_sources:
                raise ValueError("The scalar operation needs a value outside the indexed loop")
            available[r] = xmm_to_ymm[r]
            setup.extend(register_broadcast(32, 256, available[r], invariant_sources[r]))
        return available[r]

    for row in rows:
        opcode = row.opcode
        if opcode in (CONVERT_SIGNED, ROUND_SCALAR):
            if len(row.operands) != (4 if opcode == ROUND_SCALAR else 3) or any(k != REGISTER for k, _ in row.operands[:3]):
                raise ValueError(f"Unexpected operands for {opcode}")
            dest, merge, value = (r for _, r in row.operands[:3])
            value_class = xmm_to_ymm if opcode == ROUND_SCALAR else integers
            if dest not in xmm_to_ymm or merge not in xmm_to_ymm or value not in value_class:
                raise ValueError(f"Unexpected register class for {opcode}")
            sources = (packed_source(merge), packed_source(value))
            arguments = [vector_roots.get(r, r) for r in sources]
            if opcode == ROUND_SCALAR:
                kind, immediate = row.operands[3]
                if kind != IMMEDIATE:
                    raise ValueError("Expected the scalar rounding immediate")
                arguments.append(immediate)
            target = allocator.allocate(FLOAT_KIND)
            packed = special_packed_operation(opcode, 256, target, arguments, replay_original_round_source=replay_original_round_source)
            assert packed is not None
            result.append(packed)
            available[dest] = target
            continue
        if opcode in unary_classes:
            if len(row.operands) != 2 or any(k != REGISTER for k, _ in row.operands):
                raise ValueError(f"Expected two register operands for {opcode}")
            dest, src = (r for _, r in row.operands)
            destinations, sources = unary_classes[opcode]
            if dest not in destinations or src not in sources:
                raise ValueError(f"Unexpected register class for {opcode}")
            value = packed_source(src)
            target = allocator.allocate(FLOAT_KIND) if dest in integers else xmm_to_ymm[dest]
            packed = lookup_packed_opcode(opcode, 32, 256)
            operands = ((REGISTER, target), (REGISTER, value))
            if opcode == "VCVTTSS2SIrr_Int":
                if not replay_original_float_to_int:
                    packed = "VCVTTPS2DQYrr"
                operands += ((REGISTER, registers["MXCSR"]),)
            result.append(_instruction(packed, *operands))
            available[dest] = target
            continue
        implicit = has_packed_accumulator_result(opcode)
        if implicit or opcode in _INTEGER_IMMEDIATE:
            if implicit:
                if len(row.operands) != 1 or row.operands[0][0] != IMMEDIATE:
                    raise ValueError("Expected an immediate operand for the implicit EAX operation")
                destination, immediate = registers["EAX"], row.operands[0][1]
            else:
                if (len(row.operands) != 3 or row.operands[0] != row.operands[1] or row.operands[0][0] != REGISTER
                        or row.operands[0][1] not in integers or row.operands[2][0] != IMMEDIATE):
                    raise ValueError("Expected a tied 32-bit integer destination and an immediate")
                destination, immediate = row.operands[0][1], row.operands[2][1]
            available[destination] = emit_i32_immediate_operation(
                result, allocator, opcode, lookup_packed_opcode(opcode, 32, 256), packed_source(destination),
                immediate, setup=setup, constants=constants)
            continue
        has_memory = opcode in _MEMORY_BINARY or opcode in _MEMORY_FUSED
        if opcode in FLOAT_REGISTER_BINARY or opcode in _MEMORY_BINARY or opcode in _VECTOR_LOGICAL:
            register_count = 2 if has_memory else 3
        elif opcode in _FLOAT_FUSED or opcode in _MEMORY_FUSED:
            register_count = 3 if has_memory else 4
        else:
            raise ValueError(f"Unsupported indexed float operation {opcode}")
        vector_operands = row.operands[:register_count]
        if (len(row.operands) != register_count + (5 if has_memory else 0)
                or any(k != REGISTER or r not in xmm_to_ymm for k, r in vector_operands)):
            raise ValueError(f"Expected scalar register operands for {opcode}")
        destination, *sources = (r for _, r in vector_operands)
        if (opcode in _FLOAT_FUSED or opcode in _MEMORY_FUSED) and sources[0] != destination:
            raise ValueError(f"Expected a tied accumulator for {opcode}")
        operands = ((REGISTER, xmm_to_ymm[destination]), *((REGISTER, packed_source(r)) for r in sources))
        alternate = False
        if has_memory:
            base, scale, index, offset, segment = row.operands[register_count:]
            if base[0] != REGISTER or not base[1] or base == scalar_index or offset[0] != IMMEDIATE or segment != (REGISTER, 0):
                raise ValueError("Expected a stable base register and constant displacement")
            if index == scalar_index and scale == (IMMEDIATE, 4):
                operands += (base, scale, packed_index, offset, segment)
            elif index == (REGISTER, 0) and scale == (IMMEDIATE, 1):
                alternate = True
                broadcast = allocator.allocate(2)
                broadcasts.append(broadcast)
                result.append(_instruction("VBROADCASTSSYrm", (REGISTER, broadcast), base, scale, index, offset, segment))
                operands += ((REGISTER, broadcast),)
            else:
                raise ValueError("Expected a fixed address or a unit-stride float index")
        elif opcode in FLOAT_REGISTER_BINARY or opcode in _FLOAT_FUSED:
            operands += ((REGISTER, registers["MXCSR"]),)
        packed_opcode = lookup_packed_opcode(opcode, 32, 256, alternate=alternate)
        if packed_opcode is None:
            raise ValueError(f"No packed opcode for this memory form of {opcode}")
        result.append(_instruction(packed_opcode, *operands))
        available[destination] = xmm_to_ymm[destination]
    destinations = (row.operands[0] for row in (*setup, *result))
    virtuals = {r for kind, r in destinations if kind == REGISTER and r >= VIRTUAL_BASE}
    return tuple(result), tuple(broadcasts), tuple(setup), tuple(sorted(virtuals.difference(broadcasts)))


def plan_float_read(function: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int], *,
                    allocator: X86VectorRegisterAllocator | None = None, packed_result: int | None = None,
                    invariant_sources: Mapping[int, int] | None = None, replay_original_round_source: bool = False,
                    replay_original_float_to_int: bool = False) -> VirtualReadLoop:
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
    if zero.opcode != "XOR64rr" or zero.operands[:prime_operand_count(zero.operands)] != (scalar_index,) * 3:
        raise ValueError("Expected the preheader to clear the scalar index")

    if packed_result is None:
        scalar = next((name for name, number in registers.items() if (REGISTER, number) == load.operands[0]), "")
        if not scalar.startswith("XMM") or "YMM" + scalar[3:] not in registers:
            raise ValueError("Expected a scalar XMM destination with a YMM alias")
        packed_result = registers["YMM" + scalar[3:]]
    cursor = X86VectorRegisterAllocator(allocator.next_ordinal if allocator is not None else 0)
    roles = ReadLoopTemporaries(*(cursor.allocate(0x0D) for _ in ReadLoopTemporaries._fields))
    divisor, remainder, rounded, resume, counter, index = ((REGISTER, r) for r in roles)
    arithmetic, broadcasts, hoisted, values = _widen_float_operations(operations, registers, load.operands[0][1], packed_result,
                                                                      scalar_index, index, cursor, invariant_sources or {},
                                                                      replay_original_round_source, replay_original_float_to_int)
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
             _instruction("MOV64rr", index, scalar_index), *hoisted)
    memory = (*load.operands[1:3], index, *load.operands[4:])
    equality = branch_condition_for_integer_predicate(32)
    body = (_instruction(vector_memory_opcode(256, 1), (REGISTER, packed_result), *memory), *arithmetic,
            _instruction("ADD32ri", counter, counter, eight), _instruction("ADD64ri32", index, index, eight),
            _instruction(integer_compare_register_opcode(32), counter, rounded), jump(packed, equality))
    # The original Jcc names the packed block until the writer repairs it from the ordered edges.
    new = (DecodedBlock(join, (_instruction("MOV64rr", scalar_index, resume),
                               _instruction(integer_compare_register_opcode(64), bound, rounded), jump(exit_label, equality)),
                        count, _two(exit_label, scalar_setup, 1, count)),
           DecodedBlock(scalar_setup, (), count, (replace(predecessor.successors[0], kind=EdgeKind.FALLTHROUGH),)),
           DecodedBlock(vector_setup, setup, count, _one(packed)), DecodedBlock(packed, body, count, _two(join, packed, count)))
    original = tuple(guard if b.label == preheader else b for b in function.blocks)
    graph = replace(function, blocks=(*original, *new), layout=(*function.layout, *(b.label for b in new)))
    if allocator is not None:
        allocator.next_ordinal = cursor.next_ordinal
    return VirtualReadLoop(graph, preheader, header, roles, broadcasts, values)


def assign_float_read(plan: VirtualReadLoop, registers: Mapping[str, int], allocation: ReadLoopAllocation, *,
                      replay_original_saves: bool = False, repair_branches: bool = True,
                      stack_alignment: ReadStackAlignment | None = None,
                      low32: Mapping[int, int] | None = None) -> DecodedFunction:
    """Substitute physical operands and emit the loop's preservation paths."""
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
    physical.update(zip(plan.broadcasts, allocation.broadcast_registers, strict=True))
    physical.update(zip(plan.arithmetic_temporaries, allocation.arithmetic_registers, strict=True))

    def substitute(row):
        mapping = physical
        if row.opcode == "CMP32rr":
            mapping = {**physical, roles.rounded: allocation.rounded32}
        elif row.opcode == "MOV32ri":
            mapping = {**physical, registers["RDX"]: registers["EDX"]}
        return row._replace(operands=tuple((k, mapping.get(v, v) if k == REGISTER else v) for k, v in row.operands))

    ymm = {r for name, r in registers.items() if name.startswith("YMM")}
    pushes, restores = [], []
    for r in allocation.saved:
        operand = (REGISTER, r)
        if r in ymm:
            sp = (REGISTER, registers["RSP"])
            stack_memory = (sp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 0), (REGISTER, 0))
            pushes.extend((_instruction("SUB64ri32", sp, sp, (IMMEDIATE, 32)),
                           _instruction("VMOVDQUYmr", *stack_memory, operand)))
            restores.append((_instruction("VMOVDQUYrm", operand, *stack_memory),
                             _instruction("ADD64ri32", sp, sp, (IMMEDIATE, 32))))
        else:
            pushes.append(_instruction("PUSH64r", operand))
            restore = _instruction("POP64r", operand)
            if not replay_original_saves and operand == scalar_index:
                # The join has committed the index. Release its old slot without changing flags.
                sp = (REGISTER, registers["RSP"])
                restore = _instruction("LEA64r", sp, sp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 8), (REGISTER, 0))
            restores.append((restore,))
    pops = tuple(row for group in reversed(restores) for row in group)
    new = (replace(join, code=tuple(map(substitute, join.code)), successors=_two(restored_exit, restored_tail, 0, count)),
           DecodedBlock(restored_exit, pops, UNKNOWN_COUNT, _one(exit_label)),
           replace(tail, label=restored_tail, code=pops),
           DecodedBlock(bypass, tuple(pushes), UNKNOWN_COUNT, _one(restored_tail)),
           replace(setup, label=new_setup, code=(*pushes, *map(substitute, setup.code)), successors=_one(new_packed)),
           replace(packed, label=new_packed, code=tuple(map(substitute, packed.code)), successors=_two(join.label, new_packed, count)))
    original = tuple(replace(b, successors=_two(bypass, new_setup)) if b.label == plan.preheader else b
                     for b in function.blocks[:-4])
    result = replace(function, blocks=(*original, *new), layout=(*function.layout[:-4], *(b.label for b in new)))
    if repair_branches:
        return fix_guarded_branches(result)
    assert low32 is not None
    # The dispatcher leaves these encoded targets for the later branch repair pass.
    def raw_branch(row, label):
        return row._replace(operands=((SYMBOL, label), *row.operands[1:]))

    def raw_setup(index, row):
        if row.opcode == "DIV64r":
            return row._replace(operands=((REGISTER, low32[row.operands[0][1]]),))
        if index == len(pushes) + 2:
            assert row.opcode == "MOV32ri" and row.operands[0] == (REGISTER, registers["EDX"])
            return row._replace(operands=((REGISTER, registers["RDX"]), *row.operands[1:]))
        return row

    join, done, tail, bypass_block, setup, packed_block = new
    join_compare = join.code[-2]._replace(operands=(join.code[-2].operands[0], (REGISTER, allocation.rounded32)))
    join = replace(join, code=(*join.code[:-2], join_compare, join.code[-1]))
    setup = replace(setup, code=tuple(raw_setup(i, row) for i, row in enumerate(setup.code)))
    packed_block = replace(packed_block, code=(*packed_block.code[:-1], raw_branch(packed_block.code[-1], new_packed)))
    if stack_alignment is not None:
        sp, scratch, no_reg = (REGISTER, registers["RSP"]), (REGISTER, stack_alignment.scratch), (REGISTER, 0)
        one, zero = (IMMEDIATE, 1), (IMMEDIATE, 0)
        sp_memory = (sp, one, no_reg, zero, no_reg)
        frame = (_instruction("PUSH64r", scratch), _instruction("LEA64r", scratch, sp, one, no_reg, (IMMEDIATE, 8), no_reg),
                 _instruction("AND64ri8", sp, sp, (IMMEDIATE, -32)), _instruction("SUB64ri8", sp, sp, (IMMEDIATE, 32)),
                 _instruction("MOV64mr", *sp_memory, scratch),
                 _instruction("MOV64rm", scratch, scratch, one, no_reg, (IMMEDIATE, -8), no_reg))
        unframe = _instruction("MOV64rm", sp, *sp_memory)
        reserve, release = (), ()
        if stack_alignment.padding:
            operand = (IMMEDIATE, stack_alignment.padding)
            reserve = (_instruction("SUB64ri8", sp, sp, operand),)
            release = (_instruction("ADD64ri8", sp, sp, operand),)
        done, tail = (replace(block, code=(*release, *block.code, unframe)) for block in (done, tail))
        bypass_block = replace(bypass_block, code=(*frame, *bypass_block.code, *reserve))
        setup = replace(setup, code=(*frame, *setup.code[:len(pushes)], *reserve, *setup.code[len(pushes):]))
    original = tuple(replace(b, code=(*b.code[:-1], raw_branch(b.code[-1], restored_tail))) if b.label == plan.preheader else b
                     for b in original)
    return replace(result, blocks=(*original, join, done, tail, bypass_block, setup, packed_block))


def lower_float_read(function: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int],
                     allocation: ReadLoopAllocation, *, replay_original_saves: bool = False,
                     invariant_sources: Mapping[int, int] | None = None, replay_original_round_source: bool = False,
                     replay_original_float_to_int: bool = False) -> DecodedFunction:
    """Lower an admitted indexed read using the supplied physical register assignments."""
    plan = plan_float_read(function, preheader, header, registers, packed_result=allocation.packed_result,
                           invariant_sources=invariant_sources, replay_original_round_source=replay_original_round_source,
                           replay_original_float_to_int=replay_original_float_to_int)
    return assign_float_read(plan, registers, allocation, replay_original_saves=replay_original_saves)
