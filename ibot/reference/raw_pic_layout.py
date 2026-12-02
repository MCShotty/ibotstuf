"""Recover and lay out bounded x86-64 switches with signed table-relative case offsets."""

from dataclasses import dataclass
import struct
import subprocess

from .control_flow import Edge, EdgeKind
from .decoded_block_layout import DEFAULT_PRECISE_MAX_BLOCKS, place_profiled_blocks
from .decoded_call_promotion import RIP
from .decoded_module import DecodedBlock, DecodedFunction, X86_NOPS
from .guarded_block_layout import fix_guarded_branches
from .inline_traversal import InlineInstruction
from .jump_tables import JumpTableSymbol, RelativeCodeFixup, RelativeJumpTable, stage_jump_tables
from .llvm_x86_decode import SourceInstruction, decode_source
from .split_call_image import emit_split_call_image
from .translation_metadata import apply_runtime_relocations


@dataclass
class RelativeSwitch:
    start: int
    table: int
    case_offsets: tuple[int, ...]
    default: int
    dispatch: int
    lea: int
    jump: int
    blocks: dict[int, tuple[SourceInstruction, ...]]


def read_relative_switch(tool, code, start, read_data, register_names):
    """Recognize a bounded register dispatch loading signed offsets from a RIP-relative table."""
    rows = decode_source(tool, code, start)
    if len(rows) < 6:
        raise ValueError("Incomplete relative switch")
    cmp, guard = rows[:2]
    if (cmp.instruction.opcode not in {"CMP32ri8", "CMP64ri8", "CMP32ri", "CMP64ri32"}
            or guard.instruction.opcode not in {"JCC_1", "JCC_4"} or guard.instruction.operands[1] != (2, 7)):
        raise ValueError("Expected an unsigned upper-bound comparison")
    checked, (kind, maximum) = cmp.instruction.operands
    if checked[0] != 1 or kind != 2 or maximum < 0:
        raise ValueError("Invalid switch bound")
    dispatch = guard.address + guard.size - start
    default = guard.direct_target() - start
    jump_index = next((i for i, r in enumerate(rows[2:], 2) if r.instruction.opcode == "JMP64r"), None)
    if jump_index is None:
        raise ValueError("Missing register dispatch")
    fetch = rows[2:jump_index + 1]
    zero_extends = [r for r in fetch if r.instruction.opcode in {"MOV32rr", "MOV32rr_REV"}]
    core = [r for r in fetch if r not in zero_extends]
    if ([r.instruction.opcode for r in core[:2]] != ["LEA64r", "MOVSX64rm32"] or len(core) != 4
            or core[2].instruction.opcode not in {"ADD64rr", "ADD64rr_REV"}):
        raise ValueError("Unsupported relative dispatch sequence")
    lea, load, add, jump = core
    table_reg, base, scale, index, displacement, segment = lea.instruction.operands
    if (base, scale, index, segment) != ((1, RIP), (2, 1), (1, 0), (1, 0)) or displacement[0] != 2:
        raise ValueError("Expected a RIP-relative table address")
    dst, base, scale, index, disp, segment = load.instruction.operands
    if ((base, scale, disp, segment) != (table_reg, (2, 4), (2, 0), (1, 0)) or dst == table_reg
            or add.instruction.operands != (dst, dst, table_reg) or jump.instruction.operands != (dst,)):
        raise ValueError("Mismatched table load, addition or jump register")
    if cmp.instruction.opcode.startswith("CMP32"):
        name = register_names[index[1]]
        low32 = name + "D" if name[1:].isdigit() else "E" + name[1:]
        if (len(zero_extends) != 1 or zero_extends[0].address >= load.address
                or zero_extends[0].instruction.operands != (checked, checked) or register_names[checked[1]] != low32):
            raise ValueError("Missing zero extension of the checked index")
    elif checked != index or zero_extends:
        raise ValueError("Mismatched 64-bit switch index")
    table = lea.address + lea.size + displacement[1]
    words = read_data(table, 4 * (maximum + 1))
    if len(words) != 4 * (maximum + 1):
        raise ValueError("Incomplete relative switch table")
    case_offsets = tuple(table + delta - start for delta, in struct.iter_unpack("<i", words))
    indexed = {r.address - start: r for r in rows}
    used, blocks = set(), {}
    for head in sorted({0, dispatch, default, *case_offsets}):
        at, block = head, []
        while at in indexed and at not in used:
            r = indexed[at]
            used.add(at)
            block.append(r)
            if r.address in (guard.address, jump.address) or r.instruction.opcode == "RET64":
                break
            if r.instruction.opcode.startswith(("CALL", "J", "LOOP", "RET")):
                raise ValueError("Unexpected control flow inside switch block")
            if r.address != lea.address and (1, RIP) in r.instruction.operands:
                raise ValueError("Unbound instruction-pointer-relative reference in switch block")
            at += r.size
        else:
            raise ValueError("Case target does not start a disjoint terminating block")
        blocks[head] = tuple(block)
    if any(r.instruction.opcode not in X86_NOPS for offset, r in indexed.items() if offset not in used):
        raise ValueError("Unaccounted source instructions outside the switch blocks")
    return RelativeSwitch(start, table, case_offsets, default, dispatch, lea.address - start, jump.address - start, blocks)


def lay_out_relative_switch(source, visits, arcs, *, quality=1.0, precise_max_blocks=DEFAULT_PRECISE_MAX_BLOCKS,
                           table_order_cfg=False):
    """Use the recovered default order, repair the guard and bind every placed table entry."""
    blocks, encodings = [], {}
    for label, rows in source.blocks.items():
        edges = ()
        code = tuple(row.instruction for row in rows)
        encodings.update((row.address, row.encoded) for row in rows)
        if label == 0:
            edges = (Edge(source.default, EdgeKind.TAKEN, arcs.get((0, source.default), 0)),
                     Edge(source.dispatch, EdgeKind.FALLTHROUGH, arcs.get((0, source.dispatch), 0)))
            branch = code[-1]
            code = (*code[:-1], branch._replace(operands=((5, source.default), branch.operands[1])))
        elif label == source.dispatch:
            # The CFG builder sorts and compacts taken pairs before appending edges.
            # Checkpoint 577 supplied the slot order directly to the ordering pass.
            destinations = dict.fromkeys(source.case_offsets) if table_order_cfg else sorted(set(source.case_offsets))
            edges = tuple(Edge(dest, EdgeKind.INDIRECT, arcs.get((label, dest), 0)) for dest in destinations)
        blocks.append(DecodedBlock(label, code, visits.get(label, 0), edges, dynamic_branch=label == source.dispatch))
    labels = tuple(source.blocks)
    fn = DecodedFunction(0, tuple(blocks), labels, visits.get(0, 0), profile_quality=quality)
    fn = place_profiled_blocks(fn, lambda i: InlineInstruction(len(encodings[i.location])), precise_max_blocks=precise_max_blocks)
    fn = fix_guarded_branches(fn)
    address = source.start
    image = emit_split_call_image({address: fn}, [address], {}, lambda i: encodings[i.location],
                                  fragments={address: dict.fromkeys(labels, 0)}, block_symbols={address: {i: i for i in labels}},
                                  block_alignments={})
    positions = {label: image.positions[address, label] for label in labels}
    lea_at = positions[source.dispatch] + sum(len(row.encoded) for row in source.blocks[source.dispatch]
                                             if row.address < address + source.lea)
    lea_field = len(encodings[address + source.lea]) - 4
    case_positions = tuple(positions[dest] for dest in source.case_offsets)
    staged = stage_jump_tables(image.code, [RelativeJumpTable(source.table, case_positions)],
                               instruction_relocations=[RelativeCodeFixup(lea_at, lea_field, 4, JumpTableSymbol(source.table))])
    result = bytearray(staged.data)
    if not apply_runtime_relocations(result, staged.relocations, (), 0, 0):
        raise ValueError("Unresolved relative switch section")
    return fn.layout, positions, staged, bytes(result)


def replay_captures(tool, variants):
    """Replay recorded profiles. The first capture format supplied CFG edges in table order."""
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    registers = {int(index): name for index, name in map(str.split, names)}
    results = []
    for variant in variants:
        data = bytes.fromhex(variant["data_section"])
        base = variant["data_address"]

        def read_data(address, size):
            offset = address - base
            return data[offset:offset + size] if 0 <= offset <= len(data) - size else b""

        source = read_relative_switch(tool, bytes.fromhex(variant["function"]), variant["address"], read_data, registers)
        edge_order = variant.get("cfg_edge_order", "table")
        if edge_order not in ("table", "source-target"):
            raise ValueError(f"Unknown recorded CFG edge order {edge_order}")
        outputs = []
        for profile in variant["profiles"]:
            arcs = {(a, b): count for a, b, count in profile["edges"]}
            layout, _, staged, code = lay_out_relative_switch(
                source, dict(profile["visits"]), arcs, quality=profile["quality"],
                precise_max_blocks=profile.get("tsp_threshold", DEFAULT_PRECISE_MAX_BLOCKS),
                table_order_cfg=edge_order == "table")
            outputs.append(dict(order=list(layout), table_offset=staged.table_offsets[0][1], section=code.hex()))
        results.append(outputs)
    return results


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Replay recorded switch sections and profile counts with upstream LLVM")
    parser.add_argument("capture", type=Path)
    parser.add_argument("--encoder", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(replay_captures(args.encoder, json.loads(args.capture.read_bytes())["variants"])))
