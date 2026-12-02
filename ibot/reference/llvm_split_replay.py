"""Write x86-64 split sections from saved decoded input using an upstream LLVM MC encoder."""

import argparse
import json
from pathlib import Path
import subprocess

from .control_flow import Edge, EdgeKind
from .decoded_function_order import order_decoded_functions
from .decoded_module import DecodedBlock, DecodedFunction
from .decoded_split import plan_decoded_split
from .function_splitting import cold_split_fragments
from .guarded_block_layout import fix_guarded_branches
from .inline_module import DirectTarget
from .inline_traversal import InlineInstruction
from .split_call_image import emit_split_call_image
from .x86_shortening import Instruction, prime_operand_count


TRANSFER_SIZES = {"JCC_1": 2, "JCC_4": 6, "JMP_1": 2, "JMP_4": 5, "CALL64pcrel32": 5}


def encoding_key(row):
    return row.opcode, row.operands[:prime_operand_count(row.operands)]


def encode_fixed_rows(rows, encoder):
    keys = sorted({encoding_key(row) for row in rows if row.opcode not in TRANSFER_SIZES})
    lines = []
    for opcode, operands in keys:
        fields = [opcode, str(len(operands))]
        for kind, value in operands:
            if kind == 1:
                fields.extend(("r", str(value)))
            elif kind == 2:
                signed = (value + (1 << 63)) % (1 << 64) - (1 << 63)
                fields.extend(("i", str(signed)))
            else:
                raise ValueError(f"Unresolved operand on fixed instruction {opcode}")
        lines.append(" ".join(fields))
    result = subprocess.run([str(encoder)], input="\n".join(lines), stdout=subprocess.PIPE, text=True, check=True)
    return dict(zip(keys, map(bytes.fromhex, result.stdout.splitlines()), strict=True))


def read_function(record):
    blocks = []
    for block in record["blocks"]:
        code = tuple(Instruction(op, flags, location, tuple(map(tuple, operands)))
                     for op, flags, location, operands in block["code"])
        edges = tuple(Edge(target, EdgeKind(kind), samples, misses) for target, kind, samples, misses in block["edges"])
        blocks.append(DecodedBlock(block["label"], code, block["count"], edges))
    return DecodedFunction(record["layout"][0], tuple(blocks), tuple(record["layout"]), record["count"],
                           profile_quality=record["quality"])


def replay(inputs, encoder):
    modules = [{f["address"]: read_function(f) for f in case["functions"]} for case in inputs]
    fixed = encode_fixed_rows((row for module in modules for fn in module.values()
                               for b in fn.blocks for row in b.code), encoder)

    def encode(row):
        return fixed[encoding_key(row)]

    def size(row):
        return TRANSFER_SIZES[row.opcode] if row.opcode in TRANSFER_SIZES else len(encode(row))

    results = []
    for case, original in zip(inputs, modules, strict=True):
        graph_input, tags, block_symbols, alignments, plans = {}, {}, {}, {}, []
        for record in case["functions"]:
            address = record["address"]
            source = original[address]
            plan = plan_decoded_split(source, size, splittable=record["movable"])
            fragments = dict(zip(source.layout, plan.fragments, strict=True))
            tags[address] = fragments
            graph_input[address] = source
            if plan.measurements:
                last_trial = fragments
                if len(plan.measurements) == 2 and not plan.retained:
                    counts = {b.label: b.count for b in source.blocks}
                    proposal = cold_split_fragments([counts[b] for b in source.layout],
                                                    [b in record["movable"] for b in source.layout],
                                                    (0,) * len(source.layout))
                    last_trial = dict(zip(source.layout, proposal, strict=True))
                # The splitter rolls back the fragment table immediately. The
                # branch instructions it just measured survive until FixupBranches.
                graph_input[address] = fix_guarded_branches(source, fragments=last_trial)
            block_symbols[address] = {label: label for label in source.layout}
            alignments.update(((address, label), (boundary, limit)) for label, boundary, limit in record["alignments"])
            plans.append(dict(retained=plan.retained, fragments=plan.fragments,
                              measured=[(m.hot, m.cold, m.ranges) for m in plan.measurements]))
        targets = {symbol: DirectTarget(owner, ordinal) for symbol, owner, ordinal in case["calls"]}
        order = order_decoded_functions(graph_input, targets, lambda row: InlineInstruction(size(row)), block_fragments=tags)
        functions = {a: fix_guarded_branches(f, fragments=tags[a]) for a, f in graph_input.items()}
        image = emit_split_call_image(functions, order.emission.emitted, targets, encode, fragments=tags,
                                      block_symbols=block_symbols, block_alignments=alignments,
                                      secondary_entries=dict(case["secondary_entries"]))
        results.append(dict(plans=plans, order=order.emission.emitted, node_sizes=[n.size for n in order.graph.nodes],
                            unrelocated=image.unrelocated.hex(), code=image.code.hex(), relocations=image.relocations,
                            extents=[(*key, *span) for key, span in image.extents.items()]))
    return dict(fixed_encodings=len(fixed), opcodes=sorted({name for name, _ in fixed}), results=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--encoder", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    inputs = json.loads(args.receipt.read_bytes())["inputs"]
    args.out.write_text(json.dumps(replay(inputs, args.encoder), indent=2) + "\n")
