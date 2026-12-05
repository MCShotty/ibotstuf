"""Apply the recovered read-loop vectorizer to a decoded PE graph."""

from dataclasses import replace
from functools import cache, partial

from ibot.reference.guarded_block_layout import JCC, JMP, SYMBOL
from ibot.reference.rip_relative import rip_displacement_operand
from ibot.reference.vector_callee_selection import CALL, MAY_LOAD, MAY_STORE, screen_callee
from ibot.reference.vector_carried_values import defined_in_loop
from ibot.reference.vector_counter_uses import exit_comparisons
from ibot.reference.vector_induction import InductionFunction, definition_leaves
from ibot.reference.vector_lift_uses import register_use_graph
from ibot.reference.vector_lift_values import Value, function_value, resolved_call, unresolved_call
from ibot.reference.vector_loop_filter import filter_selected_loop
from ibot.reference.vector_opcodes import admits_packed_opcode
from ibot.reference.vector_read_allocation import ReadCallee, allocate_float_read
from ibot.reference.vector_read_loop import assign_float_read, plan_float_read, plan_read_stack_alignment, read_loop_invariants
from ibot.reference.vectorization import CandidateInstruction, select_loop_candidates
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_vector_call_snapshots import predict_rows
from .decoded_dispatch_inputs import SourceBlock
from .llvm19_mc import instruction_flags, memory_operand_indices, register_parents


def relabel(function, labels):
    def remap(row):
        operands = tuple((kind, labels.get(value, value) if kind == SYMBOL else value) for kind, value in row.operands)
        return row._replace(operands=operands)

    blocks = tuple(replace(block, label=labels[block.label], code=tuple(map(remap, block.code)),
                           successors=tuple(replace(edge, target=labels[edge.target]) for edge in block.successors))
                   for block in function.blocks)
    return replace(function, entry=labels[function.entry], blocks=blocks, layout=tuple(labels[b] for b in function.layout),
                   anchors=frozenset(labels[b] for b in function.anchors))


def decoded_loops(function):
    order = tuple(block.label for block in function.blocks)
    index = {b: i for i, b in enumerate(order)}
    edges = tuple(tuple(index[e.target] for e in block.successors) for block in function.blocks)
    parents = [[] for _ in order]
    for block, successors in enumerate(edges):
        for child in successors:
            parents[child].append(block)
    rows = tuple(tuple(row._replace(operands=row.operands[:prime_operand_count(row.operands)]) for row in block.code)
                 for block in function.blocks)
    return index, rows, edges, tuple(map(tuple, parents))


def memory_uses(model, flags, memory, roots):
    bases, indices, stores, branches = {}, {}, set(), set()
    for b, decoded in model.decoded.items():
        for i, operands in decoded:
            row = model.rows[b][i]
            if row.opcode in JCC or row.opcode in JMP:
                branches.add((b, i))
            start = memory.get(row.opcode, -1)
            descriptor = flags[row.opcode]
            if start < 0 or not descriptor & (MAY_LOAD | MAY_STORE):
                continue
            if descriptor & MAY_STORE:
                stores.add((b, i))
            user = function_value(model.rva, Value("instruction", b, i))
            values = dict(zip(operands.reads, model.settled[b].reads[i], strict=True))
            for offset, uses in ((0, bases), (2, indices)):
                kind, reg = row.operands[start + offset]
                if kind == 1 and reg:
                    uses[user] = function_value(model.rva, values[roots[reg]])
    return bases, indices, stores, branches


def apply_read_vectorizer(functions, headers, symbols, opcodes, tool, target, *, align_stack=True, selection_only=False):
    """Lower selected unit-stride reads with the original PE dispatch settings.

    Selection-only callers receive filter verdicts and store opcode membership
    for surviving candidates. Instruction emission requires the lowering path.
    """
    if not functions:
        return {}, []
    flags = instruction_flags(tool)
    memory = memory_operand_indices(tool)
    names, _ = register_parents(tool)
    registers = {name: index for index, name in enumerate(names) if name}
    tables = target.roots, target.descriptors
    graph = dict(functions)
    labels = max(headers, default=0) + 1
    decisions = []

    def target_rva(row):
        if row.opcode == "CALL64pcrel32" and row.operands[0][0] == SYMBOL:
            resolved = symbols.get(row.operands[0][1])
            if resolved is not None and resolved.entry_ordinal == 0:
                return resolved.function
        return None

    @cache
    def callee(rva):
        if rva not in functions or not functions[rva].has_optimizable_cfg:
            return None
        fn = functions[rva]
        index, rows, edges, parents = decoded_loops(fn)
        rip_targets = {row.location: row.operands[slot][1] for block in rows for row in block
                       if (slot := rip_displacement_operand(row.operands)) is not None}
        # The screening worker also consults tail-call annotations on the original rows.
        screening_rows = tuple(tuple(b.code) for b in fn.blocks)
        screen = screen_callee(screening_rows, edges, parents, flags, rip_targets,
                              alternate_entries=tuple(index[b] for b in fn.anchors))
        if not screen.admitted:
            return None
        return predict_rows(rva, edges, parents, rows, tables, {})

    for rva, fn in functions.items():
        if not fn.has_optimizable_cfg:
            continue
        index, rows, edges, parents = decoded_loops(fn)
        if not any(i in incoming for i, incoming in enumerate(parents)):
            continue
        direct = {(b, i): dst for b, body in enumerate(rows) for i, row in enumerate(body)
                  if (dst := target_rva(row)) is not None}
        called = {r: result for r in set(direct.values()) if (result := callee(r)) is not None}
        bodies = [[CandidateInstruction(opcodes[row.opcode], bool(flags[row.opcode] & CALL), direct.get((b, i)))
                   for i, row in enumerate(body)] for b, body in enumerate(rows)]
        selection = select_loop_candidates(bodies, parents, range(len(rows)), called, called)
        if not selection.blocks:
            continue
        if fn.anchors or fn.entry != fn.blocks[0].label:
            raise NotImplementedError("Read-loop vectorization with alternate entries")
        calls = {(b, i): resolved_call(dst, called[dst].outputs, called[dst].first[0].entry)
                 if (dst := direct.get((b, i))) in called else unresolved_call(b, i)
                 for b, body in enumerate(bodies) for i, row in enumerate(body) if row.is_call}
        model = predict_rows(rva, edges, parents, rows, tables, calls)
        lifted = {**called, rva: model}
        use_graph = register_use_graph({r: (m.settled, m.outputs) for r, m in lifted.items()})
        access = {r: memory_uses(m, flags, memory, target.roots) for r, m in lifted.items()}
        induction = {r: InductionFunction(m.settled, m.rows, access[r][2]) for r, m in lifted.items()}
        bases, indices, stores, branches = access[rva]
        source = relabel(fn, index)
        updated = source
        rewrites = []
        for head in selection.blocks:
            members = (head,)
            valid = all(not defined_in_loop(v, rva, members) for user, base in bases.items()
                        if user.source.block == head for v in definition_leaves(base, induction))
            compares = exit_comparisons(rva, members, edges, induction[rva], branches, opcodes)
            filters = filter_selected_loop(rva, members, induction, use_graph, invariant_bases=valid, opcode_ids=opcodes,
                                           indices=indices, comparisons=compares, bodies=model.decoded,
                                           calls={site: dst for site, dst in direct.items() if dst in called})
            record = dict(function=rva, header=fn.blocks[head].label, filters=filters.returns)
            decisions.append(record)
            if selection_only:
                record['survives'] = filters.survives
                if filters.survives:
                    record['store_membership'] = [
                        (row.location, row.opcode, admits_packed_opcode(row.opcode))
                        for i, row in enumerate(rows[head]) if (head, i) in stores
                    ]
                continue
            record['widened'] = False
            if not filters.survives:
                continue
            entry = tuple(p for p in parents[head] if p != head)
            if len(entry) != 1:
                raise NotImplementedError(f"Read loop at {record['header']:#x} needs a single preheader")
            invariants = read_loop_invariants(head, model.settled[head].entry, model.decoded, registers, target.roots)
            plan = partial(plan_float_read, preheader=entry[0], header=head, registers=registers, invariant_sources=invariants,
                           replay_original_round_source=True, replay_original_float_to_int=True)
            try:
                original_plan = plan(source)
            except ValueError as error:
                raise NotImplementedError(f"Read loop at {record['header']:#x}: {error}") from error
            analysis = allocate_float_read(original_plan, target, rva, model.settled, dict(enumerate(parents)), calls,
                                           {r: ReadCallee(m.settled, m.outputs, m.decoded) for r, m in called.items()})
            allocation = analysis.allocation
            stack_alignment = None
            if align_stack:
                # The initialized frame builder keeps the allocator's order among equally wide saves.
                ordered = tuple(sorted(allocation.saved, key=target.widths.__getitem__, reverse=True))
                allocation = replace(allocation, saved=ordered)
                stack_alignment = plan_read_stack_alignment(target.candidates[0], allocation.saved, target.widths)
            stage_plan = original_plan if updated is source else plan(updated)
            updated = assign_float_read(stage_plan, registers, allocation, replay_original_saves=True,
                                         repair_branches=False, stack_alignment=stack_alignment, low32=target.low32)
            record.update(widened=True, saves=allocation.saved, stack_scratch=stack_alignment.scratch if stack_alignment else None)
            rewrites.append((head, tuple(b.label for b in updated.blocks[-6:])))
        if rewrites:
            bound = {i: block.label for i, block in enumerate(fn.blocks)}
            for head, generated in rewrites:
                fragment = headers[fn.blocks[head].label].fragment
                for ordinal in generated:
                    bound[ordinal] = labels
                    headers[labels] = SourceBlock(fragment=fragment)
                    labels += 1
            graph[rva] = relabel(updated, bound)
    return graph, decisions
