"""Predict the original vectorizer's call-output decisions directly from linked numerical PE code."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RDX

from ibot.reference.vector_exit_values import ExitPhi
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_uses import register_use_graph
from ibot.reference.vector_lift_values import function_value, resolved_call
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import GateResults, KERNEL_SOURCE, SOURCE, link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_call_snapshots import LinkedComparison, predict_function
from .audit_intel_vectorizer_loop_filter import FILTER
from .audit_intel_vectorizer_terminal_consumers import GATE_CALLS, pointer_set
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


class ConsumerProbe(GateResults):
    def prepare(self, *args):
        self.function, blocks, head = super().prepare(*args)
        return self.function, blocks, head


class GateComparison:
    def __init__(self, p, caller, helper, graph):
        self.p, self.graph = p, graph
        self.lifts = LinkedComparison(p, caller, helper)
        self.ids, self.observations = {}, []
        self.pending = None
        self.models = {model.rva: model for model in (caller, helper)}
        for pc in (FILTER, *GATE_CALLS, *(site + 5 for site in GATE_CALLS)):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def index_native_values(self):
        p = self.p
        for function, state in self.lifts.functions.items():
            for node, producer in state.ids.items():
                key = function_value(function, producer)
                assert self.ids.setdefault(node, key) == key
            native = p.read_vector(state.abstract + 0xB8)
            for node, producer in zip(native, state.model.outputs, strict=True):
                key = function_value(function, producer)
                assert self.ids.setdefault(node, key) == key
            # The native walker skips detached snapshots. A decoded read has an attached
            # instruction as its user. Block and function-exit merges forward their users.
            for block in p.read_tree(p.get(state.abstract, "Q")[0]).values():
                for snap in p.read_tree(p.get(block + 0x78, "Q")[0]).values():
                    assert p.get(snap + 0x28, "Q") == (0,) and p.get(snap + 0x60, "B") == (0,)
        for node, key in self.ids.items():
            if key in self.graph.values:
                row = self.graph.values[key]
                assert bool(p.get(node + 0x28, "Q")[0]) == row.attached
                assert bool(p.get(node + 0x60, "B")[0]) == row.forwarding
                assert bool(p.get(node + 0x188, "B")[0]) == row.ignored_use

    def observe(self, machine, pc, size, data):
        if pc == FILTER:
            self.index_native_values()
            return
        if pc in GATE_CALLS:
            assert self.pending is None
            origin = self.ids[machine.reg_read(UC_X86_REG_R8)]
            output = machine.reg_read(UC_X86_REG_RDX)
            previous = pointer_set(self.p, output)
            self.pending = GATE_CALLS[pc], origin, output, previous
            return
        kind, origin, output, previous = self.pending
        expected = terminal_consumers(origin, self.graph.values)
        actual = {self.ids[n] for n in pointer_set(self.p, output)}
        assert actual == expected | {self.ids[n] for n in previous}, (kind, origin, expected, actual)
        self.observations.append((kind, origin, expected))
        self.pending = None

    def location(self, key):
        model, value = self.models[key.function], key.source
        if isinstance(value, ExitPhi):
            return dict(function=key.function, kind="exit_merge", register=value.register)
        if value.kind == "instruction":
            row = model.rows[value.block][value.index]
            return dict(function=key.function, block=value.block, ordinal=value.index, rva=row.location, opcode=row.opcode)
        return dict(function=key.function, kind=value.kind, block=value.block, register=value.index)

    def witnesses(self):
        counts = Counter(self.observations)
        result = []
        for (kind, origin, users), visits in counts.items():
            consumers = sorted((self.location(u) for u in users), key=lambda x: (x["function"], x["rva"]))
            result.append(dict(check=kind, producer=self.location(origin), consumers=consumers, visits=visits))
        return result


def variant_sources(directory, helper_write, helper_read, caller_read):
    source, kernel = SOURCE.read_text(), KERNEL_SOURCE.read_text()
    if caller_read == "between_calls":
        marker = "    call twice\n"
        assert source.count(marker) == 3
        source = source.replace(marker, marker + "    movl %eax, %r10d\n", 1)
    elif caller_read == "inside_rax":
        marker = "    call twice\n" * 3
        assert source.count(marker) == 1
        source = source.replace(marker, marker + "    movq %rax, %r10\n")
    elif caller_read:
        marker = "    addq $40, %rsp\n"
        reads = {"outside_xmm0": "    vmovaps %xmm0, %xmm2\n",
                 "overwrite_xmm0": "    vmovaps %xmm6, %xmm0\n    vmovaps %xmm0, %xmm2\n",
                 "outside_rax": "    movq %rax, %r10\n"}
        assert source.count(marker) == 1
        source = source.replace(marker, reads[caller_read] + marker)
    if helper_write:
        marker = "    return value + value;"
        assert kernel.count(marker) == 1
        instructions = f"movl $7, %%{helper_write}"
        if helper_read:
            instructions += f"\\n\\ttestl %%{helper_write}, %%{helper_write}"
        clobber = {"eax": "rax", "r10d": "r10"}[helper_write]
        statement = f'    __asm__ volatile ("{instructions}" ::: "{clobber}", "cc");\n'
        kernel = kernel.replace(marker, statement + marker)
    asm, c = directory / SOURCE.name, directory / KERNEL_SOURCE.name
    asm.write_text(source)
    c.write_text(kernel)
    return asm, c


def model_pair(tool, decoder, cs, tables, image, rvas, sizes, *, caller_symbol="indexed_base"):
    def decode(symbol):
        return decode_graph(tool, decoder, cs, image, rvas[symbol], sizes[symbol])
    helper_pe, caller_pe = decode("twice"), decode(caller_symbol)
    return helper_pe, caller_pe, *linked_models(tables, helper_pe, caller_pe, rvas["twice"], rvas[caller_symbol])


def linked_models(tables, helper_pe, caller_pe, helper_rva, caller_rva):
    helper = predict_function(helper_pe, helper_rva, tables, {})
    effect = resolved_call(helper.rva, helper.outputs, helper.first[0].entry)
    caller = predict_function(caller_pe, caller_rva, tables, {helper.rva: effect})
    graph = register_use_graph({f.rva: (f.settled, f.outputs) for f in (helper, caller)})
    return helper, caller, graph


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    decoder, tables = NativeX86Decoder(vendor), llvm_lift_tables(tool)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    variations = (
        ("original", "", False, ""), ("outside_xmm0", "", False, "outside_xmm0"),
        ("overwrite_before_outside_read", "", False, "overwrite_xmm0"),
        ("unused_rax", "eax", False, ""), ("rax_between_calls", "eax", False, "between_calls"),
        ("rax_after_third_call", "eax", False, "inside_rax"), ("rax_after_loop", "eax", False, "outside_rax"),
        ("rax_read_by_helper", "eax", True, ""), ("nonreturn_read_by_helper", "r10d", True, ""),
    )
    cases, totals = {}, Counter()
    for name, write, read, placement in variations:
        work = directory / name
        work.mkdir()
        asm, kernel = variant_sources(work, write, read, placement)
        raw, image, rvas, sizes = link(work, source=asm, kernel_source=kernel, modes=("indexed_base",))
        helper_pe, caller_pe, helper, caller, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
        effect = resolved_call(helper.rva, helper.outputs, helper.first[0].entry)
        head, = (b for b, parents in enumerate(caller.parents) if b in parents)
        calls = tuple(row.direct_target() for row in caller_pe.blocks[head] if row.instruction.opcode == "CALL64pcrel32")
        predicted = graph.call_outputs(calls, caller=caller.rva, loop_blocks={head})
        p = ConsumerProbe(vendor)
        comparison = GateComparison(p, caller, helper, graph)
        record = p.inspect(caller_pe, helper_pe, rvas)
        comparison.lifts.finish()
        assert comparison.pending is None and len(calls) == 3 and record["selected"]
        assert p.results[:2] == [("memory_bases", 1), ("counter_uses", 1)]
        assert p.results[2] == ("loop_outputs", int(predicted.admitted))
        assert tuple(p.used_outputs) == predicted.counts
        assert record["filter_exit"] == ("surviving_loops" if predicted.admitted else "no_remaining_loops")
        observed = comparison.witnesses()
        call_queries = sum(r["visits"] for r in observed if r["check"] == "call_result")
        total_queries = len(comparison.observations)
        totals.update(images=1, call_sites=len(calls), admitted=int(predicted.admitted), rejected=int(not predicted.admitted),
                      call_result_queries=call_queries, ordinary_loop_queries=total_queries - call_queries,
                      terminal_memberships=sum(len(r["consumers"]) * r["visits"] for r in observed))
        cases[name] = dict(image_sha256=digest(raw), helper_rva=helper.rva, caller_rva=caller.rva,
                           helper_sha256=digest(image.get_data(helper.rva, sizes["twice"])),
                           helper_exports=[p.names[r] for r in effect.outputs], gate_returns=p.results,
                           counts=predicted.counts, filter_exit=record["filter_exit"], consumers=observed)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
