"""Compare register-value recovery and every propagation sweep with Intel's vectorizer."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.vector_lift_operands import llvm_lift_tables
from .audit_intel_vector_lift_values import ValueProbe, audit as compare_compiled, compare_graph
from .llvm19_mc import build_encoder


def deferred_controls(p, tables):
    cases = {}
    for other_definition in (False, True):
        for overwrite in (False, True):
            for reverse in (False, True):
                edges = ((1, 2) if reverse else (2, 1), (3,), (3,), (4,), ())
                incoming = ((), (0,), (0,), (1, 2), (3,))
                def diamond(_):
                    left = (p.row("MOV32rr", 10, "EBX", "EDX"),) if other_definition else ()
                    right = (p.row("MOV64rr", 20, "RAX", "RCX"), p.row("MOV64rr", 24, "RBX", "RDX"))
                    join = (p.row("MOV64rr", 30, "R11", "RAX"),)
                    if overwrite:
                        join += (p.row("MOV64rr", 34, "RBX", "RCX"),)
                    return ((), left, right, join, (p.row("ADD64rr", 40, "R10", "RAX", "RBX"),))
                key = f"diamond_both_{int(other_definition)}_overwrite_{int(overwrite)}_reverse_{int(reverse)}"
                cases[key] = compare_graph(p, tables, edges, incoming, diamond, recover=True)
    for defined in (False, True):
        for parents in ((0, 1), (1, 0)):
            def loop(_):
                entry = (p.row("MOV64rr", 10, "RAX", "RCX"),) if defined else ()
                return (entry, (p.row("ADD64rr", 20, "RAX", "RAX", "RDX"),), (p.row("MOV64rr", 30, "R9", "RAX"),))
            key = f"self_defined_{int(defined)}_parent_{parents[0]}"
            cases[key] = compare_graph(p, tables, ((1,), (2, 1), ()), ((), parents, (1,)), loop, recover=True)
    return cases


def audit(dll, directory, tool):
    result = compare_compiled(dll, directory, tool, recover=True)
    p = ValueProbe(pefile.PE(str(dll), fast_load=True))
    result["deferred_controls"] = deferred_controls(p, llvm_lift_tables(tool))
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
