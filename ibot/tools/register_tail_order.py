"""Observe Intel's inliner traversal and HFSort placement for a profiled register tail."""

import struct

from unicorn import x86_const as x

from .audit_intel_function_order_pipeline import NORMALIZED
from .audit_intel_hfsort_graph import ADD_ARC, HFSortGraphProbe
from .audit_package_mono_compiler_intake import FRAME, binary_functions
from .audit_package_mono_function_order import pass_site
from .audit_package_mono_optimization_passes import INVALID_RANK


def observe_inline_order(machine):
    context, = machine.get(FRAME + 0x820, 'Q')
    owners = {fn: rva for rva, fn in binary_functions(machine, context).items()}
    build, built, visit = 0x3678A5, 0x3678AA, 0x367E12
    evidence = dict(nodes=[], edges=[], visits=[])
    graph = None

    def observe(vm, pc, size, site):
        nonlocal graph
        if site == build:
            graph = vm.reg_read(x.UC_X86_REG_RCX)
        elif site == built:
            nodes = evidence['nodes']
            ids = HFSortGraphProbe.rows(machine, graph + 0x98, 8)
            nodes.extend(owners[machine.get(row, 'Q')[0]] for row in ids)
            for caller, row in zip(nodes, HFSortGraphProbe.rows(machine, graph, 0x40), strict=True):
                for item in HFSortGraphProbe.rows(machine, row + 0x28, 8):
                    evidence['edges'].append((caller, nodes[machine.get(item, 'Q')[0]]))
        else:
            evidence['visits'].append(owners[vm.reg_read(x.UC_X86_REG_RDX)])

    machine.watch((build, built, visit), observe)
    return evidence


def observe_profiled_register_tail(machine):
    start, end = pass_site()
    context, = machine.get(FRAME + 0x820, 'Q')
    functions = binary_functions(machine, context)
    owners = {fn: rva for rva, fn in functions.items()}
    evidence, calls = {}, []
    state = None

    def ranks():
        result = {}
        for rva, fn in functions.items():
            rank, = machine.get(fn + 0x290, 'I')
            result[rva] = None if rank == INVALID_RANK else rank
        return result

    def observe(vm, pc, size, site):
        nonlocal state
        reg = vm.reg_read
        if site == start:
            assert reg(x.UC_X86_REG_R8) == context
            state = reg(x.UC_X86_REG_RCX)
            evidence['before'] = ranks()
        elif state is None:
            return
        elif site == ADD_ARC:
            bits = reg(x.UC_X86_REG_XMM3) & 0xffffffffffffffff
            weight, = struct.unpack('<d', struct.pack('<Q', bits))
            offset, = machine.get(reg(x.UC_X86_REG_RSP) + 0x28, 'd')
            calls.append((reg(x.UC_X86_REG_RDX), reg(x.UC_X86_REG_R8), weight, offset))
        elif site == NORMALIZED:
            entries = HFSortGraphProbe.rows(machine, state + 0x10 + 0x98, 8)
            evidence['nodes'] = [owners[machine.get(row, 'Q')[0]] for row in entries]
        else:
            nodes = evidence['nodes']
            evidence['calls'] = [dict(caller=nodes[a], callee=nodes[b], samples=n, offset=pos)
                                 for a, b, n, pos in calls]
            evidence['after'] = ranks()
            state = None

    machine.watch((start, end, ADD_ARC, NORMALIZED), observe)
    return evidence
