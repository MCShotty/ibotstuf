"""Compare profile-directed block placement and every original ExtTSP input on the shipped Mono program."""

import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn import x86_const as x

from ibot.reference.block_order import ExtTSPInputs
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_block_layout import block_order_method
from ibot.reference.decoded_module import DecodedFunction, DecodedBlock
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, SOLVE
from .audit_intel_layout_modes import BLOCK_MODE, DEFAULT_BLOCK_MODE, SMALL_THRESHOLD
from .audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector, measure, replay_compiler
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import FRAME, ModuleCompiler
from .llvm19_mc import build_encoder
from .mono_block_order import capture_source, predict, scope_hash


PREDICATE = 0x330750
MINIMUM_COUNT = 0x2217450


def filter_controls(image):
    sites = json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites']
    table, = (site['vtable_rva'] for site in sites.values() if site['name'] == 'ReorderBasicBlocks')
    method, = struct.unpack('<Q', image.get_data(table, 8))
    assert method == image.OPTIONAL_HEADER.ImageBase + PREDICATE
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    function, stack, stop = 0x40000000, 0x40001000, 0x40002000
    for page in (PREDICATE & -4096, MINIMUM_COUNT & -4096, function, stack, stop):
        machine.mem_map(page, 4096)
    machine.mem_write(PREDICATE, image.get_data(PREDICATE, 0x3a))
    machine.mem_write(stack, struct.pack('<Q', stop))
    machine.reg_write(x.UC_X86_REG_RDX, function)
    totals = Counter()
    for hits, floor, translatable, state, excluded in product(
            (0, 1, 4, 0x100000000, UNKNOWN_COUNT), (0, 1, 4, 0xffffffff), (0, 1), (1, 2, 3), (0, 1)):
        machine.mem_write(function+0x1a8, struct.pack('<Q', hits))
        machine.mem_write(function+0xf8, bytes((translatable, excluded)))
        machine.mem_write(function+0x2b, bytes((state,)))
        machine.mem_write(MINIMUM_COUNT, struct.pack('<I', floor))
        machine.reg_write(x.UC_X86_REG_RSP, stack)
        machine.emu_start(PREDICATE, stop)
        assert machine.reg_read(x.UC_X86_REG_RIP) == stop
        admitted = bool(machine.reg_read(x.UC_X86_REG_RAX) & 255)
        expected_gate = bool((0 if hits == UNKNOWN_COUNT else hits) >= floor and translatable and state == 2 and not excluded)
        assert admitted == expected_gate
        function_record = DecodedFunction(0, (DecodedBlock(0, (), hits),), (0,), hits,
                                          translatable=bool(translatable), state=state, excluded=bool(excluded))
        assert (block_order_method(function_record, minimum_count=floor) is not None) == (admitted and hits != UNKNOWN_COUNT)
        totals.update(cases=1, admitted_to_worker=admitted)
    return dict(totals)


def native_order(p, functions, site, end):
    owners = {fn: rva for rva, fn in functions.items()}
    indices = {r: {b: i for i, b in enumerate(block_vector(p, f+0x410))} for r, f in functions.items()}
    strategies, inputs = {}, {}
    current = None

    def observe(vm, pc, size, location):
        nonlocal current
        if location in (SOLVE, EXT_TSP):
            current = owners[vm.reg_read(x.UC_X86_REG_RDX)]
            assert current not in strategies
            strategies[current] = 'precise' if location == SOLVE else 'extended'
        else:
            assert location == EXT_SOLVER and strategies[current] == 'extended' and current not in inputs
            vectors = []
            for register, width in ((x.UC_X86_REG_RDX, 1), (x.UC_X86_REG_R8, 1), (x.UC_X86_REG_R9, 3)):
                ptr, count = p.get(vm.reg_read(register), '2Q')
                data = p.vm.mem_read(ptr, 8*width*count) if count else b''
                vectors.append(tuple(struct.iter_unpack('<'+'Q'*width, data)))
            sizes, counts, edges = vectors
            inputs[current] = ExtTSPInputs(tuple(v for v, in sizes), tuple(v for v, in counts), edges)

    hooks = p.watch((SOLVE, EXT_TSP, EXT_SOLVER), observe)
    p.vm.ctl_flush_tb()
    p.run(site, end)
    for hook in hooks:
        p.vm.hook_del(hook)
    layouts = {r: tuple(indices[r][b] for b in block_vector(p, f+0x410)) for r, f in functions.items()}
    return strategies, layouts, inputs


def compared(source, predicted, observed, floor, cutoff):
    methods, orders, vectors, stats = predicted
    assert (methods, orders, vectors) == observed
    stats = dict(stats)
    stats['routes'] = dict(sorted(Counter(methods.values()).items()))
    stats['single_block_precise_calls'] = sum(len(orders[r]) == 1 and method == 'precise' for r, method in methods.items())
    stats['skipped'] = [r for r in sorted(orders) if r not in methods]
    stats['extended_nodes'] = sum(len(v.sizes) for v in vectors.values())
    stats['extended_edges'] = sum(len(v.jumps) for v in vectors.values())
    stats['minimum_execution_count'] = floor
    stats['precise_block_limit'] = cutoff
    stats['input_sha256'] = scope_hash(source)
    stats['solver_inputs_sha256'] = scope_hash(sorted(vectors.items()))
    stats['all_orders_sha256'] = scope_hash(sorted(orders.items()))
    stats['largest_functions'] = [
        dict(rva=r, blocks=len(order), moved=sum(i != node for i, node in enumerate(order)), method=methods.get(r))
        for r, order in sorted(orders.items(), key=lambda item: (-len(item[1]), item[0]))[:5]]
    return stats


def placed(image, module, raw, section, profile, decoded, previous, loaded, encoder):
    p = ModuleCompiler(image, module, raw, loaded)
    replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    table = json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(k) for k, row in table.items() if row['name'] == 'ReorderBasicBlocks')
    p.run(DISPATCH_START, site)
    context, = p.get(FRAME+0x820, 'Q')
    functions = binary_functions(p, context)
    assert p.get(p.base + BLOCK_MODE, 'B') == (DEFAULT_BLOCK_MODE,)
    floor, = p.get(p.base + MINIMUM_COUNT, 'I')
    cutoff, = p.get(p.base + SMALL_THRESHOLD, 'I')
    source = capture_source(p, image, functions)
    predicted = predict(source, encoder, floor, cutoff)
    observed = native_order(p, functions, site, table[str(site)]['return_rva'])
    return compared(source, predicted, observed, floor, cutoff)


def receipt(prior, runs, version, controls):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1] and version == '19.1.7'
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version,
                filter_controls=controls, result=runs[0],
                scope=['The original compiler supplies the decoded instructions, physical blocks, CFG edges, '
                       'execution counts and function flags before the default basic-block ordering pass.',
                       'The portable solvers use sizes measured by upstream LLVM. Every native strategy choice, '
                       'ExtTSP size, count and edge, and every output permutation is compared.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        image, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *a: placed(*a, encoder))
    args.out.write_text(json.dumps(receipt(prior, runs, version, filter_controls(image)), indent=2)+'\n')


if __name__ == '__main__':
    main()
