"""Compare the first unresolved register jump with a neighboring POP epilogue."""

import argparse
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import U64_MAX
from . import audit_intel_zlib_compilation as z
from .audit_intel_register_tail import NAME, compile_fixture, measure_profile, normalized_targets, workload
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .llvm19_mc import build_encoder
from .pe_profile_intake import build


def compare(image, module, raw, text, exports, decoded, wire, tool, loaded, *, restore_first):
    source = build(module, text, decoded, wire, tool, loaded)
    machine, native, _ = z.initialize_compiler(image, module, raw, text, wire, decoded, loaded, filename=NAME)
    assert source.evidence['selected'] == native['filters']['frequency_retained']
    compare_entry(source, InlineGraph(machine, image), module, loaded)

    owner = exports['dispatch']
    extent = dict(exception_function_extents(module, text))[owner]
    function = source.functions[owner]
    entry, first, second = function.blocks
    assert not function.translatable and function.count == entry.count == 96
    assert first.count == second.count == U64_MAX
    jumps = []
    for i, block in enumerate((first, second)):
        assert block.dynamic_branch and not block.successors
        jump = block.code[-1]
        restored = any(row.opcode == 'POP64r' for row in block.code)
        tail = i == 0 and restore_first
        assert restored == (i == int(not restore_first))
        assert owner <= jump.location < extent
        assert jump.opcode == ('JMP32r' if tail else 'JMP64r') and annotation_value(jump, 4) == (1 if tail else None)
        targets = normalized_targets(source, jump, loaded)
        assert targets == [(exports['low'], 'source', 10, 0), (exports['high'], 'function', 38, 0)]
        jumps.append(dict(block_rva=block.label, jump_rva=jump.location, opcode=jump.opcode, pop=restored,
                          tail_call=tail, block_count=None, target_profile=targets))
    return dict(dispatch_rva=owner, dispatch_end=extent, entry_count=entry.count,
                complete_cfg=function.translatable, ordered_indirect_jumps=jumps)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    cases = []
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        inputs = workload(guarded=False, cold=False, framed=False, call_adjust=False)
        for restore_first in (False, True):
            module, raw, text, exports = compile_fixture(directory, cc, guarded=False, framed=False,
                                                         call_adjust=False, restore_first=restore_first)
            decoded = z.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
            wire, _, profile = measure_profile(raw, module, exports, inputs)
            runs = []
            for loaded in z.BASES:
                runs.append(compare(image, module, raw, text, exports, decoded, wire, tool, loaded,
                                    restore_first=restore_first))
                gc.collect()
            assert runs[0] == runs[1]
            cases.append(dict(restore_first=restore_first, module_sha256=z.sha(raw), profile_sha256=z.sha(wire),
                              **profile, **runs[0]))
    compiler = subprocess.check_output([cc, '--version'], text=True).splitlines()[0]
    return dict(dll_sha256=z.REFERENCE_SHA256, compiler=compiler, llvm_version=llvm, load_addresses=z.BASES,
                cases=cases, scope='Source execution supplies the profile. The graph comparison ends at the default dispatcher entry.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
