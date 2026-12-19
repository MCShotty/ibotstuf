"""Follow nested tail calls through Intel's inliner, frequency filter and linked execution."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.inline_module import InlineOptions
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_inline_policy_pe import CHECK_INPUTS, InstructionPaths, compare_policy, compile_numerical_dll, hardware_paths
from .audit_intel_register_tail import measure_profile
from .llvm19_mc import build_encoder
from .pe_profile_intake import build


FILENAME = 'inline-cascade.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'inline_cascade.S'
EVEN_COUNTS = (0, 20, 21, 64, 96)
POLICIES = {'stock': InlineOptions(), 'cascade_disabled': InlineOptions(cascade=False)}
BALANCED_OPTIONS = {'reversed': InlineOptions(top_down=True),
                    'reversed_cascade_disabled': InlineOptions(top_down=True, cascade=False), 'inlining_disabled': None}


def expected(n):
    if n & 1:
        leaf = (3 * (n + 3) + 11) ^ 0x2468ace0
    else:
        leaf = (5 * (n + 2) + 5) ^ 0x13579bdf
    return (leaf + 7) & 0xffffffff


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    profiles = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        module, raw, section, exports = compile_numerical_dll(directory, cc, FILENAME, FIXTURE, 'cascade_')
        assert set(exports) == {'driver', 'choose', 'odd', 'even'}
        failures = []
        code = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
        decoded = compiler.independent_decode(code, section.VirtualAddress, failures=failures)
        for even in EVEN_COUNTS:
            inputs = [2*i + int(i >= even) for i in range(128)]
            wire, guest, measured = measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in inputs],
                                                   filename=FILENAME, trace_factory=InstructionPaths)
            hardware, reached = hardware_paths(directory, module.get_memory_mapped_image(), exports['driver'], inputs, expected)
            hardware.compare(guest)
            visits = {name: reached[rva] for name, rva in exports.items()}
            assert visits == dict(driver=128, choose=128, even=even, odd=128-even)
            cases = {}
            policies = POLICIES | (BALANCED_OPTIONS if even == 64 else {})
            for loaded in compiler.BASES:
                source = build(module, section, decoded, wire, tool, loaded, decoder_failures=failures)
                assert set(source.functions) == {r for name, r in exports.items() if name != 'even' or even > 20}
                for name, config in policies.items():
                    observed = compare_policy(directory, vendor, module, raw, section, exports, wire, decoded,
                                              failures, loaded, source, tool, config, filename=FILENAME,
                                              expected_result=expected, report_untranslated=True)
                    assert cases.setdefault(name, observed) == observed, (even, name, loaded)
                    gc.collect()
            stock, off = cases['stock'], cases['cascade_disabled']
            assert stock['candidate_input'] == (4 if even else 3)
            leaves = [name for name in ('even', 'odd') if visits[name] > 20]
            leaves.sort(key=visits.__getitem__, reverse=True)
            assert stock['clones'] == [('driver', 'choose')] + [('driver', name) for name in leaves]
            assert off['clones'] == [('driver', 'choose')]
            assert stock['entry_visits']['choose']['linked'] == off['entry_visits']['choose']['linked'] == 0
            assert stock['entry_visits']['odd']['linked'] == 0 and off['entry_visits']['odd']['linked'] == 6
            if even <= 20:
                assert stock['entry_visits']['even'] == off['entry_visits']['even'] == dict(source=6, linked=None)
            else:
                assert stock['entry_visits']['even'] == dict(source=0, linked=0)
                assert off['entry_visits']['even'] == dict(source=0, linked=6)
            profiles[str(even)] = dict(profile_sha256=compiler.sha(wire), source_paths_sha256=hardware.digest(),
                                       source_entry_visits=visits,
                                       branches=measured['branches'], ranges=measured['ranges'], cases=cases)

        balanced = profiles['64']['cases']
        rev = balanced['reversed']
        assert rev['clones'] == [('choose', 'odd'), ('choose', 'even'), ('driver', 'choose')]
        assert rev['linked_sha256'] == balanced['reversed_cascade_disabled']['linked_sha256']
        assert rev['linked_sha256'] != balanced['stock']['linked_sha256']
        assert balanced['inlining_disabled']['entry_visits']['choose']['linked'] == len(CHECK_INPUTS)
    return dict(dll_sha256=compiler.REFERENCE_SHA256, executable_sha256=compiler.sha(raw), exports=exports,
                load_addresses=compiler.BASES, checked_input_values=CHECK_INPUTS, profiles_by_even_entries=profiles)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
