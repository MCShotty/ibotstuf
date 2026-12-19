"""Compose the default TPAUSE and alignment workers over a single live function and emit its fragment."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.alignment import AlignmentBlock, AlignmentOptions, select_block_alignments
from ibot.reference.function_splitting import fragment_emission_offsets
from ibot.reference.pass_dispatch import dispatch_passes
from ibot.reference.wait_instructions import replace_first_tpause
from ibot.reference.x86_shortening import Instruction
from .audit_intel_alignment_pipeline import (
    CALLBACK, ENCODER_FACTORY, OPTION_SITES as CALLBACK_OPTIONS, PASS_CALLBACK, TARGET, AlignmentPipelineProbe,
)
from .audit_intel_block_alignment_selection import ARENA, FUNCTION, INSTRUCTIONS, OPTION_SITES, STATS
from .audit_intel_icp_aggressive_index import ECX
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import RANGES as DISPATCH_RANGES, SequenceProbe, observe as observe_sequence
from .audit_intel_split_fragment_emission import FragmentEmissionProbe
from .audit_intel_tpause import WORKER as WAIT_WORKER, install_wait_worker
from .audit_intel_x86_shortening import map_ranges


WAIT_SITE, ALIGN_SITE = 0x17720D, 0x17731E
WAIT_CALLBACK, WAIT_STATS = ARENA + 0xC00, ARENA + 0xC40
FORMS = {**INSTRUCTIONS, 'T': ('TPAUSE', ((REGISTER, ECX),), 4), 'P': ('PAUSE', (), 2)}
TOKENS = {name: token for token, (name, _, _) in FORMS.items() if token in 'mrTP'}
ENCODINGS = {'m': '4889c8', 'r': 'c3', 'T': '660faef1', 'P': 'f390'}


class WaitAlignmentFunction(AlignmentPipelineProbe):
    instruction_forms = FORMS

    def __init__(self, image):
        super().__init__(image)
        install_wait_worker(self, image)
        constructors = [(init, init + 10) for _, _, _, init in OPTION_SITES]
        constructors.extend((init, init + length) for _, _, _, init, length, _, _ in CALLBACK_OPTIONS)
        map_ranges(self.machine, image, constructors, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for begin, end in constructors:
            self.machine.emu_start(begin, end, count=1)
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == end
        for (_, option, _, _), value in zip(OPTION_SITES, AlignmentOptions(), strict=True):
            assert self.get(option, 'I') == (value,)
        for _, option, _, _, _, width, value in CALLBACK_OPTIONS:
            assert self.get(option, width) == (value,)
        self.put(WAIT_CALLBACK + 8, 'Q', WAIT_STATS)
        self.put(TARGET + 0x90, 'Q', ENCODER_FACTORY)

    def start(self, rows, quality):
        self.blocks = self.prepare_function(rows, 100, quality, True)
        layout, = self.get(FUNCTION + 0x410, 'Q')
        self.put(FUNCTION + 0x3E0, 'QI', layout, len(self.blocks))
        for block in self.blocks:
            self.put(block + 0x68, 'Q', FUNCTION)
            self.put(block + 0x90, '2I', 1, 0)
            self.put(block + 0xBC, 'I', 0)
        self.put(STATS + 0x40, 'Q', 0)
        self.put(WAIT_STATS + 0x10, 'I', 0)
        self.order, self.lifetime = [], []
        self.initial = self.instructions()

    def instructions(self):
        result = []
        for block in self.blocks:
            start, end = self.get(block, '2Q')
            result.append(tuple(Instruction(*self.instruction(ins)) for ins in range(start, end, 32)))
        return tuple(result)

    def run_worker(self, site):
        self.order.append(site)
        if site == WAIT_SITE:
            self.call(WAIT_WORKER, ((x86.UC_X86_REG_RCX, WAIT_CALLBACK), (x86.UC_X86_REG_RDX, FUNCTION)), count=60_000)
        else:
            assert site == ALIGN_SITE
            self.seen_by_aligner = self.instructions()
            self.call(PASS_CALLBACK, ((x86.UC_X86_REG_RCX, CALLBACK), (x86.UC_X86_REG_RDX, FUNCTION)), count=60_000)
            assert self.lifetime == ['context', 'object', 'encoder', 'release encoder', 'release context', 'release object']


class DefaultSuffixDispatcher(SequenceProbe):
    def run_pass(self, machine, address, size, data):
        ret, = self.get(machine.reg_read(x86.UC_X86_REG_RSP), 'Q')
        site = self.returns[ret]
        if site in (WAIT_SITE, ALIGN_SITE):
            self.function.run_worker(site)
        super().run_pass(machine, address, size, data)


def alignment_blocks(rows, instructions):
    return tuple(AlignmentBlock(freq, tuple(FORMS[TOKENS[r.opcode]][2] for r in block), edge)
                 for (freq, _, edge), block in zip(rows, instructions, strict=True))


def replay(dispatcher, emitter, decoder, defaults, repeats, hot, count, quality, wait_on, align_on):
    function = dispatcher.function
    rows = ((100, 'm' * repeats, None), (count, hot, 100), (100, 'r', 0))
    function.start(rows, quality)
    options = defaults.copy()
    for site, enabled in ((WAIT_SITE, wait_on), (ALIGN_SITE, align_on)):
        options[dispatcher.sites[site]['option_slot']] = int(enabled)
    events, errors, _ = dispatcher.dispatch(options, (), 0, False)
    calls = [site for event, site in events if event == 'run']
    assert not errors and len(calls) == 11 + wait_on + align_on
    selected = [site for site in (WAIT_SITE, ALIGN_SITE) if site in calls]
    assert function.order == selected == [site for site, enabled in ((WAIT_SITE, wait_on), (ALIGN_SITE, align_on)) if enabled]
    if wait_on and align_on:
        assert calls[-2:] == selected
    expected = function.initial
    expected_alignment = (None,) * len(expected)

    def run_portable(site, relativizer):
        nonlocal expected, expected_alignment
        if site.call_rva == WAIT_SITE:
            expected = tuple(replace_first_tpause(block) for block in expected)
        elif site.call_rva == ALIGN_SITE:
            expected_alignment = select_block_alignments(alignment_blocks(rows, expected), 100, quality, True)

    scheduled = dispatch_passes(run_portable, {"DoTpauseExp": int(wait_on), "DoAligner": int(align_on)})
    assert [site.call_rva for site in scheduled.calls] == calls and not scheduled.errors
    actual = function.instructions()
    assert actual == expected and (not align_on or function.seen_by_aligner == actual)
    rewritten = sum(a != b for a, b in zip(actual, function.initial, strict=True))
    assert function.get(WAIT_STATS + 0x10, 'I') == (rewritten,)
    mnemonics = tuple(''.join(TOKENS[row.opcode] for row in block) for block in actual)
    model = alignment_blocks(rows, expected)
    alignment, selected_functions = function.read_block_alignments(function.blocks)
    assert alignment == tuple(item or (1, 0) for item in expected_alignment)
    assert selected_functions == int(any(expected_alignment))
    fragment = tuple((boundary, budget, 0, tuple((row.opcode, row.operands) for row in block))
                     for (boundary, budget), block in zip(alignment, actual, strict=True))
    (bounds, stream), = emitter.emit((fragment,), align_primary=True)
    sizes = tuple((sum(block.instruction_sizes), *choice) for block, choice in zip(model, alignment, strict=True))
    length, positions = fragment_emission_offsets(sizes, align=True)
    assert bounds == (0, length, *positions)
    code = bytes.fromhex(''.join(row[1] for row in stream if len(row) == 2))
    assert code.hex() == ''.join(ENCODINGS[token] for block in mnemonics for token in block)
    names = tuple(inst.mnemonic for inst in decoder.disasm(code, 0))
    assert names == tuple({'m': 'mov', 'r': 'ret', 'T': 'tpause', 'P': 'pause'}[token] for block in mnemonics for token in block)
    return dict(prefix_moves=repeats, hot_source=hot, block_count=count, profile_quality=quality,
                wait_pass=wait_on, align_pass=align_on, total_pass_calls=len(calls), hot_instructions=mnemonics[1],
                replaced_waits=rewritten, hot_alignment=alignment[1], hot_offset=positions[1], output_size=length,
                padding=length-len(code), fragment_stream=stream)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f'Unexpected Intel reference SHA-256 {digest}')
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, settings = observe_sequence(dll, image, observe_dispatch(dll))
    defaults = {slot: value['value'] for slot, value in settings.items()}
    assert all(defaults[sites[site]['option_slot']] == 1 for site in (WAIT_SITE, ALIGN_SITE))
    dispatcher = DefaultSuffixDispatcher(image, sites, DISPATCH_RANGES.values())
    dispatcher.function = WaitAlignmentFunction(image)
    emitter, decoder = FragmentEmissionProbe(image), capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses, digest_rows = Counter(), [], hashlib.sha256()
    for prefix, hot, count, quality in product((3, 4, 5), ('T', 'TT', 'PTT', 'mP'), (1000, 1100), (0.5, 1.0)):
        group = {}
        for wait_on, align_on in product((False, True), repeat=2):
            row = replay(dispatcher, emitter, decoder, defaults, prefix, hot, count, quality, wait_on, align_on)
            group[wait_on, align_on] = row
            totals.update(dispatches=1, native_wait_workers=wait_on, native_aligner_callbacks=align_on,
                          waits_replaced=row['replaced_waits'], selected_functions=row['hot_alignment'][0] > 1)
            digest_rows.update(json.dumps(row, sort_keys=True).encode())
        control, combined = group[False, True], group[True, True]
        totals.update(wait_changes_alignment_budget=control['hot_alignment'] != combined['hot_alignment'],
                      wait_changes_hot_address=control['hot_offset'] != combined['hot_offset'])
        if prefix == 4 and hot in ('T', 'TT') and count == 1100 and quality == 1.0:
            witnesses.extend(group.values())
    assert totals['wait_changes_alignment_budget'] and totals['wait_changes_hot_address']
    return dict(sha256=digest, totals=dict(totals), replay_sha256=digest_rows.hexdigest(), witnesses=witnesses, fixtures=[
        'original dispatcher gates, constructor-default suffix and individual option controls',
        'the two native function workers share the profiled function, MC instructions, block objects and layout vector',
        'other dispatched pass results and per-function scheduler delivery are supplied',
        'native fragment writer consumes the resulting MC operands and per-block alignment budgets',
    ])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
