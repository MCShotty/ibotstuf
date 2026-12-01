# Original post-order branch repair and normalization — 31 October 2026

Checkpoint 289 connects the original default function-ordering pass to whole
FixupBranches and whole NormalizeCFG on six first source-owner executions.
The canonical audit is `audit-03`; both preceding failed audit sources and
their actual process errors remain in the chapter. No original process was
rerun, and the original model, source, packets and predictions remain frozen.

Product source 298, compiled core 241 and release r37 remain unchanged.

## Original pass composition

The original main optimizer calls default mode-two function ordering through
`0x355730`, whole FixupBranches at `0x166f74 -> 0x30cbe0`, and the second
NormalizeCFG at `0x166fd3 -> 0x30b7b0`. The research owner supplies three real
source functions, matching unwind input, ordinary branch profiles and declared
stage layout/count controls. Actual ordering builds three nodes and one call
arc, assigns indices 0/1/2 to caller/destination/current, and publishes the
ordering flag at context `+0x424`. Constructor-initialized warm flag `+0x425`
remains clear. No host index or phase-flag assignment substitutes for the pass.

Each owner then runs two planned whole Fixup/Normalize pairs. The first pair
tests the post-order transformation; the second verifies a semantic fixed
point. This does not claim that the original public main repeats this window.
Earlier split/optimization stages and the late-cache dispatcher are not called
here. The previously recovered frontend owner-lifetime distinction still holds.

All pass objects use original vtables, constructor fields, per-pass print
flags and original deleting destructors. NormalizeCFG retains the original
shared scheduler unchanged. Its outputs and statistics are observed after
return; no instruction census for its scheduler or worker is claimed. The
sequential whole Fixup calls retain native page-guard/single-step observation.

## Recovered normalization behavior

The whole normalization method has 208 normal-flow instructions. Its actual
mutator is `0x30b5e0` (123 instructions), reached through closure thunk
`0x30dde0`; `0x30b5c0` is specialized eligibility, not that mutator. Generic
eligibility at `0x30b5a0` requires a live, nonignored function in CFG state two.

The worker scans physical basic-block storage once. For an instruction-empty
block it preserves the primary/secondary entry, an exception successor or a
landing pad. For an ordinary one-successor block, it repeatedly replaces its
first predecessor's edge with an edge to that successor, preserving the edge's
Count/Miss words. It stops immediately if the predecessor has a jump table or
is the successor itself. Earlier predecessors may already have been rewired;
the remaining empty block stays present. An unreferenced, successorless empty
block can also disappear. Invalid blocks are removed from physical storage
and layout through the original removal path.

After that single scan, duplicate two-successor candidates are counted. Any
rewiring or duplicate candidate triggers the original per-function branch
repair, which can remove the now-redundant conditional. The pass accumulates
removed-block and duplicate-candidate statistics in its original object.
This is not an internal repeat-until-fixed-point normalization loop.

| Source/control | First pair: removed | Duplicate candidates | Observed behavior |
| --- | ---: | ---: | --- |
| Empty forwarding block | 1 | 1 | Rewire both predecessors, remove empty block, collapse duplicate branch |
| Same graph, rotated layout | 0 | 0 | Required JMP keeps forwarding block nonempty |
| Ordinary predecessor first, then self-successor predecessor | 0 | 1 | One predecessor rewires before the self guard stops the scan |
| Self-successor predecessor first | 0 | 0 | Guard stops before any predecessor rewires |
| Isolated empty exit control | 2 | 1 | Remove forwarding block and isolated exit |
| Empty primary entry | 0 | 0 | Preserve the entry despite its empty instruction vector |

The controlled predecessor orders are supplied through original remove/add
successor APIs, with original successor swapping where needed. They use the
same source code, graph and profile weights. All six second pairs record zero
removals/duplicates and retain exactly the predicted semantic state.
The table/EH/secondary-entry guards are statically bound here; this chapter
does not claim native executions of those additional producer domains.

## Retained prediction gap and versioned refinement

The first pre-native model incorrectly constructed predecessor lists by
physical source-block order. The forward graph instead already has predecessor
order `[12, 0]` at block four immediately after original lifting; profile
application preserves it. Its twelve mismatching stage/block observations
remain explicit in the canonical comparisons. The other semantic fields and
statistics match the frozen model, but its full ordered-state prediction fails.

The original CFG builder at `0x281820` explains the difference independently:
it sorts and deduplicates `(source branch PC, target offset)` pairs from the
function's recorded taken-branch vector, then adds those edges at `0x281f85`.
Only its subsequent physical-block loop appends fallthrough edges at
`0x281fd0`. Comparator `0x290860` orders the two unsigned DWORD fields
lexicographically. Consequently explicit `12 -> 4` precedes fallthrough
`0 -> 4`, even though block zero is physically first.

`postorder_normalization_contract.py` and its pre-native predictions are
unchanged. The separate `postorder_cfg_producer_contract.py` was authored
**after all six first native runs**. It decodes declared source bytes, models
the two producer loops and replays the declared input API edits. It imports
no native output. This refined model matches every ordered predecessor list,
instruction/typed operand, CFG/profile/count field, pass statistic, private
ordering graph and fixed point against those retained first runs. This is
explicitly source-derived refinement against existing observations; it is
not described as a fresh pre-native independent validation.

Audit-01's separate field-width mistake used DWORD arc IDs at offsets 16/20;
the already recovered graph uses QWORD IDs at 16/24. Audit-02 then exposes
the real model gap above. Both actual failed executions are retained. Audit-03
checks the frozen identities/predictions and the separately versioned model.

## Binding and evidence

The six owners provide 18 original source functions, six whole ordering calls,
twelve whole Fixup calls, twelve whole Normalize calls and 36 observed
per-function calls in the whole Fixup stage. All ninety selected Fixup decisions,
135 retained MC observations, 123 block states and 108 function headers match.
Normalization removes three blocks and counts three duplicate candidates in
total. Every complete original owner and its pass/source/translation objects
destroy normally, with no C++ or other exceptions. Source bytes and original
DLL text remain unchanged.

All 5,203 guarded instructions have paired single steps, with observer/page/
trap-flag restoration. GNU decoding independently binds 2,214 normalization/
producer/caller boundaries over thirteen ranges / 8,440 bytes, in addition to
the reused Fixup binding. The normalizer worker, eligibility methods, entry/
table queries, edge mutation/removal paths, complete CFG builder and taken-pair
comparator have closed normal control flow; this does not assert transitive
closure of every called library routine.

Evidence: `evidence/20261031-postorder-normalization/original-01/result.json`,
`audit-03/contract.json`, `audit-03/comparisons.json`, retained `audit-01` /
`audit-02` process logs, and the original/refined model identities. Automatic
table/EH/CFI production, fresh topology validation of the refined producer,
earlier enclosing stages and broader frontend/production composition remain
open. No optimizer application or package is issued.
