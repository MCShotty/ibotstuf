# Original secondary entries and fresh normalization graphs — 31 October 2026

Checkpoint 290 verifies three fresh source graph shapes and original
secondary-entry production through default function ordering, whole branch
repair and whole NormalizeCFG. All eight first source-owner executions and
the first auditor pass. The new model, complete source, packets and predictions
were frozen before every original run; none changed afterwards or received a
native retry.

Product source 298, compiled core 241 and release r37 remain unchanged.

## Fresh source-derived predecessor predictions

The controls use a four-block forwarding chain, a branch funnel and a graph
with ordinary fallthrough into a return block plus a later backward branch.
Each has a matching empty unwind record and declared branch profiles. Stage
counts, edge Count/Miss words and layouts are supplied explicitly before the
observed optimization window; this is not a full frontend invocation.

The model decodes the declared bytes and applies the recovered CFG producer's
two loops: sorted/deduplicated taken-branch pairs first, physical fallthrough
edges second. It also models the existing adjacent-branch boundary rule by
using independently targeted labels in the funnel. No observed predecessor
list is used as model input.

All 32 source blocks match original lifting before profile/stage preparation:
instructions, typed operands, successor slots, exact predecessor order and
fragment IDs. In the funnel, taken `6 -> 4` precedes fallthrough `0 -> 4`.
In the other graph, taken `7 -> 6` precedes fallthrough `4 -> 6`. These fresh
first runs validate the recovered ordering rule with predictions saved before
execution. They do not rewrite checkpoint 289's retained initial prediction
failure or reclassify its post-native refinement as a pre-native prediction.

## Actual original secondary-entry ownership

For each requested offset the original local-label API `0x274c20` returns the
existing source block's exact label. Original `addEntryPointAtOffset` at
`0x279da0` then owns registration through the function's symbol-to-BinaryData
map and context association. No host map pointer, bucket, counter or entry
result is written. `0x279580` queries the original secondary data by label;
`0x2a21d0` identifies the primary block or a mapped secondary entry.

Seven requests produce six distinct symbol mappings across the controls.
Requesting the same offset twice returns the same BinaryData pointer, with
no additional live map entry. Two offsets in one function create two mappings.
This does not assert that every mapping allocates a distinct BinaryData object.

Before registration, after registration and after every optimization stage,
the observer records the complete map header/bucket bytes and calls the two
original query APIs on every remaining current-function block. All 200 query
pairs match. After initial registration, forty complete map-retention
observations are byte-exact across ordering and both Fixup/Normalize pairs.
All source block/label identities remain stable. These direct observer queries
are separate from any instruction census inside the normalizer worker.

## Effect on actual optimization

The original entry guard pins an instruction-empty secondary entry. It can
still forward through other unpinned blocks. Physical scan order and the
post-layout branch shape determine whether duplicate edges then collapse.

| Control | Secondary offsets | First pair: removed | Duplicate candidates |
| --- | --- | ---: | ---: |
| Forwarding chain | none | 2 | 0 |
| Chain, repeated request | 2 twice | 1 | 0 |
| Chain, two entries | 2 and 4 | 0 | 0 |
| Branch funnel | none | 2 | 1 |
| Funnel, first physical middle block pinned | 4 | 1 | 1 |
| Funnel, later physical middle block pinned | 6 | 1 | 0 |
| Later branch into ordinary fallthrough target | none | 1 | 0 |
| Same graph, later branch block pinned | 7 | 0 | 0 |

All eight planned second pairs remove/count nothing and retain the same
semantic state. All instruction/typed-operand states, ordered predecessor
multiplicity, Count/Miss words and unchanged block counts match. The maps
continue to identify the same pinned blocks after other blocks disappear.
These are explicit original API registration inputs, not automatic discovery
of application secondary entries.

## Pass composition, binding and lifetime

Each owner contains three real source functions. Actual default mode-two
ordering builds the private three-node/one-arc graph, assigns predicted
indices, publishes context `+0x424` and leaves constructor-initialized warm
flag `+0x425` clear. The same whole Fixup/Normalize window uses original pass
objects, per-pass constructor fields and deleting destructors. NormalizeCFG
retains its original scheduler. Earlier optimizer stages, late-cache scheduling
and a repeated public frontend invocation are not supplied or claimed here.

The first auditor verifies eight whole ordering calls, sixteen whole Fixup
calls, sixteen whole Normalize calls, 48 observed per-function Fixup calls,
118 selected Fixup decisions and eight semantic fixed points. In total, eight
blocks disappear and two duplicate candidates are counted. All 200 block
states, 176 retained MC observations and 168 function headers match. The 24
original source functions and all complete pass/source/translation owners
destroy normally, with source bytes and DLL text unchanged and no exceptions.

All 6,851 guarded instructions have paired single steps, covering 238 distinct
native Fixup boundaries. The original entry producer/query bodies have 243,
89, 35 and 44 normal-flow instructions, with closed normal control flow.
Independent GNU decoding binds all 411 entry-API boundaries across four
ranges / 1,558 bytes, in addition to the reused post-order and Fixup bindings.
No native instruction census for the entry factories or normalizer scheduler/
worker is claimed, nor transitive closure of all their library callees.

Evidence: `evidence/20261031-normalization-producers/original-01/result.json`,
`original-01/pre-native-identity.json`, `audit-01/contract.json` and
`audit-01/comparisons.json`. Automatic jump-table/EH/CFI producers in this
window, earlier enclosing stages and broader frontend/production composition
remain open. No optimizer application or package is issued.
