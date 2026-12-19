# Default-ordered vector output through original private emission

Checkpoint 359 connects the original incoming-profile producer, vector
lowering, register rewriting, default block ordering, branch repair,
alignment, function ordering and private image emission. One fresh original
owner returns a 1,008-byte image; all 67 frozen checks pass. The independent
consumer resolves all 54 relocation records and replays all 46 placements
and 24 branch-width decisions.

Evidence: `evidence/20261107-ordered-vector-image/`. Canonical audit SHA-256:
`ea7371225fe709a72fa7ecdf1fcf3ee19b7eba082dbd604b654152441d5372a9`.
Source 298, core 241, r37 and all 45 protected inputs/products are unchanged.
No optimizer is issued.

## Original stages compose on the changed layout

The fresh source uses returns 1669/1693, constants `13.5625+j/128` and
564 iterations for each of 3,851 incoming calls: 2,171,964 total iterations
and 2,168,113 backedges. The real wrapper CALL and matching call/return
samples remain owned inputs. Original reconstruction supplies count 3,851
and profile ratio 1.0; no original count, heat, layout or CFG is assigned.

Original helper/caller workers and register rewriting complete. Whole default
ReorderBasicBlocks again chooses exact TSP for the actual nine-block graph,
changing layout to `0,1,2,8,3,5,4,6,7`. Its weight 11,553 matches the exhaustive
maximum, with 120 tied orders. Whole FixupBranches follows the recovered
source rule and reaches its second-pass fixed point at 141 MC records.

Original retirement API removes the temporary analysis clone: ten registered
functions become nine. The reused whole AlignerPass has its source-bound
inline construction reproduced; its real table slot is `0x368f70`. It runs
with unchanged options, reports two changed functions and returns error zero.
No instruction semantics or layout order changes during alignment. Original
function ordering and whole private `0x1408b0` then return normally.

The caller's nine blocks, labels, predecessor lists, CFG edges and final
layout survive private emission. Branch opcodes change according to original
width selection; instruction counts and operands remain stable. The private
call counter is actual, rather than an inherited diagnostic literal.

## Placement and width decisions

The pre-invocation model uses the preserved placement and branch-selection
rules. Its queue census comes from the actual captured input instead of the
older fixture's fixed expected counts. JMP short/long widths are two/five
bytes; conditional short/long widths are two/six bytes.

All 23 blocks in the complete emission queue match across two placement
sweeps. All 24 branch decisions match independently derived target addresses
from the source symbols and replayed block state. The first sweep grows six
branches, and the second reports no changes:

| Caller storage block / MC slot | Original short form | Final form | Size change |
| --- | --- | --- | ---: |
| 0 / 13 | JCC_1 | JCC_4 | +4 |
| 0 / 14 | JMP_1 | JMP_4 | +3 |
| 4 / 7 | JMP_1 | JMP_4 | +3 |
| 5 / 7 | JMP_1 | JMP_4 | +3 |
| 7 / 28 | JMP_1 | JMP_4 | +3 |
| 8 / 39 | JCC_1 | JCC_4 | +4 |

No branch shrinks. Both aligned and unaligned placement routes occur. These
are observed outcomes checked against rules frozen before native execution;
the exact whole-image placement and queue contents were not predicted.

## Complete image and relocations

The image has nine auxiliary function records, 35 external RIP-relative
constant relocations and 19 internal branch/call relocations. The standalone
encoded helper's bytes appear unchanged at its actual image interval.

Only an independent local copy receives relocation arithmetic. Every decoded
displacement resolves to its recorded target. Calls comprise three vector
calls to the actual helper, three fallback calls to the scalar source and
one wrapper call to the transformed caller. The 35 external targets preserve
the sixteen source/helper constants and caller initialization's three extra
reads. GNU independently agrees with the selected relocated-image bytes.

Relocation checks are conditional on the observed placement. Neither the
original image nor the relocated copy executes or is installed. The retained
original unsupported store/FMA records remain part of this source; no source
or generated application semantics claim is introduced.

## Evidence and remaining scope

The first native auditor matches all 67 frozen fields. Existing stage-byte
identity is retained; this audit additionally matches 3,054 original
boundaries and 15 cached static-analysis ranges / 12,613 bytes for ordering/repair and
their source bindings. The ordering observer restores protections, handler
and TF after 302,352 faults / 302,347 steps plus five additional faults.
The private layout observer restores after 28,997 faults / 28,889 steps plus
108 additional faults. Neither observer drops records.

An initial pre-invocation reviewer named `0x368c30` instead of the table's
whole Aligner entry `0x368f70`; that assertion failure is retained. The
corrected table check precedes model freeze and the only native invocation.
The compiled fixture and frozen prediction remain unchanged.

The explicit helper/cache/SSA-use replacement remains. Automatic whole-entry
construction, broader typed recipes, other late-pass combinations and the
independent implementation still require work. No old owner is replayed,
original result forced, application benchmark requested or release produced.
