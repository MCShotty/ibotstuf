# Original large cluster sorting — 31 October 2026

Checkpoint 275 recovers the original shared cluster-density sort, including
large-range tie order, median selection, partition rotations and heap fallback.
It also connects that recovered sort to eight complete original Pettis-Hansen
backend calls that cross checkpoint 274's explicit large-sort boundary.

**67 original helper controls match every one of 18,238 comparator calls**:
both target IDs, both density bit patterns, Boolean result and call order.
All complete permutations, partition bounds and target-vector ownership match.
**Eight complete backends additionally match 81 merges and 486 output
clusters**, including two cases that merge pairs before sorting their
remaining 48 and 33 live clusters.

All native cases pass their first executions. The canonical auditors are
`audit-02` and `backend-audit-02`; their earlier metadata mistakes are preserved.
Neither model nor native input is changed after execution.

Product source 298/build 241 and r37 remain unchanged. Optimizer application
and package releases remain paused until reverse engineering is complete.

## Shared helper and exact comparator

The full sort helper is `0x8315d0`. Original HFSort has two statically bound
calls to it at `0x830716` and `0x830cdf`; original Pettis-Hansen calls it at
`0x834fd2`. All three supply the comparator at `0x830370`.

That four-instruction comparator reads the stored binary64 density at cluster
`+0x30` and returns strict greater-than through `COMISD / SETA`. There is no
additional tie key or epsilon. Every native helper call receives the actual
original comparator pointer. The observer neither replaces it with a logging
callback nor supplies comparator results.

The controls construct all 4,359 initial clusters through original emplace
`0x831430` / constructor `0x831860`, and destroy their original-owned output
vectors through `0x357da0`. Each target vector contains a unique source ID.
The independent model computes densities from supplied sizes/counts; original
densities are checked rather than used as oracle inputs.

## Sort, median and partition rules

The compiled full sort checks range length first. At **32 or fewer clusters**
it uses insertion sorting, including when its supplied budget is zero. Larger
ranges use partitioning while the signed budget is positive, then heap sorting
when the budget is nonpositive.

After each partition the budget becomes `(budget >> 1) + (budget >> 2)`.
The implementation recursively sorts the smaller outside range and iterates
over the larger one. Equal outside lengths take the right recursion first.
These details affect the complete comparator-call sequence, which matches the
literal model for every control.

The partition helper `0x832340` chooses a middle element and performs median
sampling. It compares an **inclusive endpoint distance** with forty:

| Number of elements | Median sampling |
| --- | --- |
| Up to 41 | Median of first, middle and last |
| 42 or more | Nine sampled positions, resolved through four median-of-three calls |

The median-of-three helper `0x8340c0` uses strict comparisons and conditional
swaps. All six three-element permutations and four equality configurations
match the original comparator sequence and final target positions.

Partitioning first expands the pivot's equal range, then scans from both
sides. Comparator-equal entries join the middle range. When either outside
scan exhausts its space, the code rotates the pivot range upward or downward.
The literal model reproduces those rotations and the returned half-open pair
of pivot bounds, rather than substituting a generic partition implementation.

## Heap fallback and tie behavior

The heap-adjust helper at `0x833810` moves a hole down through its children,
then pushes the saved value upward. Its child comparison chooses the right
child when the two compare equal. The even-length final single-child case is
handled separately. Original move/swap helpers transfer vector ownership and
metadata throughout these operations.

Explicit helper budgets zero, minus one, one and two exercise fallback and
partition-to-fallback transitions. Subrange controls verify that the outside
clusters remain byte-for-byte unchanged. A 32-element subrange with budget
zero still uses the earlier insertion branch. The model reconstructs twelve
heap invocations in the helper campaign; these are reconstructed branch counts,
not separately instrumented entries to the unguarded heap helper.

Large-range equal-density groups can reorder. **Thirty of the 41 complete-sort
helper controls differ from a stable density sort**, including the disclosed
budget controls. Across the eight ordinary full-backend calls, **all eight**
also differ from stable density sorting. The original target permutation is
therefore a material behavior to port, even when every density comparison is
the same. Existing production integration remains a separate task.

## Native helper checks

The 67 controls include:

- Ten median-of-three controls, sixteen direct partitions and 41 complete sorts.
- Range lengths zero, one, two, 31, 32, 33, 40, 41, 42, 63, 64, 65, 96,
  128, 129 and 256, plus supplied subranges.
- Equal, ascending, descending, alternating, banded, organ-pipe and seeded
  mixed-density inputs.
- Large unsigned sample counts and positive-infinity densities from explicit
  zero-size constructor inputs.

Independent checks match 8,718 initial/final cluster-density fields and
36,476 density fields presented to the original comparator. All 18,238 Boolean
results and ID pairs match in their original order. Target-vector begin/end/
capacity triples move intact with their corresponding targets. All 124
outside-range cluster observations remain unchanged.

One guarded text page covers the original comparator and move helper. The
observer reads comparator arguments at entry and AL before its RET, recording
the actual original result. Temporary TF stepping re-arms the guard without
rewriting instructions, RIP, arguments, other flags or IR. All 325,749 guarded
instructions have paired single steps; every page protection and trap flag is
restored and every observer is removed.

The distinct native coverage on that page is 47 instruction boundaries. GNU
decoding corroborates 2,187 selected original boundaries across the complete
sort/helper/caller bodies, over seven ranges and 8,295 bytes. Other called
pages are statically inspected rather than presented as a complete native
instruction trace.

## Complete large Pettis-Hansen backends

The second campaign uses **the unchanged sealed checkpoint-274 C source and
page-guard observer**. Six graphs start with 33, 41, 42, 65, 96 and 128 live
isolated clusters. Two further graphs perform 48 and 33 actual pair merges,
leaving those respective live output counts. All use the ordinary original
backend's sort budget, not a forced helper budget.

A separate model adapter preserves checkpoint 274's baseline source and its
explicit large-sort assertion. It runs that model through the assertion,
then continues the modelled cluster state with the newly verified literal
sort. It supplies no original target order or selected arc to that continuation.
The original runtime allocation address remains the disclosed hash input.

The eight calls consume 567 source nodes and 81 arcs. Checks match every
selection and merge, 340 state snapshots, 29,250 cluster-density fields,
6,786 arc-weight fields, 5,588 occupied bucket spans and all 486 output
clusters. Vector allocation ownership transfers intact across the large sort.
Original output destruction and unchanged original instruction bytes are
verified for every case.

The backend observer records 239,948 paired guarded instructions/single steps
on its two pages, including the original median helper when reached. GNU
decoding corroborates 3,088 selected original boundaries over eight ranges /
11,708 bytes. These static sets overlap the helper campaign; their counts are
not added as distinct recovered instructions.

## Evidence and qualifications

Canonical evidence is `evidence/20261031-cluster-sort/`:

- `original-01/`: all 67 helper cases, actual comparator logs, raw clusters,
  source closure, executable and destruction receipts.
- `audit-02/`: canonical helper comparisons and complete original byte bindings.
- `backend-01/`: eight complete backend calls using the unchanged prior fixture.
- `backend-audit-02/`: canonical state/container/large-sort comparisons.
- `audit-01/` and `backend-audit-01/`: retained earlier auditor sources. The
  first used `0x831634` instead of `0x83163c` for a static shift assertion;
  the second let a `backend-*` glob include its own output directory.
  Both corrections concern auditor metadata, without native reruns.
- `pre-native/`: closed helper inspections, successful syntax-only compile,
  fixed input projections and model identities.
- `upstream-reference/`: Microsoft STL source text with URL/hash receipts,
  used as a read-only interpretation aid. Its current upstream URL is not
  claimed as the Intel binary's exact compiler/STL provenance.

Sort model SHA-256:
`f9dfe804cc5f31c8e104468e6312ab006c9d91c3801b4ba855a4b18c1e95a1b1`.
Helper comparison SHA-256:
`058727839ea9e7ac10661ba60705c68e425ed8f4cfc790e7a3c4165446a5081b`.
Large-backend comparison SHA-256:
`404c30f362ecebfd135a0114d27d0ed31078b712799c9a48ec78dce77ca2a0bf`.

This closes the recovered Pettis backend's large-sort boundary. Actual
BinaryFunction production / full mode-five ordering / placement / late
splitting, broader default-HFSort integration, random/user ordering and
remaining production parity stay open. No generated application image,
installer or optimizer application is released.
