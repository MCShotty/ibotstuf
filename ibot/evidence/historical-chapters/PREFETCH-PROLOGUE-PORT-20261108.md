# Metadata-aware prefetch prologue port — checkpoint 374

The isolated candidate now applies the original prefetch removal and
displacement policies inside Win64 prologues. It also remaps `SizeOfProlog`
and unwind operation `CodeOffset` fields to their emitted instruction ends.
This closes the three prologue guards identified in checkpoint 373 for the
candidate. Source 298, compiled core 241, r37 and all 46 protected files remain
unchanged. No optimizer was packaged or issued.

The candidate composes checkpoint 369's recovered numeric MispredictOpt/Miss
port. Seven source files differ from the active baseline. The original
prefetch option still defaults off. A metadata-owning frontend opts into the
new internal boundary contract when that pass is requested; existing raw-core
requests retain their prior behavior.

## What changed

The native core reports every source prologue instruction's output position
and extent, including zero-sized removed hints. Displacement edits receive
normal LLVM encoding and relocation; other frame instructions retain their
source encoding. The Python composition verifies these edits, remaps only
unwind operation headers and passes the updated prefix into primary and
fragment metadata emission. Operand words, slot counts, frame-register fields,
padding and handler payloads remain intact.

For the checkpoint 373 allocation examples:

| Source prologue | Source prologue/allocation-end offsets | After deletion | After retargeting hints to disp32 |
| --- | --- | --- | --- |
| Hint; SUB RSP,40 | 9 / 9 | 4 / 4 | 12 / 12 |
| SUB RSP,40; hint | 9 / 4 | 4 / 4 | 12 / 4 |
| Hint; SUB RSP,40; hint | 14 / 9 | 4 / 4 | 20 / 12 |

The original emitted metadata's stale offsets remain preserved in chapter
373. The candidate's repaired records are separate evidence; no original owner
was replayed and none of the original observations was overwritten.

## Verification

The independent edit model was frozen before candidate execution. Forty-four
frame/policy cases cover off, removal, retargeting and mixed choices across
ordinary allocations, both ALLOC_LARGE forms, register pushes/saves, XMM saves
and RBP frames. All generated code bytes and predicted unwind prefixes match.
All 18 saved original whole-function hint choices also match without rerunning
Intel code. Twenty-four additional checks cover all eight prefetch opcodes,
including RIP-relative instruction hints and their relocations.

Actual PE discovery and metadata composition pass 220 cases across NONE, GS,
SEH, FH3 and FH4. All 420 recorded complete Windows/Linux core responses agree.
The 1,666 inherited regression requests plus 44 legacy raw-prologue requests
produce 1,710 unchanged complete responses against candidate 369.

A standalone Windows executable under Wine performs 3,904 native calls and
3,552 state comparisons. Each comparison explicitly captures 15 general
registers, the six arithmetic flags and the low 128 bits of all 16 XMM
registers: 384 bytes. Of these, 3,200 comparisons execute 400 distinct source-PC
resumptions. Each resume executes the source prefix and jumps to the candidate
mapping, including removed hints and completed frame operations. The harness
loads no Intel module.

The initial allocation-only probe passes all 243 source/generated boundary
checks. A separate probe then uses independent Unicorn architectural snapshots
of every source/generated instruction boundary in all 44 cases. Before native
unwinding, its 741 snapshots and expectations were frozen. Windows
`RtlVirtualUnwind` under Wine restores the expected RIP, RSP, all eight
nonvolatile general registers and all ten nonvolatile XMM registers in every
case. All 741 stack snapshots remain unchanged. This covers unwind operations
0, 1, 2, 3, 4, 5, 8 and 9, including multi-slot operands and frame pointers.

## Evidence and scope

Chapter: `evidence/20261108-prefetch-prologue-port/`.

| Artifact | SHA-256 |
| --- | --- |
| Candidate identity | `4fa2c3d28c7cbbd25b485c28fb2de4930f5d36a555c988a22ac9e66e5fa5d516` |
| Build receipt | `3a699f4bb8af9fd41d07385f9063867017773601d13365827bd4cb5a7fb6a7c8` |
| Core/composition/native verification | `bdb2645d32a0701e3960739c70b44e0282f0a77a1193d9e6e9f80885810bbfaf` |
| Complete frame-boundary verification | `33f6866103b00263a159ad3ec4886eed643fdd61aff0051c7b14b8cc238ab630` |
| Canonical joined audit | `6c95a233d0aa8d603ebeac24fd9466dfce7d1fbf3feece093c470a77343cc254` |

The original prefetch evidence is inherited from checkpoint 373. Original
broader EH policy still needs original-owner evidence; independent composition
of all five metadata families does not establish that policy. Language handlers
were not invoked. Native calls/resumption use classic NTA/T0/T1 hints; the
remaining predicate members have translation and metadata coverage. No
application installation or new benchmark result is claimed.

Nonuniform private parallel-list scheduling, original automatic Vect admission
and other substantive RE/ports remain open. This candidate stays isolated while
that work continues.
