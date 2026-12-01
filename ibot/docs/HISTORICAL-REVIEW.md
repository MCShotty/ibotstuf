# Historical iBOT research review

The review indexed 240 task turns, including 234 from the original research
and recovery period. They reference the parity document and 77 technical
chapters. We recovered complete text for 65 technical chapters. The other
12 appear only in edits in the file-change records reviewed. The index
names them individually and records the byte count, SHA-256 and source
event for each complete chapter. The original source checkout, DLL,
kernel, captured graphs and compiled cores remain unavailable. The packaged
Intel DLL provides a separate reference for checking specific behaviors.
[Chapter index and receipts](../evidence/historical-chapters/index.json)

Checkpoint 478 recovered 53 chapters from recorded additions and their
subsequent edits. Each edit matched the preceding text at its recorded
line positions. The previously recovered CDSort chapter was also missing
a later clarification. Each of its 82 graph cases was invoked once and
included both disclosed backend paths. Checkpoint 478 compared another
recovered observation directly with the packaged build. The helper's
latch retained the same incorrect counter input in both builds. The
packaged build scanned all 17 lifted header instructions when passed a
null prior value. [Original CDSort chapter](../evidence/historical-chapters/CDSORT-20261031.md) · [Original helper chapter](../evidence/historical-chapters/VECTOR-UNREPAIRED-HELPER-20261108.md) · [Packaged helper replay](../evidence/intel-1.0.10072.1125/vectorizer-virtual-counter.json)

| Work reviewed | What the original record established | Status on the current reference |
| --- | --- | --- |
| Framed tails, saved-register prefixes, and inlining | The checkpoint 236 and 242 records describe the r35 and r37 frame and prefix work. Checkpoint 246 covers competing calls, instruction cursors, and live profiles, with 11,338 worker queries and 1,280 decisions checked. [Checkpoint 246](../evidence/historical-chapters/COMPETING-INLINE-FRONTIER-20261030.md) | The original pass entry ran through graph construction, scheduling, single-block cascading clones, and cleanup on 128 constructed inputs. Additional clone audits cover multiblock continuations and entry backedges. [Complete pass audit](../evidence/intel-1.0.10072.1125/inline-pass.json) |
| Exceptions, PE metadata, and unwinding | Checkpoints 247–261 cover handler dispatch, emitted scopes, typed FH4, source PE records, and metadata association. The checkpoint 252 chapter gives two complete old typed FH4 cases using the saved executable. [Checkpoint 252](../evidence/historical-chapters/TYPED-FH4-EMISSION-20261030.md) | The current DLL independently reproduced the historical typed catch bytes with supplied placements and matched complete FH4 output in controlled unsplit and split layouts. Its unsplit FH3 writer preserved zero cleanup-action RVAs. The old output images and unwind fixtures remain unavailable for a complete byte comparison. [Catch emission](../evidence/intel-1.0.10072.1125/fh4-catch-emission.json) · [Unsplit FH4](../evidence/intel-1.0.10072.1125/fh4-image-metadata.json) · [Split FH4](../evidence/intel-1.0.10072.1125/fh4-split-metadata.json) · [Unsplit FH3](../evidence/intel-1.0.10072.1125/fh3-image-metadata.json) |
| Splitting, alignment, and function placement | Checkpoints 262–282 cover compact alignment, split scoring, cache and execution-count ordering, CDSort, Pettis–Hansen, HFSort, random clustering, and user order. Checkpoint 271 matched 82 graphs and 1,064 merge scores. Its exact floating comparisons used the original scalar power primitive. [Checkpoint 271](../evidence/historical-chapters/CDSORT-20261031.md) | Native replays check split scoring, final remeasurement and rollback. They also follow CDSort, HFSort, Pettis–Hansen, seeded random and explicit function orders through native index assignment and the writer. The user-order replay starts with supplied file lines. [Optimization parity](OPTIMIZATION-PARITY.md) · [CDSort](../evidence/intel-1.0.10072.1125/cdsort-layout.json) · [Explicit order](../evidence/intel-1.0.10072.1125/user-function-order.json) |
| Branch repair, promotion, and profile arithmetic | Checkpoints 283–303 cover fragment-aware branch repair, duplicate and dynamic branches, table and register target promotion, profile arithmetic, and liveness. The checkpoint 286 chapter gives 24 whole pass calls, including zero and many-successor cases. [Checkpoint 286](../evidence/historical-chapters/BRANCH-EDGES-20261031.md) | Duplicate-successor repair, the dynamic-branch guard, and Count/Miss handling were independently checked in the current DLL. The other historical cases retain their earlier trial scope. |
| Vector lowering, register dependencies, and image emission | Checkpoints 304–360 cover vector admission, phi and edge handling, register changes, branch repair, and vector image emission. Checkpoint 357 records a complete pass that repaired three target mismatches, reversed one condition, and added five jumps. Checkpoint 375 separately retained a rejected helper path. [Checkpoint 357](../evidence/historical-chapters/VECTOR-FINAL-BRANCHES-20261107.md) | False-dependency analysis and edits have native replay through resolved callees. The serial de-vectorization and re-vectorization passes run through scheduling, edits, and counters with supplied analysis inputs. With Intel’s addition default, the forward pass reaches native cleanup with one explicit correction to the helper counter. The caller and helper use their own bound types. The original serializer preserves the verified call, literal and branch targets. [Callee analysis audit](../evidence/intel-1.0.10072.1125/false-dep-callee-pipeline.json) · [De-vectorization replay](../evidence/intel-1.0.10072.1125/devector-pass.json) · [Re-vectorization replay](../evidence/intel-1.0.10072.1125/revector-pass.json) · [Forward vectorizer metadata](../evidence/intel-1.0.10072.1125/vectorizer-default-pipeline.json) |
| Native LBR, miss data, and learner integration | Checkpoint 364 records the producer's architectural and legacy format gates, raw INFO transfer and the ETW payload. Checkpoint 376 preserves capture and native learner checks. Checkpoint 379 separates the global initialization on CPU 0 from capability on the sampled CPU. [Checkpoint 364](../evidence/historical-chapters/WINDOWS-LBR-PRODUCER-20261107.md) · [Checkpoint 376](../evidence/historical-chapters/NATIVE-LBR-V3-20261108.md) | The recovered producer chapter includes the scope of 794 historical emulation cases. Its later format-binding correction remains relevant to any new collector. The original kernel bytes, captures, and candidate binaries remain unavailable here. [Original pins](../evidence/retained-checkpoints.json) |
| Prefetch and unwind interaction | Checkpoints 372–378 cover prologue hint rewriting, unwind correction, metadata policy, and the shared list cursor. For the tested default sequential path, checkpoint 378 records source-address visitation and a shared index across functions. [Checkpoint 378](../evidence/historical-chapters/PREFETCH-SCHEDULING-20261108.md) | The full sequential prefetch pass matched the shared cursor, policy edits, and block filter in 320 native replays. On the packaged DLL the plain writer retained the source unwind offsets after hint edits. Wine reproduced the six earlier mismatches for the two 40-byte removal shapes at one base. [Prologue and metadata replay](../evidence/intel-1.0.10072.1125/prefetch-prologue-image.json) · [Unwind comparisons](../evidence/intel-1.0.10072.1125/wine-prefetch-unwind.json) |
| Early normalization, inliner order, and late cleanup | Checkpoint 380 reports eight original optimizer/emitter runs, 64 stage snapshots, and 28 late empty-block removals and edge forwards. The precise controls and count-model qualifications are recorded below. [Checkpoint 380](../evidence/historical-chapters/NORMALIZED-INLINE-STAGES-20261108.md) | Native NOP removal, normalization, and inlining on the same constructed function reproduce both visit orders. The historical output images and graphs retain their earlier identities. [Integrated replay](../evidence/intel-1.0.10072.1125/inline-early-cfg.json) |

## Checkpoint 380 corrections

The earlier reconstruction labeled the two vectors as before and after.
The recovered chapter records two different source fixtures. After early
normalization, the MOV control kept block 13 and visited calls in order
`15, 4, 22`. The NOP input lost block 13 and visited calls in order
`22, 4, 15`. Each sequence is the later inliner's visit order for that
input. [Corrected observations](../evidence/retained-checkpoints.json)

All eight original visit orders matched their predictions. The first four
runs still exposed twelve incorrect predicted CALL count vectors. The
refinement used recorded incoming edge weights and binary64 scaling.
Four later owners each froze their predictions before execution, and all
twelve later CALL count vectors matched. The late cleanup comparison
used captured graph states, with branch expression bodies outside the
assertion. [Original checkpoint notes](../evidence/historical-chapters/NORMALIZED-INLINE-STAGES-20261108.md)

The old verifier stdout reports the recorded canonical audit digest and a
successful root manifest check for 196,141 entries and 132,751 unique file
identities. I matched those values to the previously saved pins. The audit
file and original filesystem are unavailable for an independent rerun.
[Recorded verifier receipts](../evidence/historical-chapters/index.json)

## Initial checks on the official reference

At the initial review, the installer, extracted DLL and both reconstruction
archives matched their recorded SHA-256 values. Four offline graph regressions
passed and the 23-site dispatcher audit regenerated its saved JSON byte for
byte. Later comparisons appear in the parity document. [Optimization parity](OPTIMIZATION-PARITY.md)

The newly verified worker selects empty instruction vectors, copies both
profile words during forwarding, and calls branch repair for duplicate
successors or rewritten links. Ordinary duplicate collapse stores a single
successor. It adds known counts as 64-bit words, propagates the all-ones
unknown-count sentinel, and sets the merged miss count to zero. The
dynamic-branch path can retain the edges. The audit binds these statements
to six original byte ranges and compares all 388 instruction spans with
two disassemblers. [CFG repair audit](../evidence/intel-1.0.10072.1125/cfg-repair.json)

This exposes two limitations in the first offline model. It handles NOP
blocks within normalization and it leaves duplicate edges intact. An
Intel-compatible port needs separate NOP removal and guarded duplicate
repair while preserving Count and Miss through forwarding.
