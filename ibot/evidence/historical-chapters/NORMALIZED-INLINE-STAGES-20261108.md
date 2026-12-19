# Original normalization and inline scheduling — checkpoint 380

Eight fresh complete original optimizer/emitter runs connect first source
normalization, actual inline scheduling and second normalization on the
resulting cloned graphs. Removing a NOP-only block changes which CALL receives
each live callee profile. The late pass removes empty blocks created by cloning
and layout. This validates checkpoint 197's ordinary scheduling witness through
the real full pipeline. Source298/core241/r37/protected46 are unchanged; no
optimizer is packaged or issued.

## Actual scheduling effect

The owned caller reserves 40 bytes, calls one loop leaf at offsets4,15,22,
and has a targeted two-byte block at13. One source uses two NOPs there; the
control uses MOV EAX,EAX. Original factories create no-handler metadata,
functions and CFGs. Profiles enter through the original raw-profile map and
normal application routine. No function/block Count or MC/CFG output is
assigned by the fixture. The existing borrowed metadata-map/preparation-guard
input boundary is retained and restored; this is not a public application
frontend invocation.

| Source | Blocks after first NormalizeCFG | Actual CALL order |
| --- | --- | --- |
| NOP block | 0,15,22 | 22,4,15 |
| MOV control | 0,13,15,22 | 15,4,22 |

All eight CALL orders were predicted before execution. Source CALL expressions
are bound before the passes; the observer forwards the original builder's
actual is-call query and records each site's live callee state.

The first four complete owners expose two initial count-model errors. Sampled
repair uses recorded incoming edge weights rather than inventing the omitted
leaf entry-to-loop fallthrough. Repeated scaling follows binary64 rounding,
rather than exact integer-ratio arithmetic. Their12 mismatching pre-native
CALL count vectors and final count predictions remain frozen unchanged.

A source-only refinement imports the previously recovered
`profile_count_contract.py` and reads no native output. It explains those
owners. Four distinct later owners freeze that refinement before execution;
all12 later CALL snapshots, actual clone loop/exit count vectors and final
standalone callee counts match their frozen predictions.

For caller Count211, the successive callee function Counts are634,423,212,
and loop Counts1,675,1,117,559. Clone loop/exit Counts are557/211,557/211,
556/210. NOP removal changes which CALL gets the first and last profiles.
The final callee has function Count1 and block Counts0,2,0. Its continuation
still removes211 at the last site; no clamp repairs the rounded clone exit210.

## Both normalization stages

The guard/TF observer snapshots eight real dispatcher positions: after
RemoveNops, before/after first NormalizeCFG, before/after the inliner, after
SplitFunctions, after whole FixupBranches and after second NormalizeCFG.
Eight owners provide64 stage snapshots,128 function graphs and24 source CALL
observations. Late normalization removes three empty cloned return blocks
per NOP owner and four empty blocks per MOV owner, where layout also empties
a cloned entry. All28 removals and28 edge forwards match the recovered single
physical scan applied to the captured post-fixup graphs. Retained Counts,
ordered predecessors/successors, edge Count/Miss words, physical/layout
membership and instruction opcode sequences agree.

Those captured graphs are inputs to the late composition check; complete
output geometry was not a frozen prediction. Branch-expression bodies were
not copied, so this comparison makes no independent operand-target assertion.
Every private emitter returns. All48 declared source-prologue RtlVirtualUnwind
checks pass. Source/generated application instructions and handlers do not
execute. Original source/text, protections, builder vtable and complete
enclosing/source/output destruction are checked.

## Binding, failures and scope

The observer visits456 main-dispatcher PCs. Ten closed normal-flow bodies
connect the dispatcher, normalization, inliner, clone/count adjustment and
sampled-profile repair. GNU matches3,777 selected boundaries; seven selected
cached static-analysis ranges total15,345 bytes and match the pinned Intel DLL. Cached
whole-file import metadata still differs as recorded earlier; this is
selected-memory identity.

One earlier owner stops before main: its observer wrongly requires a CALL's
total operand vector to contain only one element despite source annotations.
Its exit, incomplete stdout and decoder failure are preserved. The revised
observer allows annotations and uses distinct profiles. A failed auditor's
stdout/stderr assumption is separately preserved and corrected. No original
owner or frozen model is replayed or edited. No original opcode, RIP, return,
arithmetic flags or optimizer results are forced. Default pass selection stays
unchanged. Broader default/promoted/EH integration, automatic whole Vect, PIC
relocation context and other substantive RE/ports remain open.

Chapter: `evidence/20261108-normalized-inline-stages/`.

| Artifact | SHA-256 |
| --- | --- |
| Final frozen model/source | `0c3c4185cf1d2914252423e6aeaa45fc8257d9898b0e4a2cbe1beabcd88f8d4c` |
| Original stage/count audit | `aadd65b25f07d38a8ee1b2d29f4bc816d265528a31b5a0e0c9ebe53f52b55408` |
| Original byte/flow audit | `d4eb1dc30547aad7a574664567e37fc74f3a4338e1874dbd7f55a7a5f9f41b4f` |
| Canonical audit | `8c31fb2e61072bd7892d38011f7d71d1633606274e6f420191d0497a26113ee2` |
