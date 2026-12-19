# Original PIC jump-table promotion — checkpoint 296

The original whole `IndirectCallPromotion` pass now runs on real code-derived
PIC tables. Across 33 first source owners it creates 28 guards and 28 new
blocks: thirteen index transformations and one transformation that compares
the computed target against memory. Twelve index transformations match the
guard, graph and profile predictions frozen before their runs. The other two
transformations are explicitly observational discoveries.

The target path differs substantially from the public LLVM reference. Two
failed transformation models, their saved predictions and all native outputs
remain intact. This checkpoint does not report a complete fresh model pass.
Product source 298, compiled core 241 and release r37 remain unchanged. No
optimizer application is issued.

## Evidence and admission

Canonical audit:
`evidence/20261031-indirect-table/evidence-audit-01/contract.json`, status
`verified-with-retained-prediction-gaps`. Its observation digest is
`f81d36574a2b5cb59a5411d10395a1a64a3a809802995dda2ea541be82480e33`.

| Native family | First owners | Index changes | Memory-target changes | Unchanged | Guards |
| --- | ---: | ---: | ---: | ---: | ---: |
| original-01, first frozen model | 14 | 8 | 0 | 6 | 15 |
| original-02, separate frozen refinement | 14 | 4 | 0 | 10 | 9 |
| original-03-observation | 4 | 1 | 1 | 2 | 4 |
| original-04-defined-index | 1 | 0 | 0 | 1 | 0 |
| Total | 33 | 13 | 1 | 19 | 28 |

Each owner uses original source construction, automatic disassembly/table/CFG
production, real profile insertion and profile application. The fixture then
calls the original collector and whole virtual method `32c030`. Pass allocation
and container initialization reproduce the actual main caller at
`166890..166a21`; the original deleting destructor runs. The bridge assigns no
function/block count, index, phase flag, CFG edge, table entry, MC instruction
or optimizer annotation. Named annotation APIs in the last five owners only
read existing state. Registered option values are supplied before use and
their complete saved records are checked after restoration.

All 99 source functions, 33 whole-pass calls and owner lifetimes complete with
no recorded original C++ or other exceptions. The audit binds 99 complete
0x100-byte table snapshots, 294 table-entry views, 70 merged candidate records,
94 candidate indices, 135 final graph blocks and 130 edges. Source code/text,
source protection, options and guards restore. No owner is rerun.

The selected original code has 9,725 independent GNU instruction-byte matches.
The existing read-only static-analysis database matches the supplied DLL in all 23
selected ranges / 41,011 bytes; see `cached-memory-03/binding.json`. Its different
cached executable metadata hash is retained. There is no whole-cache identity
claim or native instruction census. The pinned original remains SHA-256
`450c09e3a7268dd6ccffdb0afed69c36af42ad650daee8777e8adfca9182a454`.

## Intel defaults and separate gates

| Original registered option | Value field RVA | Initialized default | Constructor RVA |
| --- | --- | --- | --- |
| `icp-jump-tables-targets` | `215ce00` | true | `1f5440` |
| `icp-for-jumptable-by-target` | `215c510` | false | `1f5850` |
| `icp-for-jumptable-by-memory` | `215c6d0` | false | `1f5740` |
| `icp-jump-tables-always-aggressively-by-index` | `215d320` | true | `1f5b90` |
| `icp-old-code-sequence` | `215c028` | true | `1f5330` |

The first initializer clears its field during construction, then finally
writes one. Reading only the initial clear, or taking the public reference's
false default, gives the wrong Intel default.

`icp-jump-tables-targets` admits a PIC table to target collection. It does not
force target-mode code generation. Intel's `ByTargetOrIndex` annotation chooses
between comparing indices and comparing destination addresses. Target mode
then has its own disabled-by-default gate. In the five annotated controls,
`JTIndexRegByTarget` is zero. The later target-mode path also requires the
memory option when this register is zero. Enabling the target option alone
does not produce a transformation in those controls.

The native option reads also bind the existing policy: minimum block count
100, maximum three selected targets, 99% top-callsite marking, 5% of total
table branches and 30% of remaining branches. Eligibility is inclusive at
100, 5% and 30%; the corresponding below-boundary controls are retained.
Live flags veto guard insertion. The initialized pass selector is all (3).

## Candidate collection and index transformation

Original collector `325220` returns 72-byte callsite records. Destination
symbols identify actual case blocks. Each record contains its destination's
full count and misprediction count plus an owned vector of table indices.
Repeated destination entries merge their index vectors without repeatedly
adding the same shared branch count. The original `3316c0` destructor frees
these vectors and clears the result header.

For the admitted controls, ranking is count descending, number of associated
indices ascending, then misprediction count descending. Both count ties and
the priority of index-vector length over mispredictions are exercised. Full
ties that depend on symbol pointer order are outside these controls.

With distinct eligible indices, Intel selects its aggressive index path.
The original input is:

```text
AND ECX, mask
LEA RDX, table
MOVSX RAX, DWORD [RDX + RCX*4]
ADD RAX, RDX
JMP RAX
```

The original index generator, builder slot `+970` / entry `7adf20`, emits
64-bit RCX/immediate comparisons and equality branches to the original case
symbols. Immediate shortening produces `CMP64ri8` in these controls. It moves
the LEA/load/add sequence into the indirect fallback, leaving the AND before
the first guard. Case blocks and source table entries retain their identities.
New blocks retain the dispatch's original input offset 17.

Original rewrite `32aaf0` and CFG repair `32b860` create and connect the blocks.
Taken edges carry the promoted destination's count/mispredictions; fallthrough
edges carry the remaining count and zero mispredictions. The fallback receives
the original successor list and subtracts promoted counts with saturation.
Its block count is the remaining count. The audit verifies the full predicted
graph for the twelve predictive index changes, including predecessor
multiplicities, source offsets, original labels and exact prime operands.
The thirteenth index change is retained as observational evidence.

## Observed target comparison through memory

`original-03-observation/observe-target-memory-on` supplies four entries
`[A,A,B,B]`, counts 57,000 / 43,000 and mispredictions 37 / 41. It enables the
original target and memory options without supplying a memory profile. The
named native annotation reads show:

```text
JTIndexReg = RCX (0x36)
JTIndexRegByTarget = 0
ByTargetOrIndex = 1
AggressivePromotionByIndex = 1
DoICP = 1
```

The whole pass creates two guards and two new blocks. It retains the original
target calculation before the guards. Each guard uses `CMP64rm` to compare
RAX against a RIP-relative memory symbol, then an equality branch to the
original case. The symbols use Intel's `FunctionDataOfSymbol0x` naming path;
the original pass creates them. The final fallback retains `JMP RAX`.

The first taken edge carries 57,000 / 37, its fallthrough 43,000 / 0; the second
taken edge carries 43,000 / 41 and its fallback zero. Both fallback case edges
become zero. Shared table entries do not divide or duplicate these weights in
target mode. The original table and its profile storage retain their values.

The paired fresh controls establish that memory-off/target-on and
memory-on/target-off remain unchanged. A distinct-index table still selects
index guards when both options are enabled. The option name is not evidence
of memory-profile-guided target selection: no memory profile is supplied.
Materialization of the new function data symbols during emission remains open.

The additional fresh source control makes each case define ECX before
returning. `JTIndexRegByTarget` still remains zero and the memory-disabled
target path remains unchanged. This does not establish the complete register
selection rule or a successful register-target transformation.

## Retained failed predictions and auditor corrections

The first frozen model predicts target transformations for three duplicate
cases without the separate Intel target-mode gate. The completed first-model
audit retains six actual graph comparison gaps. Its eight extra unconditional
diagnostic-counter assertions are also retained: those counters increment
only inside the original verbosity branch. Two earlier auditor implementation
failures and their executed source/process logs remain preserved.

The separate policy model is explicitly authored after original-01. Its replay
of that family's retained outputs passes; this is not a pre-native success.
Before original-02, the new source/profile inputs, return constants and policy
predictions are frozen. Four index transformations and five negative controls
agree. Five predicted target transformations still remain unchanged, retaining
ten graph comparison gaps. The zero target-register / memory gate explains
the missing condition; neither frozen model is rewritten.

The final five owners explicitly declare observational discovery and do not
claim a complete transformation prediction. The defined-index control also
retains one stale auxiliary candidate-offset prediction (25 versus actual 27)
from its inherited six-byte case spacing. Its actual eight-byte code cases,
packet bounds, table addresses and native CFG are independently bound. See
`evidence-audit-01/retained-auxiliary-prediction-gap.json`.

## Remaining work

The successful register-target form and complete register-availability rule
remain open. So do memory-profile-based hot-index selection, non-PIC/shared/
multi-label tables, broader EH/CFI composition, original full-main scheduling
and production integration. The next connection is promotion followed by
ordering and private emission, including the new function data symbols used by
memory guards. This checkpoint does not emit, install or execute generated
code and does not issue an optimizer application. The separately held
AngelFireVect transformation, public chained CALL-gate installer and unknown
Windows LBR Reserved interpretation are not retried.
