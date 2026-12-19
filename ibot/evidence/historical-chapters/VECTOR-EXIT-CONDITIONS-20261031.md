# AngelFireVect exit conditions and first admitted preparation — checkpoint 305

Checkpoint 306 explains the preparation null row, recovers original interleaved
access descriptors/defaults and reaches helper IR setup with a fresh array
source. See `VECTOR-PREPARATION-20261101.md` for that evidence and its distinct
original helper failure. The checkpoint-305 observations below are unchanged.

A source with a runtime loop bound now passes the original vector worker's
symbolic-maximum and exact-count requirements, completes its deeper analysis,
and enters preparation. The original then faults at `80f3aa`, reading through a
null pointer. It does not reach LLVM code generation or machine lowering.

The preceding rejection is also explained and predictively checked: the
private count solver's `7fa2e0` fallback explicitly rejects a constant right-hand
bound. A fresh constant-bound control matches all fourteen fields of the
prediction frozen before its run. This is a restriction of that fallback,
not a claim about every constant-bound loop in every original context.

Evidence: `evidence/20261031-vector-count-producer/`.
Canonical audit: `audit-02/contract.json`.
Comparisons SHA-256:
`a8888a5e7fe8adb0f1a5096b52edccb60f97ed046d6c49fd6a8d8b568c682c5e`.
Product source 298, compiled core 241 and release r37 remain unchanged.
No optimizer application is issued.

## The count analysis's actual inputs

The count path receives the original source loop and BinaryBasicBlock. Its
exiting block and latch are the same source block in these controls, with the
captured source BinaryFunction as owner. `30fdc0` finds the corresponding
AbstractBlock. The conditional branch's AbstractInstruction carries the actual
source JCC MC pointer. Its third operand supplies the condition value, whose
reaching EFLAGS definition identifies the source compare.

This identifies the source-loop/AbstractInstruction bridge. The synthetic LLVM
function named `main`, constructed elsewhere by the pass, is not the source
loop object supplied to this analysis. The matching upstream ScalarEvolution
algorithms do not establish an LLVM Function or LLVM Loop printing ABI for
these private objects.

The recovered decision chain at `7faa30` is:

1. Require a latch. If the exiting block differs, require the relevant
   dominance relation.
2. Analyze the source block's branch using builder slot `6d0`; require the
   returned conditional MC instruction and builder slot `18` to accept it.
3. Find its AbstractInstruction by the source MC pointer. Require at least
   three operands, and the selected condition value's kind to be 29 (`1d`).
4. Obtain EFLAGS ID 28 through builder slot `518`. Require that key in the
   condition's reaching-definition map, and require builder slot `740` to
   recognize the associated compare.
5. Invoke `7fa810` to obtain an exit limit.

All three fresh controls pass these selected source/condition checks. None
takes the early `7faca9` failure path. The initial hypothesis that branch
discovery or the EFLAGS association caused the count failure is excluded for
these controls.

Slot `740` resolves to `7a0fa0`, which tail-dispatches to `2e5770`. The bounded
opcode domain is `4e6..509`, with a 36-byte index table, a single target
`2e5796` and an AL-one return. The source immediate `CMP64ri8` (`4fd`) and
register compare are accepted. The full 36-opcode membership statement is
static; it is not presented as 36 new native method calls.

## Constant-bound fallback versus runtime bound

The complete function entry is `7fa2e0`. It collects the relevant compare
association, requires one result, derives and possibly inverts its condition,
gets the two operand SCEVs, promotes their widths and handles operand order.
Its selected fallback then requires the appropriate exit-control input.

At `7fa55f`, it tests the right SCEV's 16-bit discriminator against zero,
the constant class. If that succeeds, `7fa56a` branches to `7fa5fb` and builds
a CouldNotCompute exit limit. Otherwise, the converted predicate at `7fa58a`
must equal 33 (`ICMP_NE`). It constructs the operand difference and calls
`7f9fb0` to solve the exit distance. The surrounding optional-cache path in
`7fa810` remains a distinct source of exit information.

`native-exit-condition-01` uses a constant bound of 32, new constants and
profiles, a dependent helper and a surviving induction result. It verifies
the source/AbstractInstruction/EFLAGS bridge and returns normally with the
earlier count rejection. Its 24 selected records are observational; it does
not capture the deeper `7fa2e0` operand checks.

`native-runtime-bound-01` takes the bound from the source's second integer
argument, saves it in R12 across calls and compares full-width RBX against
R12. Three saved registers plus a 32-byte shadow area maintain the source
Win64 frame alignment. Its private fixture never executes that source as an
application. New constants, returns and real profile inputs are frozen before
the original pass is called.

The runtime control observes a left AddRec SCEV (8), a right Unknown SCEV (15)
and converted predicate 33. It does not visit the constant rejection. Its
symbolic-count predicate returns false for CouldNotCompute; `801580` runs,
its two deeper solver results return true, and it returns AL one. The stored
analysis flags become `01 00 00 00`. Admission then obtains an exact count and
returns true at `31e02f`. The two raw analysis counters captured at `802636`
are one and sixteen; these are not relabeled as vector lanes or trip counts.

`native-constant-gate-01` preserves the runtime control's source frame and
observer but supplies a new constant bound of 40, new literals/constants and
new profiles. Before invocation, its prediction and receipt bind:

- right SCEV class zero and the selected constant rejection edge;
- absence of predicate conversion and exit-distance solving on that path;
- CouldNotCompute class 16 and no deeper `801580` analysis;
- false admission/worker result, unchanged source IR, no lowering, error zero
  and normal owner cleanup.

All fourteen prediction fields match. The left SCEV is again AddRec (8), the
right SCEV is constant (0), and the captured execution includes `7fa56a` and
`7fa5fb` while excluding `7fa58a` and `7f9fb0`. No prediction is changed after
execution. The first two owners' findings remain expressly observational.

## Newly reached preparation fault

The runtime control reaches the call to `80ed00` at `31e0c2`. It then reports
an original access violation at `80f3aa`, with RCX zero. The pinned bytes are:

```text
80f3a6  MOV RCX,[RBX-18h]
80f3aa  MOV ECX,[RCX]
```

This establishes a null pointer loaded from preparation's working record.
The producer and required representation of that record are not yet resolved.
The observer does not rewrite the original RIP, instructions, SCEVs, flags or
analysis results to continue past the fault. Its guarded-page handling only
records boundaries and manages its own tracing state.

The failed owner retains exit code 81, its full source/input freeze, 68
selected decisions and 5,085 watched instruction boundaries. It has no
normal pass return, final preservation check or normal owner cleanup. Those
post-call mechanical properties remain unverified for that owner; it is not
counted as a completed transformation or passing whole run.

The two normal owners release their objects and preserve original TEXT,
source bytes/constants, source MC/CFG and the compiled disabled Vect default.
Across all three owners there are 129 selected decisions, three acceptances
of the four source filters, one deeper-analysis/admission positive and zero
lowering calls. The two coverage-equipped owners yield 7,808 boundary
observations / 5,226 distinct boundaries. Coverage is limited to watched
original pages, not a census of the whole pass or all callees. There are no
source/generated application calls, emission or installation.

## Static binding and retained corrections

Twelve complete normal-flow bodies contain 1,126 instructions. Preparation
`80ed00` separately has 722 closed normal instructions; only its fault slice
is included in the newly selected static/captured-byte union. GNU matches
5,790 selected instruction boundaries. Forty-two selected cached ranges /
25,707 bytes match the supplied original PE. Cache receipt:
`f4bca7b3bb84a3acf4b787b7ab20db79df57b92b3c4c88f2a9eb93291a84ee27`.
The cached executable's differing metadata and the selected-range scope are
explicit; no whole-cache identity claim is made.

An exploratory walk guessed entry `7fa2f0`, which is inside an instruction.
Its apparent normal-flow closure is not function-entry evidence. That artifact
is retained and excluded. The canonical `7fa2e0` entry is bound by direct
callers and the captured original instruction pointer; its full decompilation
replaces the earlier `7fa3b5` interior fragment for semantic interpretation.

The initial audit passed its comparisons but displayed a hard-coded count of
17 semantic checks. Canonical `audit-02` explicitly compares the complete
fourteen-field frozen prediction and derives the count. It reuses the unchanged
passing static/GNU/decompiler artifacts byte-for-byte, without new original calls
or repeated disassembly/decompilation. The earlier receipt and correction are
retained. All older owners, models and held paths remain unchanged.

Next, recover the preparation record's producer and the original provenance
it expects at `80f3a6`. Actual vector preparation completion, LLVM generation,
machine lowering and the independent port remain open.
