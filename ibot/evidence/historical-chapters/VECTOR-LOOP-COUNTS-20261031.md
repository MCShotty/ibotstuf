# AngelFireVect loop-count prerequisite — checkpoint 304

The original vector worker requires LLVM ScalarEvolution to derive a symbolic
maximum backedge count, then requires an exact backedge count later in admission.
Its early failure value is `SCEVCouldNotCompute`, not an empty vectorized result
or a disabled safety switch. Both new source-owned controls pass the four
pre-transformation filters and stop at the first of these loop-count checks.
Neither enters the deeper loop-analysis body or machine lowering.

This checkpoint also fixes a concrete research-fixture error: the previous
fixture erased the payload's floating-point constants while initializing its
page and restored only function bytes. The new fixture preserves and checks all
256 constant bytes and the entire source page. Correcting that error does not
resolve the loop-count rejection; the two facts are kept separate.

Evidence: `evidence/20261031-vector-analysis/`.
Canonical audit: `audit-02/contract.json`.
Comparisons SHA-256:
`6a31ad77e1e67bbc1fd0cca8efd97a1d113c825d9cdbc4019570aac52bbe556a`.
Product source 298, compiled core 241 and release r37 are unchanged.
No optimizer application is issued.

## Original loop-count and admission contract

The supplied DLL identifies its LLVM build as
`19.1.0-rc4 (c90d6ba892006c2979777026d67ed90d57f50d54)`.
That commit was unavailable at the public raw-source URL (HTTP 404). The named
upstream `llvmorg-19.1.0` release is retained as a comparison reference, with
source URLs and hashes. It is not represented as the private revision's source.
The following identifications use matching original control flow, member
accesses and expression discriminators as well as the reference implementation.

| Original RVA | Matched operation / original observation |
| --- | --- |
| `418f30` | Return the ScalarEvolution context's `CouldNotCompute` singleton at `+40` |
| `40ddf0` | Test a SCEV's 16-bit discriminator at `+18` against 16 |
| `419f20` | Unsigned minimum across mismatched types; widen operands and select ordinary UMin (11) or sequential UMin (13) |
| `7fb990` | Obtain/cache a loop's backedge-taken information, with predicated-cache fallback |
| `7fb4c0` | Lazily combine computable per-exit symbolic maxima; cache at information `+80`, or return `CouldNotCompute` if none |
| `7fbf80` | Obtain the symbolic maximum backedge count, cache at wrapper `+80`, and register returned predicates |
| `7fb730` | Exact backedge count: require complete exit information, a nonempty exit list and a unique latch; combine exact counts |
| `7fc090` | Obtain the exact count through `7fb730`, cache at wrapper `+78`, and register returned predicates |

The exit-record stride is `60` hex. The symbolic maximum is read at record
`+18`; the exact count is read at `+8`. The exact-information completeness byte
is `+78`, distinct from the wrapper's exact-count cache at its own `+78`.
These different owner layouts must not be conflated.

Constructor `800e90` initially clears its analysis flags. It requires an
innermost source loop and exactly one predecessor of the header outside the
loop. At `8011bb` it obtains the symbolic maximum, then calls `40ddf0` at
`8011c3`. A `CouldNotCompute` result skips `801580` and leaves analysis `+28`
false. Otherwise `801580` runs, and its actual Boolean result is written to
that flag at `8011d4`. the static decompiler's inferred void signature is insufficient here.

Worker admission `803b60` first requires preparation `803be0` to return true.
It obtains the original-owned cached analysis through `7fd110`, then requires
`analysis[28] != 0` and `analysis[2b] == 0`. Only after those gates does it merge
the wrapper state, query `7fc090`, and require the exact count not to be
`CouldNotCompute`. Worker `31df40` tests this result before its literal-eight
planning and transformation stages.

These are observed original prerequisites. Their presence does not establish
that changing the compiled Vect default, bypassing a predicate or supplying a
fabricated count would reproduce the original transformation.

## Two first executions with corrected source ownership

Both preparation records, source closures, packets, DLLs and research fixture
executables are frozen before the original is invoked. The pre-native contract
covers source/constants preservation, original TEXT, option default, cleanup,
and absence of application execution, emission and installation. Admission
results are expressly observational rather than pre-native predictions.

`native-indexed-init-01` uses 64-bit XOR/INC induction, three explicitly
initialized SIMD inputs, an induction-indexed byte store, sixteen helper RIP
loads, fresh float constants and real branch/call profile inputs. Its trip count
is 24. The extended packet supports 256 bytes per function; this source's caller
is 129 bytes, so it does not silently fit the older 128-byte assumption.

`native-dependent-liveout-01` is a different source owner, with new constants,
return literals and profile weights. Its helper consumes XMM0 through sixteen
scalar multiplies rather than simply overwriting it with loads. The induction
value survives the loop in RAX. This distinguishes the helper/input and surviving
output hypotheses without rerunning or altering the first owner's source.

Both controls produce the same selected decision sequence:

1. `317940`, `318f10`, `3181a0` return true; rejection predicate `319bb0`
   returns false. The whole original worker is entered.
2. Preparation `803be0` returns true, and the outside-predecessor count is one.
3. At `8011c8`, the returned SCEV is readable, its first 24 bytes are zero,
   and its discriminator is 16. The actual predicate result in AL is one.
4. `801580` is never entered; all four initial analysis flag bytes remain zero.
5. Admission returns false. Worker DIL is zero before its return instruction
   `MOVZX EAX,DIL`; the incidental captured RAX value at that boundary is not
   the worker's Boolean return.

All 22 selected decisions agree with this post-native reconstruction. The two
whole passes return normally with error zero, release their owners and preserve
the original TEXT, source MC/CFG, constants and source payload. There are 4,738
guard faults / 4,734 paired steps across seven pages per owner. There are no
source/generated application calls, emission or installation calls, positive
transformations, or deeper analysis/lowering calls.

Twenty closed normal-flow bodies contain 3,192 operations; calls are not
implicitly included. GNU independently matches 3,213 selected instruction
boundaries. Eighteen selected cached memory ranges / 13,362 bytes match the
supplied original PE, including the LLVM version literal. Cached-memory receipt:
`e1a295634be5b8e3bc4d8f0d0adbdacef81b9647050bc1e80f5f5fc3673b07fb`.
The differing cached executable metadata is retained, without a whole-cache
identity claim. A downstream alias-dispatch body's exploratory unresolved
switch is excluded from these closure counts.

## Older owners and retained qualifications

The four older exploratory transformation owners are not all failed runs.
The two 32-bit cases exit 81 and remain incomplete; one captures an original
access violation at `411379`. The two 64-bit controls complete normally and
leave source IR unchanged. The later wide control already captures admission
AL zero, analysis flags zero and worker DIL zero. None captures lowering.
Their exact source versions differ and are checked individually.

These four exploratory owner trees were outside the completed checkpoint
192/193 seals. They are now copied byte-for-byte into `retained-prior-owners/`
and validated against their own input, executable and source hashes, without
reruns or an invented prior-seal claim. The initial audit's assumption that
they were root-manifest entries produced a retained KeyError in `audit-01`;
`audit-02` makes that preservation distinction explicit. This changes no native
result or frozen input.

Early exploratory labels such as “LLVM type” or “loop output” for this singleton
were incorrect. The bound contract is ScalarEvolution's failure to compute a
loop backedge count. Changing initialized FP inputs and a surviving register
output did not fix that prerequisite. The origin of the uncomputable count in
the lifted loop remains open; the next investigation must inspect the actual
lifted induction and exiting condition before trying further source variants.

Actual optional vector transformation, its complete planning/lowering semantics
and the independent implementation remain open. This checkpoint closes the
specific rejection path and repairs the research fixture; it does not complete
AngelFireVect parity.
