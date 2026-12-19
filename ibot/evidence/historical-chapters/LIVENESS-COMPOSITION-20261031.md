# Original raw and normalized liveness — checkpoint 302

The apparent conflict between jump-table scratch selection and the earlier
DeVector results is resolved. Original jump-table promotion recomputes raw
liveness; DeVector explicitly normalizes it. The normalizer removes a live GP
parent when every proper subregister is dead, then expands the remaining live
bits through register aliases. A raw 64-bit parent bit can therefore remain
live after a MOV32 while its normalized form is dead.

Four fresh original owners match the new frozen full-bitset model with zero
gaps: all 774 alias masks for 387 nonzero register IDs, all 412 raw/normalized
instruction states and eight complete MC/CFG/profile states. The new checks
compare 460,168 register bits. Separately, the same model matches all 388 bits
in each of 239 previously saved DeVector states, adding 92,732 comparisons.
Those older comparisons are explicitly post-native reconciliation, without
rerunning any older owner.

Canonical evidence is
`evidence/20261031-liveness-composition/audit-01/contract.json`.
Comparisons SHA-256:
`c38237d2f8619f1217560101109fb796a789c149f5a1671811de5b412eb0cd6f`.
Product source 298, compiled core 241 and release r37 remain unchanged.
Optimizer applications remain paused while reverse engineering continues.

## Full alias masks and original metadata

The earlier 387 canonical-register queries remain a separate contract. They
map names to canonical keys; they do not alone describe the two full bitvector
arrays returned by builder method `2ea0c0` at slot `+5d8`.

The new model decodes proper-subregister delta lists directly from the pinned
original. Initializer `2b9080` binds the 24-byte descriptors at `17cae90`, names
at `17ca7a0` and signed delta lists at `17ca4d0`. These reuse the earlier
register metadata evidence rather than replacing its tables. Twenty-eight
selected original instruction descriptors supply explicit definition counts
and implicit uses/definitions for the tested data flow.

Selector one is modeled as the register plus all its proper subregisters.
Selector zero uses the independently retained public LLVM alias export as a
frozen hypothesis. Fresh original queries now verify every defined bit in
both masks for every nonzero ID: 774 masks, including vector, flag and extended
registers. Each returned bitvector has 388 bits in seven words; padding bits
are checked. This establishes the complete masks for this original backend,
beyond checkpoint 301's GP projections.

Invalid register zero is skipped by the original normalizer and the fresh
alias-query loop. Its descriptor's zero indices are not valid subregister
iterator requests. The extractor's initial attempt to traverse that invalid
row failed before native invocation and is preserved. The corrected extraction
skips it while retaining all 388 descriptors. Full liveness-state comparisons
still include bit zero.

## Original normalization and callers

The recovered whole normalizer is `33c750`, with per-state helper `33ca90`.
For each original block state and instruction annotation, it:

1. Scans the actual 31-member `GR64_NOSP` class and clears a live member when
   none of its proper subregister bits is live.
2. Collects the aliases of every remaining live nonzero register through
   original `73a9a0`, then unions those aliases into the state.

Original raw data flow remains `330010` / transfer `330e10`, with the actual
exit-policy byte zero in these controls. Definition masks use selector one;
register uses use selector zero. The independent model first solves the raw
CFG, then normalizes the resulting states. It does not feed normalized states
back through the raw fixed-point solver.

Canonical original DeVector entry `364520` contains both explicit
getter / raw-run / getter / normalizer sequences:

```text
364bc8 -> 81e840; 364bd0 -> 330010; 364bd9 -> 81e840; 364be1 -> 33c750
3652d1 -> 81e840; 3652d9 -> 330010; 3652e2 -> 81e840; 3652ea -> 33c750
```

The original region caller at entry `33cd70` also calls getter `81e840` at
`33ce5c`, then the normalizer at `33ce64`. These are bound from the real whole
CFG entries. Initial exploratory decompilations started at interior fragments
`33ce64` and `364be1`; their undefined incoming registers are retained and are
not whole-function evidence. Subsequent canonical-entry decompilations bind
to the selected original bytes.

Whole jump-table promotion `32c030` has the recovered raw getter/query path
at `32ccd3` and later raw rerun at `32ec2e`. Its closed normal CFG has no direct
call to `33c750`; that observation alone is not a claim about every transitive
indirect call. The fresh controls additionally show that its selected scratch
decisions agree with raw recomputation after an explicit earlier normalization.
It does not inherit the broader MOV32 availability seen in DeVector's
normalized annotations on these paths.

## Fresh raw-to-normalized controls

Each owner has a new 83-byte PIC source with distinct values/profile counts,
two destinations and real original source/lift/profile construction. The
existing real relativizer input is true, target promotion true and memory
promotion false. A genuine original analysis manager and cached-analysis
constructor run before the original normalizer. The observers only query
original alias APIs and registered `LivenessAnalysis` annotations.

| Definitions on destination paths | Raw parent at dispatch | Normalized parent | Later whole ICP |
| --- | --- | --- | --- |
| ECX32 on both | RCX live | RCX dead | No target scratch / no guards |
| RCX64 on both | RCX dead | RCX dead | RCX scratch / two guards |
| ECX32 on one path | RCX live | RCX live | No target scratch / no guards |
| EDX32 on both | RDX live | RDX dead | No target scratch / no guards |

All 206 raw and 206 normalized instruction states match every bit, including
non-GP registers. Whole ICP then matches the separately frozen complete
graphs, operands, profile counts, edge order and scratch decisions. It leaves
the three MOV32 controls unchanged and creates the predicted two guards for
the MOV64 positive. Final graphs contain fourteen blocks, twelve edges and
212 MC instructions. Twelve full table snapshots retain 3,072 bytes; all 48
named annotation queries agree.

## Ownership, prior-state reconciliation and boundaries

The original analysis factory selects its deleting destructor at vtable slot
zero. The optimizer-pass helper uses a different slot and is inapplicable.
That distinction was corrected during pre-native ABI review; the earlier
compile-only C/header and final pre-native plan are both retained. No original
owner had run when this correction was made. Final source, model, metadata,
packets and predictions freeze before all four original executions.

Each analysis finishes its original deleting destructor, followed by original
manager cleanup `331e20`. All twelve source functions and containing owners
complete original cleanup without unexpected exceptions. Real original
constructors and normalization code produce the liveness/annotation writes;
observers do not assign those fields, source MC/CFG, unknown global state or
original instruction bytes. Option records restore and source images/original
text stay unchanged. The extra analysis uses a null optional call graph and
contains no calls; call/interprocedural liveness is not inferred from it.

The new model's full 388-bit comparison against all twelve saved DeVector
snapshots matches 239 states. This extends the earlier 97-register check for
those saved cases and explains its whole-group results. The older oracle and
all native evidence remain unchanged. This reconciliation is labeled
post-native and is not relabeled as a prediction before those older owners.

GNU independently matches 4,697 selected original instruction boundaries.
Twenty-eight selected static-analysis ranges / 28,322 bytes bind to the supplied
`450c09e3…` DLL; cached executable metadata remains `fc5f7d3b…`, with no
whole-cache identity claim. Tooling is reused without installation.

The frozen model is SHA-256
`0214777a8dfc12bac548e8bda130cb6d0f286f4fb2ccad1c029bf620e0d80b72`;
metadata is
`2627b6c8353f060acb69ef179dee27d58fb8d69b882384e01dd2bb8d745f52d7`;
the executed C is
`8861ae41793547db820b56252d01eece63b8db7470fb4ff57e118543f4a81ace`.

Other exit/ABI policies, call and interprocedural effects, non-PIC/shared
tables, general output mapping direction and full frontend/main composition
remain open. The earlier memory-target assertion and held paths are not
retried. No whole main, new image-emission coverage, installation,
source/generated execution or optimizer application is claimed.
