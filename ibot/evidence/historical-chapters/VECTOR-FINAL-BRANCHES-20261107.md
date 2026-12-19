# Original vector output to branch repair — checkpoint 357

A fresh original owner now connects vector lowering and register rewriting
to the whole FixupBranches pass. The original repairs all three intermediate
conditional-target mismatches, reverses one condition and adds five jumps.
All 31 frozen checks match the independent source model. A planned second
whole-pass call reaches the same semantic state.

Canonical evidence is
`evidence/20261107-vector-final-branches/audit-01/contract.json`, SHA-256
`d100a8903c51f11ecc5b269463d2aaaa61e4ebd67307b4c1392c95fc08de1db0`.
The saved control-flow reading is `loop-control-02/contract.json`, SHA-256
`d00c06c165a00ab5a1741024aa089fa107c44126020657e9f2f5404bc8284a40`.

## Real generated graph, without supplied layout or edge edits

The source has returns 1637/1657, constants `13.0625+j/128` and profiles
`548*3803=2084044`, backedge 2080241. Source packet, compiled fixture,
conditional model and source closure are frozen before the first invocation.
The helper and caller workers complete, followed by original register
rewriting `7fd280`.

The fixture then constructs the known 16-byte FixupBranches pass, with real
vtable `1e742e8` and compiled print setting. It invokes the original whole
method `30cbe0` twice through that vtable and runs its original deleting
destructor. Both calls return the expected zero-error result.

The actual generated function has nine blocks and 136 MC instructions.
Its generated layout is already populated and is storage order 0..8.
The fixture supplies no replacement layout, fragment assignment, successor
order, profile words or branch instruction. This extends checkpoint 283's
supplied-stage tests with real outputs of the original vector pipeline.

The model frozen before invocation is conditional on that actual pre-fixup
graph and layout. It is the preserved original decision rule from checkpoint
283, rather than a table of observed output instructions. The all-field
comparison includes every normalized instruction/prime operand, successor,
Count/Miss pair, fragment and layout member.

## Three intermediate references await repair

Block numbers here are the captured storage indices. Before repair, late
frame entry/exit blocks are present in the CFG while three MC operands still
reference earlier destinations:

| Source block | Old MC target | Current CFG taken target | Original repair |
| --- | --- | --- | --- |
| 0: entry/count guard | 5: scalar restore | 6: scalar frame entry | Redirect conditional to 6; append jump to vector entry 7 |
| 3: vector exit/remainder test | 2: original return path | 4: vector restore | Reverse EQ to NE, swap successors/profile words, branch to scalar restore 5; fall through to 4 |
| 8: vector body/count branch | 8: body itself | 3: vector exit | Redirect conditional to 3; append jump back to 8 |

These are intermediate worker outputs. FixupBranches reconciles them with
the current CFG and physical layout before final code use. No host edit
supplies any repaired target or condition.

The original also appends jumps from block 4 to 2, 5 to 1 and 6 to 5 because
those successors are not physically next in the captured layout. The five
appends increase the function to 141 instructions. The one inversion uses
the original swap/reverse path and preserves the complete Count/Miss words
in their new successor order. All original blocks, labels, predecessor lists,
fragment IDs and layout entries remain unchanged.

After each whole-pass call, every conditional operand names its current
taken successor. The second pass changes no normalized semantics, including
the newly appended jumps. The observer records both whole calls and both
actual per-function calls for the vectorized caller, within 51 fixup records.

## Saved emitted loop-control behavior

A separate post-native reader matches 23 concrete instruction patterns in
the repaired snapshot. Original register descriptors, names and hardware
encodings are read from the pinned PE; no public-name guess is used to
interpret nominal 32-/64-bit register aliases.

For this eight-wide source:

- the entry compares the unsigned source count in R12 with eight; JBE selects
  the scalar path for counts at or below eight;
- the vector preheader computes `N - (N % 8)` through the captured unsigned
  division/remainder sequence;
- the canonical counter starts at zero and increments by eight with a
  32-bit ADD; the separate source index increments by eight with a 64-bit ADD;
- the repaired equality branch exits the vector body, and its explicit
  false-path jump returns to that body;
- vector exit restores the scalar induction from the rounded count and
  selects the original scalar remainder path or the vector restore/return
  path.

The 32-bit canonical comparison and 64-bit source-index arithmetic remain
distinct. This is recovery of the actual emitted control structure, not a
claim of application execution or equivalence for every 64-bit trip count.
The exact default block-reordering handoff is outside this connection: the
captured generated layout is used directly here.

The first post-native reader incorrectly required a unique `MOV RAX,R12`;
the preheader uses it before division and when reloading the count afterward.
That reader/source failure is retained. The corrected reader identifies both
uses explicitly and completes without replaying the native owner or changing
the frozen fixup model.

## Verification and remaining work

One first owner, its first native auditor and all 31 frozen checks pass.
Five complete fixup/eligibility/deletion flows contain 440 original
instructions, all matched by GNU decoding. Six selected cached static-analysis ranges,
1,749 bytes, match the pinned PE. The observer restores protections, handler
and TF after 84,505 faults / 84,500 paired steps plus five additional faults
within instructions. No capture record is dropped.

The source retains the explicit helper/cache/SSA composition of checkpoint
356. Whole-entry automatic triggering, complete default-stage composition,
broader typed recipes and independent implementation remain open. No prior
owner is replayed, no original output is forced, and no source/generated
application executes or is installed. Source 298, compiled core 241, release
r37 and all 45 protected inputs/products remain unchanged. No optimizer is issued.
