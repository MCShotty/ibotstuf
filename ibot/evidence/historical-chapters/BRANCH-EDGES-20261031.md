# Original zero and many-successor branch repair — 31 October 2026

Checkpoint 286 verifies the original whole FixupBranches pass with explicitly
supplied zero, three and four-successor stage inputs. All twelve first native
source-owner processes complete. Canonical audit-02 matches every unchanged
prediction saved before execution: 24 whole calls, 72 function calls, 213
decisions and twelve semantic fixed points.

Product source 298, compiled core 241 and release r37 remain unchanged.

## Original behavior

The per-function worker calls the original branch analyzer first. When analysis
succeeds it removes the analyzed unconditional jump, then queries the next
block and the successor count. One and two successors enter the previously
recovered repair rules; zero or more than two enter neither rule.

That ordering is observable in all four selected unconditional-jump controls:
the source-owned JMP disappears despite the explicitly supplied zero, three
or four successors. The worker does not recreate it for these counts.
The six selected zero-successor controls and six selected many-successor
controls match complete instruction, successor and Count/Miss state.
Conditional instructions remain for the selected zero/many-successor blocks;
RET remains for the selected return blocks, including explicitly added edges.
Changing which target is physically next does not bypass the successor-count
dispatch. A fragment-separated control follows the same ordering.

These are explicit component stage states. Extra edges on a direct branch or
RET are not presented as automatically lifted jump tables or as source-valid
applications. No generated code is emitted or executed.

## CFG producers and predecessor multiplicity

Every input instruction array belongs to an actual original lifted function;
there is no borrowed MC storage, inserted opcode or synthetic iterator.
The controls use two original APIs to supply their CFG inputs:

- `addSuccessor`, `0x2a16d0`, appends the target and its full Count/Miss pair,
  then appends the source to the target's predecessor list. It does so even
  when that target/source pair already exists.
- `removeAllSuccessors`, `0x2a1a00`, visits unique targets and removes every
  occurrence of the source in each target's predecessor list. It clears both
  successor and branch-profile counts while retaining their storage.

All 29 add calls and fourteen remove-all calls agree with the independently
predicted inputs. Two controls first create repeated targets across three
distinct destinations, then clear them. Their captured duplicate preclear
states and final predecessor lists match exactly. This distinguishes the
remove-all API from checkpoint 284's duplicate-collapse helper, which retains
the existing duplicate predecessor list.

Zero, UNKNOWN, high-bit and near-maximum unsigned Count/Miss words remain
unchanged in the selected many-successor blocks. The worker neither sums nor
normalizes them. Other ordinary blocks still perform their normal repairs:
twenty fresh JMPs and one condition inversion match the saved decision traces.

## Ownership and verification

All 144 current-block state observations include exact prime operands,
successor order, Count/Miss records, fragments and predecessor multiplicity.
The audit also checks 252 retained MC metadata observations and 108 complete
function headers. Function indices, profile counts/quality, phase flags and
the other source functions remain unchanged. Original pass, source and
translation owners destroy normally; source bytes and DLL text are unchanged,
with zero C++ or other exceptions.

All 10,880 guarded original instructions have paired single steps, covering
251 distinct native boundaries. Reused complete branch-pass bodies receive
1,212 independent GNU boundary matches across seventeen ranges / 4,445 bytes.
The two input APIs add 213 independent boundary matches across two ranges /
723 bytes: add-successor has sixty normal instructions and remove-all has 153,
each in one complete covering interval. The input API calls occur before the
pass observer and receive no invented native boundary census.

The first auditor is retained in `audit-01/`. Its blanket assertion that all
JMPs lack annotations incorrectly included original input JMPs, which carry
source-offset tag six with values thirteen and twenty. Audit-02 restricts the
empty-annotation assertion to newly generated post-pass JMPs. This is an
auditor-only correction: no native process is rerun and no model, source,
header, input or saved prediction is changed.

Canonical evidence is `evidence/20261031-branch-edges/`:

- `original-01/`: twelve first original executions, exact packets, pre-native
  predictions/identities and executed source/executable closure.
- `audit-02/`: passing comparisons, complete static bodies and independent
  original-byte checks.
- `audit-01/`: retained failed auditor source and recorded returned error.
- `pre-native/`: original input-API inspection before execution.

Model SHA-256:
`2a4849213e54879778b76ccdb2118cf4294e2acd799e1ff04134f23ae0e05020`.
Comparison SHA-256:
`e98fb8bde12b56bf22b2277df85c7ec52ab7c195b540f6a15855e2ba05b0ecb0`.

Automatically discovered table metadata, rejected-form whole-worker
composition, native pseudo/trap outcomes, broader EH, enclosing frontend
composition and production ports remain open. No optimizer app or package is
issued.
