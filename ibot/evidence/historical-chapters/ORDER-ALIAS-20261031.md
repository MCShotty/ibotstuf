# Original hfsort+ option normalization — 31 October 2026

Checkpoint 273 establishes that the registered `hfsort+` name is a deprecated
alias for `cdsort` in the supplied Intel DLL. Its original parser invokes an
original callback that replaces enum value three with four before the whole
ordering pass reads it. This explains the zero-RVA raw dispatch entry preserved
in checkpoint 270. That raw entry is neither invoked nor repaired.

Eight original source owners form four `hfsort+` / `cdsort` pairs. Independent
checks match all **32 actual arrays / 736 bytes, 22 graph nodes, 24 function
indices and final late layouts**. Both members of the inbound-chain pair
retain 27 hot / 10 warm bytes. All native controls pass their first execution;
the canonical auditor is `audit-02`, with its earlier offset mistake retained.

Product source 298/build 241 and r37 are unchanged. Optimizer application and
package releases remain paused until reverse engineering is complete.

## Actual registered object and normal occurrence path

The research executable uses `LoadLibraryW` to run the DLL's ordinary static
initializers. It then observes the actual global option object at
`0x215efd8`, rather than constructing an imitation parser or replacing its
callback. Its primary vtable is `0x171dc68`.

The executable calls the original option's virtual `addOccurrence` slot
`+0x48`, bound to `0x2eda10`. That method increments the occurrence WORD unless
its multi-argument flag is true, then invokes the actual virtual
`handleOccurrence` method at `0x26c5d0`. In this compiled implementation the
wrapper has no additional occurrence-limit branch.

The inlined enum parser compares the supplied value's exact StringRef length
and bytes with the eight actual registered literal records. Each record is
48 bytes; its enum value and valid flag are at `+0x28/+0x29`. The observer
captures all eight records in each of eight processes: **64 observations of
eight distinct choices**, not 64 different choices. Names, descriptions and
values match checkpoint 270's independently decoded initializer literals.

On success, the original method writes the enum byte at option `+0x80`, writes
the low sixteen position bits at `+0x0c`, and calls its registered callable.
The callable storage begins at option `+0x238`; the implementation pointer
at `+0x270` points to that inline storage. Its vtable `0x1b389f0` invokes
`0x354460` through slot `+0x10`.

The default-value object is separate: its vtable `0x171db90` is at option
`+0x88`. The parser vtable `0x171dc00` is at `+0x98`, followed by its owner
pointer at `+0xa0`. The initial auditor confused these two vtable locations;
the original initializer stores and captured object bytes resolve the error.

## Original callback behavior

The callback tests its input byte against three at `0x354464`. Other values
return immediately. Value three produces this exact original diagnostic:

> BOLT-WARNING: '-reorder-functions=hfsort+' is deprecated, please use '-reorder-functions=cdsort' instead

The callback then writes local value four at `0x35452a` and the global option
byte at `0x35452f`. It loads the original global implementation pointer and
invokes the callable again with four at `0x354543`; the byte test makes that
nested call return without another warning. The complete closed normal body
contains 54 instructions.

Temporary execution-page guards observe the first callback entry and the
return to the enum parser at `0x26c724`. For every successful `hfsort+`
parse, the first boundary contains argument **three**, global mode **three**
and the newly stored position; the parser-return boundary contains global
mode **four**. Direct `cdsort` enters and returns with four. Other registered
names retain their own values.

The nested call is bound by the complete original callback body; these two
native boundaries do not claim a separate native instruction trace of that
nested invocation. No original instruction, saved context register, enum
record, callback pointer or dispatch entry is changed by the observer.
Page protections are restored and both observer registrations are removed.

## Parser controls

Sixteen controls run once in the first owner, followed by one selected option
per owner. The **24 actual occurrence calls** contain **20 successful parses,
four failures and seven exact alias warnings**.

| Input/control | Original behavior |
| --- | --- |
| All eight registered names | Parse successfully; only `hfsort+` changes its registered enum value afterward |
| `CDSORT`, empty, `hfsort+extr`, `cdsort` followed by an included NUL byte | Reject; previous mode and position remain, occurrence count increases |
| Seven-byte view of the longer `hfsort+extra` buffer | Accept as `hfsort+`; bytes outside the StringRef are ignored |
| A different supplied argument name with that seven-byte view | Value still selects the enum because the actual owner has a registered argument name |
| Multi-argument `cdsort` | Parse and update position without increasing occurrence count |
| Position 65541 | Store position five in the original WORD |
| Repeated alias selection | Normalize again, emit one warning per occurrence |

The input-only parser model predicts every mode, error, occurrence count and
position. Typed fields and the rest of the raw option object are checked:
only current mode, position and occurrence fields change. Every original
option object is restored after its owner finishes the measured component
sequence. Failed values never enter the callback and therefore produce zero
callback guard observations.

## Alias and direct ordering pairs

After parsing, each owner runs the original early splitter, complete mode-four
ordering pass and actual late splitter. The five backend/cluster/placement
boundaries from checkpoint 272 remain in place. This contributes forty
additional exact boundary observations, alongside the forty parser/callback
observations.

Indices below use source caller/current/callee order. Both names produce the
same row for each source/profile configuration.

| Paired configuration | Function indices | Current function after late splitting |
| --- | --- | --- |
| Duplicate caller/callee pair | `1,2,0` | All hot |
| Hot call chain | `2,1,0` | All hot |
| Unknown current function count | `0,unset,1` | Admission declines |
| Single inbound hot chain | `0,1,2` | **27 / 10 warm split** |

Independent source/configuration models check the actual converted arrays,
graph sizes/samples and all 36 arc binary64 fields; both copies of each result
cluster include sixteen exact density comparisons. All 24 indices and eighteen
admitted current-block ranges match. The four alias/direct reports also agree
with each other. Original placement publishes the indices and phase flag;
the bridge supplies neither.

The supplied profile/quality/block-layout preparation and explicit
early/order/late sequence are the same disclosed component boundary as
checkpoints 268/272. This establishes the registered option's handoff to those
components, not execution of the complete enclosing command-line/frontend
driver. No generated image is emitted, installed or executed.

## Evidence and qualifications

Canonical evidence is `evidence/20261031-order-alias/`:

- `original-01/`: one research executable, eight first-execution owners,
  input packets, exact source closure, raw native logs and object observations.
- `audit-02/contract.json` and `comparisons.json`: canonical independent checks.
- `audit-01/`: retained first auditor source and static evidence; the
  default-value/parser-vtable confusion is qualified without native reruns.
- `pre-native/`: original static windows, closed-body precheck, input-only
  predictions and successful syntax-only compiler receipt.
- `qualifications.json`: the auditor correction, exploratory table-window
  naming and a one-off Path-wrapper typo fixed before compilation.
- `upstream-reference/`: pinned read-only LLVM 19.1.7 reference files with
  URL/hash receipts. Its same alias callback is an interpretation aid, not
  proof of the Intel DLL's exact upstream revision or build provenance.

GNU decoding corroborates **739 original instruction boundaries** over
thirteen code/data ranges and 3,744 bytes. Complete covering unwind intervals
and leaf instructions are retained separately from closed normal-flow sets.
Static decoding counts are not presented as native executed-instruction counts.

The model SHA-256 is
`d3c21d4a7ef8adf46770bd77d582991653105b7786c754eab61829f8d62b48e9`.
The canonical comparison SHA-256 is
`f855f9e94cbac6b29ef4c24d4e77d82c16c19baa42247a7e63f501b7fef30f5d`.

This closes normal registered `hfsort+` selection as a CDSort alias. Complete
Pettis-Hansen, random and user-order policies, related production differences
and the remaining parity gaps stay open.
