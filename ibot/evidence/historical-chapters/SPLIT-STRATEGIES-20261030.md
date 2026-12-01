# Original optional splitting strategies — 30 October 2026

Checkpoint 263 recovers Random2, RandomN and All fragment assignment, their
profile-admission differences, exact random state consumption, dispatcher
phases and a controlled aggressive-sorting difference. Independent checks
match **400 original strategy calls**, 32 admission queries and 18 complete
optimizer invocations. Fourteen cases also complete original PE emission and
destruction, matching all **660 image bytes**, 416 metadata bytes and 19
internal relocations. Four cases instead reach the original serializer's
explicit fragment-limit assertion. Two additional worker lifetimes isolate
aggressive sorting before ordinary block reordering.

GNU decoding corroborates 1,686 original instruction boundaries across twelve
byte ranges. These are static byte checks, not native instruction traces.
Product source 298/build 241 and r37 remain unchanged. Optimizer application
releases remain paused until reverse engineering is complete.

## Original bodies and strategy selection

The pinned Intel DLL remains SHA-256
`450c09e3a7268dd6ccffdb0afed69c36af42ad650daee8777e8adfca9182a454`.
The complete worker starts at RVA `0x34d450`; its first unwind-directory
interval contains only a prologue. Its closed normal flow has 530 instructions
across five complete intervals. Dispatcher `0x34e990` similarly crosses five
intervals and has 357 normal-flow instructions. Every complete covering
interval is retained before selecting individual semantic sites.

| Strategy byte | Strategy | Vtable RVA | Admission / compact fragments |
| --- | --- | --- | --- |
| 0 | Profile2 | `0x1b388c8` | Complete nonempty profile / yes |
| 1 | Cache-directed | `0x1b388e8` | Same profile predicate / no |
| 2 | Random2 | `0x1b38908` | Method always true / yes |
| 3 | RandomN | `0x1b38928` | Method always true / yes |
| 4 | All | `0x1b38948` | Method always true / no |

The constant admission methods do not remove the enclosing worker's empty
function, pinning, EH or profitability behavior. The actual factory selects
16-byte random objects and eight-byte Profile2/All objects. Random scheduling
sets the original force-sequential flag so shared generator state has a
deterministic consumption order.

Initialized defaults remain splitting enabled, Profile2, `split-all-cold`
false, split alignment threshold two, split threshold zero, split EH false
and seed 42. The recovered optional behavior does not change those defaults.

The cache-directed strategy spans two phases. Before function ordering is
finalized, it uses Profile2. It also enables `split-all-cold` and the binary
context's warm-section flag at `+0x425`. After finalized order (`+0x424`), it
constructs the full cache-directed strategy and its auxiliary maps/call graph.
Other strategies return early in that later phase. The whole native
cache-directed control verifies these side effects and its final layout for
the supplied single-function graph. General cache scoring remains separate.

## Exact random selection

The generator is `minstd_rand0`: normalize the unsigned 32-bit seed modulo
`2^31 - 1`, replace zero with one, then advance by multiplying by 16,807 modulo
that modulus. An accepted 30-bit word is `state - 1`; values above
`0x3fffffff` consume state and are rejected.

Two different bounded distributions are compiled into this original binary:

* Split positions and RandomN's split count use the multiply-high/reject
  selector at `0x3523e0` through `0x353b10`/`0x353d10`. Low products below
  `2^bits % bound` are rejected. Even a bound of one consumes a word.
* RandomN's inlined ascending Fisher–Yates shuffle uses a separate
  modulo/reject selector. Replacing it with the multiply-high selector changes
  both chosen fragments and subsequent generator state.

Random2 selects one boundary from one through `max(N-1,1)`. RandomN chooses
the number of splits, shuffles the lottery of internal boundaries, selects
that prefix and sorts the selected boundaries. All assigns each block its
own fragment number and does not compact fragments. Profile2 marks blocks
with an exact zero count; it leaves other initially hot blocks unchanged.

The component controls cover lengths 1, 2, 3, 4, 5, 8, 16, 17, 32 and 33.
Each random strategy uses nine seeds, including zero, modulus boundaries,
`0xffffffff` and seeds chosen to exercise both rejection paths. Two consecutive
calls per instance carry state forward while resetting fragment fields.
Independent predictions match every fragment and exact before/after state:
4,269 generator draws, 2,058 word rejections, eight multiply rejections and
seven modulo rejections. This does not claim native coverage of arbitrary
large distribution bounds.

These controls clone actual native block/function headers. The host explicitly
initializes the recovered vtable and seed storage, then calls original methods
and deleting destructors. Only the fragment field may change in those block
copies. The whole optimizer cases separately exercise the original factory.

## Profile admission and aggressive sorting

Profile2 requires a known function count, quality exactly `1.0`, a nonempty
block list, no unknown block counts and at least one nonzero block. Eight
admission controls include unknown function/block counts, partial quality,
NaN, all zero counts and an empty list. Profile2 accepts only the valid
control; Random2, RandomN and All answer true for all eight method queries.

In the whole pipeline, an empty raw profile yields known zero counts with
quality `1.0`. Random strategies and All still split those inputs. This is
not a whole-pipeline test of unknown block counts.

The direct worker experiment starts with a profiled source order of hot
entry, cold return arm, hot return arm. With `split-all-cold` false, the
backward minimum prevents a cold fragment before a later hot block, so no
split survives. Enabled aggressive sorting puts both hot blocks first and
retains the cold suffix. The original counters report hot/cold sizes 14/6;
disabled counters remain zero. These are worker estimates before the later
ordinary branch-repair/emission phase, not serialized fragment lengths.

This experiment invokes the complete worker on actual prepared/profiled IR
with an original Profile2 strategy and explicit zeroed pass-counter storage.
It completes original owner destruction but deliberately does not serialize.
It does not stand in for full pass construction or general EH outlining.

## Complete optimizer and PE output

All whole-pipeline controls use a generic sixteen-byte if/else function with
no calls, stack frame or EH. Profiles cover a cold arm, two hot arms and no
raw records. The independent oracle starts from those source bytes/counts
and configured seeds; observed order, fragment numbers and output bytes are
never inputs to its prediction.

The controls run actual source construction, lifting, profile interpretation,
the complete `0x166240` optimizer and `0x1408b0` serializer. They use the
previously recovered explicit no-handler metadata bridge. The enclosing
native source-discovery frontend is not exercised as one whole invocation.

| Outcome | Cases |
| --- | ---: |
| Complete emission and original destruction | 14 |
| Successful optimization, followed by original fragment-limit assertion | 4 |

The first category includes Profile2 default/aggressive/all-hot, Random2
ordinary/rejection/unprofiled/all-hot, RandomN ordinary/unprofiled/all-hot,
disabled All and cache-directed. The four assertions are All under all three
profile conditions and the RandomN seed producing three fragments.

The independent byte model accounts for a new explicit short jump when the
split follows the entry block. That raises the candidate encoding size from
16 to 18 bytes and produces a second relocation. The canonical audit matches
those size changes as well as block counts/layouts and defined output-record
fields. Undefined record padding is excluded.

For this one-function PE path, cold code follows hot code without an added
16-byte gap. The earlier checkpoint's 16-byte policy was interfunction
packing. Metadata is aligned to four bytes. A split image contains a cold
runtime-function row and chain header followed by the hot runtime-function
row and ordinary unwind header. The cold chain's twelve-byte parent record
is physically the same following hot record; it is not a separate copy.

Every completed case leaves source bytes, original DLL text and the separate
output-origin buffer unchanged, with zero observed C++/other exceptions.
Generated code is never installed or executed in this checkpoint.

## Original serializer limit and retained diagnostics

The PE serializer derives a fragment budget of one or two at `0x140c06` and
compares function layout `+0x408` with it at `0x141a44`. It cannot select a
budget above two. The retained original assertion text is:

`lay_out.fragment_size() <= fragment_size`

The fatal logger receives code nine/site one and deliberately writes to
`0xdead9001`. A read-only exception observer verifies that encoded diagnostic
and the serializer return address `0x141aff`. No original check, diagnostic
or instruction is changed. These cases demonstrate original optimizer
fragment assignment and a PE output boundary; they do not complete native
destruction or establish another output format's limits.

The initial campaign remains marked failed after seven complete cases and
its eighth case's original assertion. A later matrix reuses the observer
executable to record all eighteen outcomes separately. The first audit's
incorrect JSON logging assumption and second audit's constant candidate-size
assumption are preserved with executed sources and failure records. Audit
three corrects both and passes without rerunning or changing native evidence.

Evidence lives under `evidence/20261030-split-strategies/`: canonical semantic
checks are `audit-03/contract.json`; independent GNU checks are
`byte-audit-01/contract.json`. `tools/split_strategy_contract.py` is an
independent research model, not a production port.

General cache-directed cut scoring, broader EH landing-pad/invoke/trampoline
behavior, whole native frontend integration and production integration remain
open. The recovered optional strategies are bounded, evidenced progress
toward full original behavior; full optimization parity is not complete.
