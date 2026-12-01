# Original cache call scoring — 30 October 2026

Checkpoint 266 verifies positive call-bearing cache scoring and whole-worker
retention at the original default jump power of **0.15**. Fourteen fresh native
owners contain 42 actual source functions and twenty real CALL instructions.
Six controls retain a warm layout through the original late dispatcher,
factory, scheduler and whole worker; eight stay all hot.

An independent source/configuration model exactly matches all 42 binary64
local-call scores, 42 address estimates, 126 estimated block ranges, 210
auxiliary-map pairs, 140 adjacency headers and 28 adjacency entries. Every
direct search choice, final fragment, range, counter and destructor check
passes. The original graph preserves recursive calls and duplicate calls.

Product source 298/build 241 and r37 remain unchanged. Optimizer application
releases remain paused until reverse engineering is complete. This checkpoint
emits, installs and executes no generated application code.

## Original execution and supplied inputs

The generic research module has a caller at source RVA `0x7000`, a three-block
if/else function at `0x7100`, and a destination at `0x7200`. Framed functions
use ordinary Win64 stack allocation and supplied unwind records. All three
source objects use the original constructors, insertion, metadata production,
lifting and destruction. Original profile application also runs.

The component boundary is explicit: the experiment then supplies complete
profile counts/quality on this actual IR, fixed function indices zero through
two, and the current function's block order. The original layout updater
applies that order. Finalized-order/warm flags select the late stage. The main
optimizer is deliberately omitted here so its inliner does not remove the
CALL instructions being studied. This is not a new whole-main, HFSort or
public-API scheduling result.

The original auxiliary initializer `0x34f300`, graph builder `0x34fcf0`, cover
extractor `0x3509f0`, address estimator `0x350480`, local scorer `0x351650` and
search `0x351e50` execute on these objects. The actual dispatcher `0x34e990`
then repeats strategy construction and executes the whole late worker with
the original pass/error/destructor protocol recovered in checkpoint 265.
No host scorer or fragment callback substitutes for an original routine.

Native snapshots retain each CALL opcode and target symbol. Their resolved
caller/callee vectors match the supplied source functions. The graph uses
positive known source-block counts. A zero-count destination can remain in
the graph and global maps even though the cover extractor later rejects it.

## Covering calls

With `This` the first global block index of the current function, a call from
another function covers it when either condition holds:

`Src < This < Dst` or `Dst <= This < Src`.

The destination may be the current function itself. Calls originating inside
the current function are excluded from this cover list, including recursion.
Destination entry count must be positive and known. A zero call scale returns
an empty cover list while the underlying call graph still contains its arcs.

Each retained record contains the absolute distance between the source block's
original end and destination entry's original offset, plus the source block
count. Two CALL instructions in one source block contribute two records with
the same count; there is no deduplication or division by the number of calls.

For hot-size reduction `R`, each cover contribution is evaluated in this order:

`(double(count) * 0.95) / pow(double(original_length - R + 1), 0.05)`.

The forward and backward cover controls produce original lengths 28 and 48.
The duplicate-call control produces two separate length-28 records. All five
cover records across the suite match the independent model exactly.

## Local calls and destination movement

Local scoring uses the estimated source block end and original destination
offset. When the destination's global index lies after the current function's
last block, its offset is reduced by the current hot-size reduction. Earlier
and recursive destinations keep their original offset. Every retained call
arc contributes independently:

`(double(source_count) * 0.95) / pow(double(abs(estimated_end - destination) + 1), 0.05)`.

The local scorer does not impose the cover extractor's positive destination
entry-count condition. Consequently a hot-arm call to a zero-count mapped
destination scores exactly like the corresponding positive-count destination.
Source-zero calls retain their original CALL instruction but contribute no
graph arcs. Scale zero disables both scoring paths.

All 42 logged local score values match the independent Python model bit for
bit, including the fifteen positive values. No tolerance or native-output
calibration is used. The search adds branch scores with jump power 0.15,
skips the most likely fallthrough boundary and retains its strict greater-than
selection rule.

## Whole late-worker outcomes

| Controlled input | Selected index | Final fragments | Worker hot / cold bytes |
| --- | ---: | --- | ---: |
| Forward crossing call | 1 | `0,0,2` | 22 / 10 |
| Backward crossing call | 1 | `0,0,2` | 22 / 10 |
| Both call endpoints after current function | 2 | `0,0,0` | 0 / 0 |
| Both call endpoints before current function | 2 | `0,0,0` | 0 / 0 |
| Backward call to current entry | 1 | `0,0,2` | 22 / 10 |
| Crossing call, scale zero | 2 | `0,0,0` | 0 / 0 |
| Two duplicate crossing calls | 1 | `0,0,2` | 22 / 10 |
| Crossing call, zero source count | 2 | `0,0,0` | 0 / 0 |
| Crossing call, zero destination count | 2 | `0,0,0` | 0 / 0 |
| Hot-arm call to later destination | 1 | `0,0,2` | 27 / 10 |
| Other-arm call to later destination | 2 | `0,0,0` | 0 / 0 |
| Hot-arm call to earlier destination | 2 | `0,0,0` | 0 / 0 |
| Hot-arm recursive call | 2 | `0,0,0` | 0 / 0 |
| Hot-arm call to later zero-count destination | 1 | `0,0,2` | 27 / 10 |

Retained layouts have three logical fragments, including the empty cold slot
one. The original two-fragment PE consumer constraint remains a separate
boundary; this experiment stops before serialization.

The worker's unchanged-layout branch matters for its temporary fields. Original
layout update at `0x34d91e` returns a change flag. At `0x34da02`, a false flag
skips the final size call at `0x34da15`. The search's last all-hot candidate
therefore leaves module-relative estimated ranges in unchanged current blocks.
Retained splits reach the final size call and have section-relative main/warm
ranges. The independent model checks both outcomes. Other one-block functions
keep their own section-relative ranges.

## Evidence and qualifications

Canonical native receipts are `evidence/20261030-cache-call-graph/original-01`
and `original-02`; the first contains one owner, the second the other thirteen.
The C source is identical, while the separately built internal executables
have separate identities. The canonical independent audit is `audit-03`.

Complete original bodies from checkpoint 264 are identity-bound and checked
again as static dependencies. The function-index comparator has 74 normal
instructions across **five** complete unwind-directory intervals. GNU decoding
corroborates those boundaries and seventeen selected score/graph anchors,
91 boundaries total. These are static byte checks, not execution traces.

Two initial auditor failures are retained: `audit-01` incorrectly expected one
comparator unwind interval, and `audit-02` incorrectly required section-relative
final ranges for unchanged layouts. The corrected model represents the actual
unchanged-layout branch. No native control failed or needed rerunning.

This closes the supplied call-bearing component contract and its actual late
worker connection. Broader graph shapes, enclosing API scheduling, complete EH
outlining classification/trampolines and optional production integration remain
open. The original optional vector transformation, public chained-CALL-gate
installer and guessed LBR Reserved-word decoding remain held.
