# Original private function-order graph and cache handoff — 30 October 2026

Checkpoint 268 connects actual early splitting, the complete original function
ordering pass and actual late cache splitting on the same research owner.
**No function index or phase flag is assigned by the bridge.** Intel's private
graph builder, HFSort, placement and phase publication produce them.

Eight fresh native owners contain 24 source functions. An independent
source/configuration model exactly matches all 23 private graph nodes, nine
coalesced arcs, 27 binary64 arc fields and 24 function indices. All eight late
outcomes match, including a retained **27-byte hot / 10-byte warm** layout at
the original default weights. Eighteen final current-block ranges and every
source/text/exception/destructor check pass. Native controls and the independent
audit pass on their first executions.

Product source 298/build 241 and r37 remain unchanged. Optimizer releases remain
paused until reverse engineering is complete. No generated application code
is emitted, installed or executed in this checkpoint.

## Actual sequence and supplied boundary

Three generic functions use the original source constructors, metadata producer,
lifting and profile application. The bridge supplies profile count/quality
fields and current block order on the resulting actual IR. All function
indices initially remain `0xffffffff`, and the context's phase flags come
unchanged from its original constructor.

The sequence is:

`original early splitter → original ReorderFunctions → original late splitter`.

The early dispatcher selects its Profile2 stage and sets warm-state byte
`+0x425`. The complete function-ordering virtual method `0x355730` constructs
its own private graph through `0x81b1e0`, invokes original HFSort `0x830380`,
places functions through `0x354650`, and publishes finalized byte `+0x424`.
The late dispatcher `0x34e990` then constructs its actual cache strategy and
runs the whole worker. Original deleting destructors release every pass and
all source/owner/output objects.

The 192-byte ordering pass's allocation and constructor fields mirror the
complete main caller, including both original hash-table heads and buckets.
Its real vtable and original virtual method execute. No host graph, cluster,
scorer, function-index assignment or phase-flag write replaces an original
component. The original initialized ordering mode is two; graph options stay
at their initialized values.

The bridge supplies this sequence explicitly. Checkpoint 267's frontend
owner-lifetime finding remains unchanged; this is not a new whole-frontend or
automatic public scheduling claim.

## Private graph construction

The original filter at `0x358590` rejects unknown function count or a state
other than CFG state two. It does **not** test quality. These are actual source
functions in state two; quality zero remains a separate control.

Source functions are traversed by original address. A called destination can
be inserted before its own traversal. Thus the supplied caller/current/callee
module produces node mapping **caller, callee, current**. Its callee has a lower
node ID than the intervening source-address function. The unknown-current
control has only the caller and callee nodes.

Node sample counts come from the original function counts. They are not raised
to incoming call weight in these controls. The duplicate-call case therefore
has callee samples 100,000,000 and incoming arc weight 200,000,000, giving
normalized weight **2.0**. A zero-count called destination keeps zero samples
and receives a positive-infinite normalized weight. Both behaviors differ
from imposing an incoming-count floor in the independent production graph.
That production adjustment is not changed by this research checkpoint.

Direct-call target extraction uses the actual decoded symbol and source block
count. Calls are visited in current layout order. A call's offset is measured
before the CALL instruction in that layout, rather than at its original source
RVA or at the end of its block. The caller's calls at offsets four and nine
coalesce into an average offset of **6.5**. The reordered hot-arm call has
layout offset eight.

## Distinct graph policies

The private function graph and cache split graph have different contracts:

| Input | Private ordering graph, original defaults | Cache split graph |
| --- | --- | --- |
| Duplicate CALLs between the same functions/blocks | One arc; weights and weighted offsets accumulate | Separate caller/callee entries |
| Recursive CALL | Discarded | Retained; current-function sources excluded from cover records |
| Known-zero source count | Zero-weight arc retained | Source contributes no arcs |
| Zero-count destination | Node retained with zero samples | Mapped destination can score locally; cover extraction rejects it |

Normalization divides arc weight by destination samples without substituting
a positive denominator. This produces positive infinity for the positive/zero
case and x86's negative indefinite quiet NaN for zero/zero. All 27 native
weight, normalized-weight and average-offset fields match the independent model
bit for bit, including those two exceptional floating-point values. No epsilon,
native-output calibration or count repair is used.

The original HFSort excludes zero-sample nodes from active clusters. Its
independent algorithm, previously checked against 94 native original graphs,
now consumes the independently reconstructed private graphs. Its cluster order
predicts every native published function index.

## Placement and fallback

Placement flattens cluster node lists, maps node IDs to actual function pointers
and writes increasing DWORD indices at function `+0x290`. It also computes
cumulative offsets from the original graph's DWORD node sizes.

It then traverses functions in source-address order. An unassigned function
gets the next index only when its count is known and quality is exactly one,
with NaN rejected by the ordered floating-point comparison. Known zero counts
can therefore receive a fallback index. Existing assigned indices remain.

The quality condition applies to this fallback, rather than to the private
graph's initial filter. In the quality-zero control, the positive-count current
function still enters a hot cluster and receives index two. The unknown-count
control is excluded from the graph and remains unassigned. The actual late
cache strategy separately declines those incomplete-profile current functions.

## Native outcomes

Indices below are listed in source order: caller, current, callee.

| Control | Original function indices | Late worker hot / cold bytes |
| --- | --- | ---: |
| Linked caller/callee pair | `0,2,1` | 0 / 0 |
| Duplicate pair of calls | `0,2,1` | 0 / 0 |
| Hot-arm call chain | `2,0,1` | **27 / 10** |
| Recursive hot-arm call | `1,0,2` | 0 / 0 |
| Zero-count destination | `0,1,2` | 0 / 0 |
| Zero-count source | `2,1,0` | 0 / 0 |
| Quality-zero current function | `0,2,1` | 0 / 0 |
| Unknown-count current function | `0,unassigned,1` | 0 / 0 |

The retained layout has main fragments `0,0` and warm fragment `2`, with the
empty cold slot preserved and logical fragment count three. The original size
decision and final branch repair execute. The existing PE consumer's separate
fragment-count constraint is not bypassed; no serialization is requested.

## Evidence and remaining scope

Evidence is `evidence/20261030-function-order-pipeline/`: `original-01` holds
the first native owner, `original-02` the other seven, and `audit-01` the
canonical independent audit. Both internal builds use identical C source and
have separate executable identities. No native control needed rerunning.

Complete original graph, placement, filter, target, size, aggregation and
normalization bodies are retained. GNU decoding corroborates **961 selected
original instruction boundaries** across five ranges, plus the filter vtable.
These are static byte checks, not native instruction traces.

The placement's nonzero-mode check calls statistics routine `0x3548a0`; that
routine has a separate verbosity check. The initial preliminary description
of the mode check as a debug flag is corrected. Preliminary BSS-read and
leaf-unwind lookup assumptions were fixed before the first native control;
the canonical option bindings use decoded RIP-relative operands.

Further work includes pre-existing cold fragments, indirect/profile-derived
call-target alternatives, other ordering policies and their production ports,
and the remaining EH outlining/frontend boundaries. Existing held work remains
held. No optimizer release accompanies this checkpoint.
