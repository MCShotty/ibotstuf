# Original cache-directed split scoring — 30 October 2026

Checkpoint 264 recovers the original cache splitter's candidate search,
branch-distance scoring, strict tie rule and address-estimate mutations for
the supplied generic three-block graph. Independent checks match 13 direct
search/fragment controls, 36 address estimates, 108 block address ranges and
234 live auxiliary-map pairs across **26 complete native owner lifetimes**.
Two controls produce positive-count warm blocks at the strategy stage.

The first twenty owners isolate components after ordinary optimization with
splitting disabled. Six additional owners run the actual complete original
cache-directed phases before repeating three choice/estimate pairs. Those
controls verify the real aggressive, finalized-order and warm-section flags.
Both sets match the same independent predictions. No image is serialized,
installed or executed in this checkpoint.

GNU decoding corroborates **4,097 original instruction boundaries** across
three ranges: seven scoring/preparation normal flows plus the complete size
calculator's normal flow. These are static byte checks, not instruction
traces. Product source 298/build 241 and r37 remain unchanged. Optimizer
application releases remain paused until reverse engineering is complete.

## Original routines and initialized options

The original DLL SHA-256 remains
`450c09e3a7268dd6ccffdb0afed69c36af42ad650daee8777e8adfca9182a454`.

| Original entry RVA | Recovered role | Normal-flow instructions |
| --- | --- | ---: |
| `0x34f300` | Initialize global indices, encoded sizes and hot-section offsets | 678 |
| `0x34fcf0` | Build caller/callee vectors | 490 |
| `0x350480` | Estimate ranges at a proposed split | 396 |
| `0x3509f0` | Extract calls covering the current function | 862 |
| `0x351650` | Accumulate local-call scores | 550 |
| `0x351e50` | Select the best split index | 290 |
| `0x34f230` | Resize caller/callee storage, including its tail target | 217 |
| `0x2dd400` | Calculate emitted size and write estimated block ranges | 614 |

The auxiliary initializer, graph builder and local-call routine each cross
five unwind-directory intervals. The resize entry tail-jumps into a separate
body with additional intervals. Complete covering intervals and closed normal
flows are retained before individual instruction selection.

Fresh native DLL loading confirms these binary64 defaults and the exact
compiled storage read by the score routines:

| Option | Initialized value |
| --- | ---: |
| Call scale | 0.95 |
| Call power | 0.05 |
| Jump power | 0.15 |

These values are measured from initialized original storage. Zero-initialized
PE data or public-source defaults alone are not used as evidence of runtime
defaults. Controls also set jump power to zero, one and two, and separately
disable call scoring with a zero scale.

## Auxiliary state and candidate search

The strategy stores a binary-context pointer at `+0x08`, total block count at
`+0x10`, original hot-section size at `+0x18`, and three DenseMaps at `+0x20`,
`+0x38` and `+0x50`. They map block pointers to global index, original encoded
size and original hot-section offset. Caller/callee vectors begin at `+0x68`
and `+0x80`. Actual original helpers populate and destroy this state.

The supplied graph has three blocks and no calls. Every live map pair matches
an independent source/configuration prediction. Ordinary controls have a
sixteen-byte hot section; the pre-existing cold-suffix controls have fourteen
hot bytes after the size estimator expands the split conditional.

The search finds the existing boundary before the first cold fragment, then
considers indices from zero through that boundary. It skips a boundary whose
following block is the current block's most likely successor. A single
successor is selected; with two successors, strictly greater branch count
wins. Equal counts choose neither.

For each remaining candidate, it compares the estimated old and new hot ends.
If the new extent is larger, the candidate's score stays zero. Otherwise it
adds local call and branch scores and the score of covering calls. The
compiled branch contribution is:

`count / pow(abs(source_end - destination_start) + 1, jump_power)`

Known-zero source blocks and zero-count branch edges are skipped. The compiled
call contribution uses call scale and call power in the analogous expression.
Public-source call coverage rules correspond to the retained original bodies;
positive call-bearing native verification remains the next connection.

The initial best score is zero and the initial best index is unset. An index
replaces it only when its score is **strictly greater**. Thus the first equal
positive score wins. If nothing improves the initial zero score, the original
hot/cold boundary is returned. This is distinct from automatically preferring
the final or largest hot prefix.

## Independent estimates and observed choices

The input is the same generic if/else source used in checkpoint 263. Ordinary
profiles put 60,000 executions on one arm and 40,000 on the other; balanced
profiles put 50,000 on each. Further controls contain a pre-existing zero-count
cold arm or no raw profile records.

The independent model starts from source/configuration, predicts the ordinary
block order and original Profile2 marking, then models the relevant x86 sizes:
a two-byte TEST, two- or six-byte conditional branch, optional five-byte
explicit fallthrough JMP, and six-byte MOV/RET arms. It consumes no observed
layout, range or chosen index as an input.

For the all-hot graph, the proposed hot ends are 13, 14 and 16 bytes at indices
zero, one and two. The first boundary requires both a long conditional and an
explicit jump. Warm estimates start at the strategy's original hot-section
size. The original writes block range fields `+0x78/+0x7c` as DWORDs while its
aggregate offset arithmetic uses 64-bit storage. The tests stay within the
small address domain of the supplied graph; they do not validate large-module
wrap behavior.

The estimator leaves the cold suffix's encoded ranges outside its hot/warm
rewrite loop. In the supplied mixed temporary layout, a cold range can retain
`[6,12)` while the preceding warm range has been rewritten to `[14,20)`. The
independent model checks those exact temporary coordinates as well as the
eventual baseline estimates.

| Control | Last hot block index selected | Strategy fragments |
| --- | ---: | --- |
| Ordinary profile, default jump power | 2 | `0,0,0` |
| Ordinary profile, jump power zero | 1 | `0,0,2` |
| Balanced profile, default jump power | 2 | `0,0,0` |
| Balanced profile, jump power zero | 0 | `0,2,2` |
| Existing cold suffix, default or zero power | 1 | `0,0,1` |
| Empty profile, direct method only | 2 | `0,0,0` |

Jump powers one/two and disabled call scoring retain index two in the ordinary
no-call graph. With zero jump power, positive branch contributions have equal
scores, so the successor skip and strict tie rule determine the earlier
boundary. These are actual original search results and fragment assignments.

The empty-profile direct-method control exercises the zero-score fallback.
It bypasses the enclosing admission predicate, which rejects an all-zero
profile. It is not evidence that the whole original worker optimizes an
ineligible empty profile.

The search leaves range estimates from its last considered candidate. The
fragment method then assigns IDs without recalculating those ranges. Raw
fragment assignment and final emitted coordinates are therefore separate
stages. The later worker can sort, pin, clamp or reject a candidate; this
checkpoint does not claim that every observed warm assignment survives it.

## Actual phase flags and scope

The size calculator reads binary-context `+0x425` when naming fragment two.
The selected constant is `.text.warm`. That dependency motivated the six
additional controls using the unchanged research executable with the actual
original cache-directed phase enabled. The dispatcher sets `split-all-cold`
and the warm-section flag, and reaches finalized ordering as recorded in
checkpoint 263. The three chosen boundaries and all eight address estimates
still match independent predictions under those actual flags.

The component class's inline factory initialization is reproduced explicitly,
followed by the original auxiliary/graph helpers and deleting destructor.
The additional whole-phase controls separately execute the original factory.
The source/lifting bridge remains explicit; this is not one complete
invocation of the outer native source-discovery frontend.

All 26 owners finish original source, context, output and metadata destruction
with source bytes and DLL text unchanged and zero observed C++/other
exceptions. The first canonical semantic audit and both byte/phase audits
pass. No native evidence or passed audit is overwritten.

Evidence is under `evidence/20261030-cache-scores/`. Canonical receipts are
`audit-01/contract.json`, `byte-audit-01/contract.json` and
`phase-audit-01/contract.json`. `tools/cache_score_contract.py` is an unshipped
independent research model.

Remaining work includes positive call-bearing local/cover scores, broader
graphs and numeric domains, final worker retention of warm layouts, complete
EH outlining, whole native frontend integration and production integration.
Full original optimization parity remains incomplete.
