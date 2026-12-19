# Original prefetch list order and shared index — checkpoint 378

The default sequential prefetch pass visits functions in source-address order
and uses one shared list index across them. Reversing function heat changes
later code placement, but does not change which function consumes each list
entry. This closes the original default-order question for the declared inputs;
non-default parallel execution remains separate.

Thirty-two fresh complete original owners match all frozen predictions across
no-handler, SEH, FH3 and FH4 sources, two heat orders and four list modes.
All 64 function policy vectors and 192 individual hint decisions match.
Source 298/core 241/r37 and all 46 protected files remain unchanged. No optimizer
was packaged or issued.

## Source-bound mechanism

The main dispatcher constructs a 24-byte pass inline at1666a8..1666ce, clearing
both DWORD fields at+10/+14 with one QWORD store. Field+14 is the shared policy
index; field+10 counts modified basic blocks, rather than edited instructions.

Entry30f290 invokes scheduler2fba80 in mode2. Initialized sequential option
`215a278` is one, thread-count setting `215a198` is one and scheduler parameter
`215a0b8` is20. The sequential branch invokes2fc100, which walks the ordered
function-address tree at BinaryContext+b0. Its callable reaches30f560 and
tail-jumps to worker30e640. All64 observed worker returns point to2fc216.
These scheduler options were read, not overwritten.

The worker visits basic blocks forward and each block's instructions backward.
A nonempty list uses pass+14 to select the next original string entry. Exact
`true` removes a hint; exact `false` uses its displacement. Consuming an entry
increments the shared DWORD. If the list is exhausted, the worker leaves the
hint and index unchanged. An empty list takes a different deletion branch:
every matching hint disappears and the index does not advance.

The index increments are plain `INC`, without LOCK. This sequential evidence
does not establish a deterministic order for non-default parallel execution.

## Concrete consequences

Both source functions contain hints at offsets0,9,40. A no-handler function
has one source block and visits40,9,0. The handler-bearing sources have metadata
block boundaries and visit9,0,40. Thus the same nonuniform list gives different
instruction choices if a frontend changes the source block partition before
this pass.

With six `false` entries and displacements101,202,303,404,505,606:

| Source partition | Function A: displacements at0,9,40 | Function B: displacements at0,9,40 |
| --- | --- | --- |
| Single block |303,202,101|606,505,404|
| Tested EH partitions |202,101,303|505,404,606|

Function A has the lower source address. It consumes entries0..2 even when B
is hotter. In all four full-list heat-reversal pairs, observed output packing
puts the hotter function first, while callback order remains A then B. Output
geometry is an observation, not an input to the frozen prediction model.

| List mode | Index at A/B entry | Final index | Effect |
| --- | --- | ---: | --- |
| Six false entries |0 /3|6|Six distinct displacements|
| Mixed true/false |0 /3|6|Removal and retargeting|
| Two entries |0 /2|2|Remaining hints and all of B stay unchanged|
| Empty |0 /0|0|Every hint is removed|

The short controls include a negative displacement. Modified-block statistics
also match, including cases where both edited prologue hints occupy one block.
Independent integration must assign policy entries using this source function/
block visitation before later function/block layout.

## Native proof and scope

A read-only page-guard/TF observer records64 worker entries and144 actual
nonempty-list selector states. It captures the real pass pointer, counters,
function/source identity, block offset and hint operands. All records share
the expected pass and thread within each run. It changes no original opcode,
RIP, return register, arithmetic flags or optimization state. Page protections
are restored; original source/text/options and complete enclosing/source/output
cleanup pass. Guard and single-step counts agree with no dropped records.

Actual hot/cold emitted hint displacements match every prediction. All960
declared source RtlVirtualUnwind checks pass. Source/generated application code,
handlers and cookie checks do not execute.

The observer visits461 unique original instruction boundaries. GNU independently
corroborates1,406 observed/static boundaries. Eight selected static-analysis memory ranges
totaling5,804 bytes match the pinned Intel DLL, including the pass vtable and
15 inline-constructor instructions. This is selected-memory identity; cached
whole-file import metadata still differs as recorded in prior chapters.

Automatic whole Vect and other substantive optimization RE/ports remain open.

Chapter: `evidence/20261108-prefetch-scheduling/`.

| Artifact | SHA-256 |
| --- | --- |
| Frozen model/source | `f458cf3ad8381a7c855ffae619997c08372d4d84a074b7c9bd21e6c9c7c53d4d` |
| Native policy/counter audit | `7fe3cb4f62f50ce7c460590453e9e5293538eae1e3dabcf19b6b086a6b55d3c0` |
| Original byte/scheduler audit | `7ac5f6e1fedd5b7142571fbe42819d01ec94ea04e5b8712b25c954c9b4271d82` |
