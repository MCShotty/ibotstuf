# Shared handler/type ownership across functions — 30 October 2026

Checkpoint 255 connects two actual source functions to one complete original
translation owner. Regular FH3 and typed regular FH4 each run with the first
and second source function made hotter in turn. All four native lifetimes pass,
and an independent composition matches **1,536 image bytes**, every metadata
record, both relocation queues and the actual shared symbol identities.

The first function in source-address order owns the shared auxiliary records
even when profile heat places the other function first in the emitted image.
This closes the earlier single-function boundary for this shared-target domain.
Broader optimization parity remains open. Optimizer releases remain paused;
product source 298/build 241 and the existing r37 release are unchanged.

## Source order, code order and auxiliary ownership

Both source bodies are 128 bytes: `SUB RSP,64`, 119 NOPs, `ADD RSP,64`, `RET`.
Their source RVAs are `0x7000` and `0x7100`. Each has its own original-produced
exception data and source object. They share the same main handler, cleanup
targets, catch handler and type descriptor. The original source constructor
and source-map insertion execute twice; the backend functions are created by
the original complete lifting entry, rather than supplied by the harness.

The two profile controls assign entry counts `[100000,10000]` and
`[10000,100000]`. There are no calls between the two functions. The emitted
function records and source-label addresses confirm output orders `[A,B]`
and `[B,A]`. Identical source bodies deliberately isolate this ordering change;
the code bytes alone would not distinguish the two controls.

For both orders, backend function A's auxiliary vector at `+0x10` receives
every shared record. Backend function B's auxiliary vector remains empty.
This is the backend object, distinct from the original source object's field
at the same offset. Both expanded exception records refer to identical cache
symbols for their shared handler, cleanup, type and catch targets.

The cache at DLL RVA `0x21a7f08` remains empty through lifting, profile
application and optimization. Full emission fills it with six entries for FH3
and five for typed FH4. Only one persistent type-data record and one thunk per
distinct required target are emitted within each owner. FH3 retains the
previously recovered base-plus-zero cleanup thunk; FH4 skips kind-zero cleanup.

## Actual shared placement

The original emits both optimized bodies before the shared thunks. The first
body starts at zero and receives seven NOP padding bytes after its nine bytes
of code. The second starts at 16; its nine-byte body is followed by the shared
thunks. Alignment brings the full hot-code region to 56 bytes in both formats.

| Output property | FH3 | Typed FH4 |
| --- | --- | --- |
| First function's hot range | `[0,16)` | `[0,16)` |
| Second function's hot range | `[16,56)` | `[16,56)` |
| Shared thunk starts | 25, 31, 37, 43, 49 | 25, 31, 37, 43 |
| Pointer slots, in preparation order | 56, 64, 72, 80, 120 | 56, 64, 72, 112 |
| Cloned type-data span | `[88,120)` | `[80,112)` |
| Shared auxiliary-data span | `[56,128)` | `[56,120)` |
| First function's unwind-metadata span | `[128,288)` | `[120,220)` |
| Second function's unwind-metadata span | `[288,448)` | `[220,320)` |
| Complete image size | 448 | 320 |

The per-function result records require a distinction from auxiliary ownership:
in these controls, the **first output record** reports the whole shared
auxiliary-data span in fields `+0x4c/+0x50`; the second reports zero/zero.
With B hotter, B therefore reports this span while A owns the actual backend
auxiliary vector. A generic implementation cannot infer individual ownership
from these range fields. The last output function's hot range also includes
the shared thunks, independently of which source function created them.

Both output index vectors at container `+0x78/+0x90` contain `[0,1]` or
`[1,0]` in the respective controls. Two elements do not distinguish the
directions of an index permutation; that broader interpretation is not claimed.

## Independent checks and lifetime

The composition model accepts only raw source images, decoded exception
metadata and supplied counts. It constructs body order, alignment, deduplicated
thunks, type bytes, pointer slots, per-function metadata and relocation records
without taking native output bytes or symbol addresses as placement inputs.
All four complete images match byte for byte.

The existing reference FH3 writer leaves a zero cleanup action as zero. The
original writes the generated base-target thunk instead. Four explicit DWORD
adjustments across the four FH3 function records retain and disclose this
previously established difference. All other reference metadata matches;
the FH4 metadata requires no adjustment.

Across the four owners, the checks cover eight source functions, 18 thunks,
22 auxiliary records including four type records, 1,040 metadata bytes and
18 entries in each relocation queue. Default optimization removes 952 NOPs,
reducing 976 architectural instructions to 24. FH3's empty middle-state block
disappears; FH4's marked empty continuation blocks remain. Both functions retain
their respective profile counts and original structural EH candidate gate.

The serialized image retains relocation placeholders. The actual separate
output-origin allocation changes only at absolute pointer slots. An independent
materialization applies both relocation queues and disassembles all 18 indirect
jumps to confirm their pointer-slot destinations. No generated handler or
application code executes in this chapter.

The complete original owner destructor clears the cache after every emission.
Its sentinel address remains unchanged, its links return to the empty state,
and its count becomes zero. Output destruction, both source-object destructors,
both source-map erasures and both produced metadata-record destructors then
return. All source image bytes and original DLL text remain unchanged. There
are no additional C++ or other exceptions after source production.

## Evidence and bounded scope

Evidence is `evidence/20261030-shared-handler-pipeline/`. Native `original-01/`
passes all four controls on its first run. Canonical independent checks are
`audit-02/`. The first audit already matched the first complete image, symbol
cache and relocation checks, then incorrectly treated a block's physical
index at `+0xa0` as its source offset. The corrected audit uses the block's
actual source-label identity. `audit-01/` and its exact executed tool remain;
native inputs and observations did not change.

Five complete exception-directory intervals are retained before interpretation:
the full emitter, owner destructor, thunk-cache producer and both C++ symbol
preparation methods, totaling **56,871 bytes and 12,126 instructions**. The
emitter's actual virtual callback and synthetic-function append sites corroborate
the source-address walk and shared-thunk collection.

The source metadata view is a declared borrowed, valid two-node red-black tree
containing actual producer data/control pairs. Whole-module discovery remains
a separate boundary. This chapter covers two regular C++ functions sharing
targets; it does not generalize the index-vector direction or every mixed
handler, target-collision or multi-owner ordering case.

Original DLL SHA-256:
`450c09e3a7268dd6ccffdb0afed69c36af42ad650daee8777e8adfca9182a454`.
Native aggregate:
`3c2041dda0e718f92b5565345eeddd972631a1129826c4495a2a1b2bcd895248`.
Independent comparisons:
`eeec2e96da8f4f3d5b275ec94b3d47871af2aea135b051933f6c78fe2f71773e`.
