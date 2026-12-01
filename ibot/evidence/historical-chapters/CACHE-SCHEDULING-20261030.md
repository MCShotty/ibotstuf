# Original cache phase scheduling — 30 October 2026

Checkpoint 267 binds cache-phase state to the actual function-ordering pass
and distinguishes optimizer entry sites from binary-context lifetimes.
Eleven original normal-CFG queries and 26 GNU-corroborated instruction
boundaries pass. This is static reverse engineering; no new native fixture,
optimizer application or generated code is built or executed.

The function-ordering call is the virtual invocation at **`0x166f03`**, resolving
to **`0x355730`**. Checkpoint 265 incorrectly labeled the direct call at
`0x167045` as function ordering. That call is the optional **AngelFireMAPAdder**
data-map pass. The splitting-before-ordering conclusion remains correct, and
all earlier native results remain valid. The original checkpoint's sealed
snapshot and auditor are preserved; a separate role qualification records the
correction.

Product source 298/build 241 and r37 remain unchanged. Optimizer releases
remain paused until reverse engineering is complete.

## Actual pass roles and phase state

The complete main optimizer contains one direct call to splitter `0x34e990`,
at `0x166c11`. It constructs the function-ordering pass afterward, selecting
vtable `0x1e74258` at `0x166c78`. The virtual invocation at `0x166f03` uses slot
`+0x20`, whose original pointer is `0x355730`. Original MSVC RTTI names that
class `ReorderFunctions@bolt@llvm`.

The subsequent pass uses vtable `0x1e74378`, constructed at `0x167025`, with
method `0x35be00` called directly at `0x167045`. Its RTTI names
`AngelFireMAPAdder@bolt@llvm`. It is associated with optional data reordering,
not the function-ordering flag observed after ordinary optimization.

The original 0x638-byte context constructor `0x2d9f60` writes DWORD
`0x00010000` at `+0x424`, producing bytes `[0,0,1,0]`. In particular, finalized
ordering `+0x424` and warm-state `+0x425` start clear. The context factory
`0x2d5610` calls this constructor at `0x2d6b91`. The frontend's direct factory
call is at `0x17385f`.

Inside the real ordering pass, `0x356fae` calls placement helper `0x354650`.
The following instruction at `0x356fb3` sets context byte `+0x424` to one.
There is no normal CFG path from the main optimizer's ordering call back to
its earlier split call. The main entry therefore does not itself repeat that
split after publishing its function order.

Publication is conditional on successful ordering. The compiled mode-seven
path calls helper `0x3579e0`; a non-null output error reaches `0x356361`, which
transfers it to the pass caller and returns without setting the flag. Every
normal return in the recovered dispatch graph either crosses the finalized
store or this error transfer. An unconditional flag-setting rule would lose
that original behavior.

The original mode table at `0x3579c0` has eight DWORD slots, seven non-null.
Slot three is zero. The audit closes the normal graph using the seven actual
non-null targets and preserves the zero entry as data. It makes no new claim
about which enum values the option parser accepts and does not substitute a
target for the null slot.

## Frontend entries and owner lifetimes

The complete translator at `0x170150` contains these two direct optimizer
calls:

| Entry site | Immediate preparation | Mode argument | Following emission | Owner destruction |
| --- | --- | ---: | --- | --- |
| `0x1750ad` | `0x160d00` at `0x17509f` | 1 | `0x1750b9` | `0x17520b` |
| `0x17b10b` | Lift at `0x17b0d3`, profile application at `0x17b0f4` | 0 | `0x17b2aa` | `0x17b3c3` |

Both use stack owner address `RBP+0x4e0`. That reused address does not establish
that the binary context survives between calls. For each entry, the audit
removes its actual owner-destructor call from the normal CFG. Neither
optimization site, including the same site again, is reachable afterward.
No normal function return is reachable either. The destructor therefore
separates subsequent optimizer entries and normal return from that owner.

The enclosing frontend contains loops. Without the lifetime boundary, its
syntactic CFG can reach either optimizer site from the other. Such paths are
not proof that stable option predicates permit the sequence dynamically, and
they do not prove reuse of an ordered context. The earlier persistent-storage
gate distinction remains documented in `RANGE-EDGE-PROJECTION-20261024.md`.

This closes the direct intraprocedural inference: the two visible sites do not
supply a second optimization pass on the same surviving owner. It is not a
whole-frontend execution or a proof about reentrant callbacks, exception
paths, or every possible externally supplied context. Checkpoints 265–266's
post-order experiments explicitly call the late dispatcher and retain that
disclosed boundary.

## Complete original bodies and evidence

Canonical evidence is `evidence/20261030-cache-scheduling/audit-03/`.

| Original body | Closed normal instructions | Complete covering intervals |
| --- | ---: | ---: |
| Main optimizer `0x166240` | 1,152 | 1 |
| Translator `0x170150` | 10,523 | 1 |
| Function ordering `0x355730` | 1,980 | 2 |
| Data-map pass `0x35be00` | 115 | 1 |
| Context factory `0x2d5610` | 1,565 | 1 |
| Context constructor `0x2d9f60` | 571 | 1 |
| Preparation `0x160d00` | 1,601 | 1 |

The complete translator interval contains 10,599 linearly decoded instructions;
its normal graph excludes unreachable padding. All three translator tables and
three preparation remainder tables have byte-bound bases, indices and targets.
The ordering table embedded at the end of its unwind interval is explicitly
separated from code. No unresolved normal jump remains in these scoped graphs.

Independent GNU decoding corroborates the 26 selected stage, constructor,
publication, error, entry and destruction instructions. Both five-slot pass
vtables and the ordering table are separately byte-bound. These are static
checks, not native instruction traces.

Two initial auditor assumptions are retained and corrected. `audit-01` treated
unconstrained whole-frontend reachability as if it were a same-owner query.
`audit-02` assumed that every ordering return publishes the finalized flag,
overlooking the original mode-seven error transfer. `audit-03` checks the
lifetime boundaries and both publication/error paths explicitly. Preliminary
flat decoding of the embedded table and the null table slot are qualified as
setup diagnostics. Original code and previous evidence are unchanged.

Further work includes the actual placement helper/private graph handoff,
broader cache graphs, complete EH outlining classification/trampolines and
optional production integration. Existing held work remains held; no optimizer
release accompanies this checkpoint.
