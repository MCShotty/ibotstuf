# Original source-discovery records and prefix consumption — 30 October 2026

Checkpoint 257 recovers the actual `FuncDiscoveryInfo` reader and the enclosing
caller's source-construction rule. **52 complete native reader calls** match
an independent field model. Two connected original owners use the decoded
bounds and match all **768 output bytes**, metadata and both relocation queues.
The connection includes an explicit host forwarding step; the complete
enclosing frontend and whole-module discovery are not executed.

The caller consumes a **ready prefix**, stopping at the first false flag.
A later true flag remains in the pending suffix. This differs from filtering
all true rows independently and matters when reproducing discovery progress.
Product source 298/build 241 and r37 remain unchanged. Optimizer releases
remain paused until reverse engineering is complete.

## Native record contract

Canonical RTTI identifies the 32-byte class as `FuncDiscoveryInfo` and its
input wrapper as
`FlatbuffersDeserializedObject<ibtpgo::flatbuffers::FuncDiscoveryInfo>`.
The class vtable is at `0x1e6dc58`; its reader method is `0xd6f80`.
The native fixture supplies the same typed wrapper shape used by the caller.
The original CRT RTTI cast and complete reader execute unchanged.

| Record field | Source-table slot | Reader behavior |
| --- | --- | --- |
| `+0x08`: source offset | 0 | Reads an unsigned 64-bit value; absent means zero |
| `+0x10`: source size | 1 | Reads an unsigned 64-bit value; absent means zero |
| `+0x18`: flag | 2 | Reads a byte and normalizes nonzero to one; absent means zero |

“Ready” describes the flag's observed caller behavior; no additional private
field name or profitability meaning is assigned. The reader returns true for
every supplied valid table shape. It preserves the vtable and padding bytes,
overwriting all three fields even when their table entries are absent.

The 44 reader controls cover all eight field-presence combinations, shortened
4/6/8-byte vtables, zero/one values, offsets above 4 GiB, the maximum unsigned
64-bit offset, a size with bit 63 set, and raw flag bytes 0/1/2/255. Fields begin
poisoned. Independent checks match every resulting byte and zero default;
there is no DWORD truncation in the reader. The raw tables stay unchanged.

## Enclosing caller and pending suffix

The complete canonical frontend interval is `0x170150..0x17bc24`.
Its source-object loop uses 32-byte records. At `0x172cae..0x172cb4`, a false
flag branches out of construction to `0x172e2a`. The false path eventually
advances the pending pointer by the current record index times 32 and subtracts
that index from the remaining count. It does not resume the construction loop
at the following row. If all rows are consumed, the pending pointer/count
become zero.

For each consumed row, the original calls source constructor `0x186750`, adds
the source module base to the decoded 64-bit offset, copies the decoded 64-bit
size and inserts the object through `0x131d60`. The false flag therefore marks
a consumption boundary for this path, rather than an individual row filter.

The connected fixtures decode four records per owner:

1. A at `0x7000`, size 128, raw flag two.
2. B at `0x7100`, size 128, raw flag 255.
3. Unusable bounds with a false flag.
4. Unusable bounds with a true flag, behind the boundary.

The host forwards only the first two actual decoded records to the already
recovered original source constructors and map insertion. It records pending
index two and pending count two. Both suffix rows remain pending, including
the final true row. This bridge follows the recovered rule; it is not a native
execution of the enclosing loop. The existing observer's bounded layout checks
also remain explicit and are not attributed to the original 64-bit reader.

## Complete owner checks

Regular FH3 and typed regular FH4 source images run through complete original
lifting, profile application, default optimization, emission and destruction.
Both input headers contain zero function bounds; the actual decoded prefix
supplies those bounds. Backend source addresses and sizes agree in every
captured phase. Counts `[10000,100000]` place B before A in output.

Independent composition matches 448 FH3 bytes and 320 FH4 bytes, 520 metadata
bytes, nine thunks, eleven auxiliary records including two type records, and
nine entries in each relocation queue. Actual output-origin writes match the
absolute pointer slots. The unchanged reference's two FH3 base-zero cleanup
differences remain explicit through the inherited composition model.

Default optimization removes 476 NOPs, reducing 488 architectural instructions
to twelve. Both source objects and produced metadata records in each owner
are destroyed; the shared cache clears. Source images and original DLL text
remain unchanged, with no additional pipeline or destructor exceptions.

## Evidence and corrections

Evidence is `evidence/20261030-source-frontend-boundary/`. Canonical native
observations are `original-02/`; independent checks are `audit-02/`.
The first reader observations and images are valid, but the first host bridge
filtered the entire list. Its `qualification.json` preserves that distinction.
The corrected controls explicitly place a true row behind the false boundary.
Only the canonical controls are counted above.

Four complete exception-directory intervals are retained before interpretation:
the frontend, reader, writer and generic input method, totaling **48,740 bytes
and 10,835 instructions**. Static checks bind the prefix exit, pending update,
field widths, original constructor and map insertion to their exact bytes.

The existing static-analysis project is used read-only. Its import SHA metadata differs
from the canonical DLL; selected-memory hashes independently match all
**48,084 requested bytes** of the pinned input. No whole-project identity is
claimed. A large-function decompilation timed out after sixty seconds with a
one-byte cached function body and is retained, not used as an oracle. An
earlier wrapper-directory setup error occurred before static-analysis launch and is
also retained. Neither tool was reinstalled.

No generated handler, cleanup, installer or application executes. Remaining
boundaries include the enclosing discovery-list producer, complete native
prefix-loop execution, source-file metadata construction and whole-module
frontend integration.

Native aggregate:
`f17abdb40da15f7354449ab9e2d5b344726dd246c0a8f8599b298596966a3c59`.
Decoded-record comparisons:
`60ad7d24e16fa2e5ae0629e33754b3059da77bcde61fc20b6fa41dfc012e9c09`.
Complete-owner comparisons:
`2b90b9756e7bb5cbfe092693e2671ad403d6d910e805255deddec72574b469bc`.
