# Complete original handler image emission

Checkpoint 251 connects original-produced FH3/FH4 metadata through complete
source lifting, profile application and default optimization to the complete
image emitter, `0x1408b0(owner)`. Four canonical native component lifetimes pass
under Wine, including complete owner, output, source-object and metadata-record
destruction. An independent audit matches all 880 serialized image bytes,
generated data, metadata and relocation records on its first run.

## Distinct source and output bases

The translator constructor's fourth argument supplies the translation origin
at owner `+0x2a8`; its fifth supplies the source module base at `+0x90`. Earlier
ordinary emission fixtures used the same allocation for both. That does not
work for these generated pointer records: the emitter populates their absolute
slots at the translation origin while also retaining serialized bytes and
relocation records in its result container.

Two retained diagnostic runs complete FH3 emission, then fail the harness's
whole-source immutability check before destruction. The second records the
exact 27 changed bytes. They match the five generated absolute pointer slots,
not the function's source code. Both constructor arguments pointed to that
same owned source allocation. These are fixture aliasing failures, not failed
original emitter calls or complete successful lifetimes.

The canonical fixture supplies a separate 64 KiB output allocation. All four
source images and original loaded text remain unchanged. Every byte of each
output allocation is checked against an independent model containing only the
expected absolute pointer values. Serialized images still contain relocation
placeholders; they are captured separately from the origin allocation.

## Actual preparation arguments and generated records

At `0x14271e`, writer slot `+0x18` receives the writer in RCX, a temporary
output vector in RDX, the backend function in R8 and the metadata node's shared
data pair in R9. RDX is not the backend function. The original registry binds
this slot to FH3 `0x11f770` or FH4 `0x11b1e0`.

Preparation appends 48-byte auxiliary records to the **backend function's**
vector at `+0x10`. This is not the separately constructed source object's
`+0x10` field. The canonical results contain eighteen kind-three pointer records
and two kind-two type records. The type records are 32-byte aligned copies of
the declared FH3 source type header/name. The FH4 seed catches are untyped;
typed FH4 preparation retains its earlier separate component evidence.

| Family, regular or GS | Image bytes | Thunks | Pointer slots | Type records | Runtime/metadata begins |
| --- | --- | --- | --- | --- | --- |
| FH3 | 272 | 5 | 5 | 1 | 112 |
| FH4 | 168 | 4 | 4 | 0 | 72 |

Each image begins with the retained nine-byte SUB/ADD/RET body, followed by
six-byte RIP-indirect jump thunks and alignment padding. Its hot code range is
`[0,40)`. Pointer and type data follow, then the runtime-function row, unwind
prefix and complete language-specific data. GS prefix fields survive source
copying despite the fresh FH3 GS descriptor/data tags being five/one.

The independent model derives thunk/data order from raw handler, cleanup and
catch records. It checks all eighteen external absolute relocations, eighteen
internal RIP-relative relocations, cloned bytes and container boundaries. A
separate materialized model applies both queues and verifies every thunk's RIP
target by disassembly. It does not execute those handler/cleanup/catch targets.

## Removed and retained source labels

The removed FH3 state-one label at source offset 32 remains undefined, with
zero value. The retained labels at offsets zero and 64 acquire output-origin
values zero and four. The writer emits only the surviving state transitions;
the removed label needs no output placement.

FH4's empty catch-continuation labels at offsets seven and 32 both acquire
output offset four, shared with the next nonempty block at source offset 64.
Both emitted catch continuation RVAs are four. For both families, the effective
output IP states are `(0,0)` and `(4,-1)`; the FH3 encoded map retains its known
plus-one boundary convention. All 512 metadata bytes match the independent
raw-source/layout model described below.

## Explicit FH3 reference-writer difference

The complete path confirms the earlier isolated FH3 preparation observation:
a cleanup action RVA of zero is resolved as the source base and receives a
thunk. Here its thunk RVA is 21, and the original writes that value into the
corresponding cleanup row.

The current reference `cpp_eh.rewrite` helper instead keeps that action field
zero. Its remaining metadata bytes match. The audit explicitly records this
one DWORD difference in each FH3 case, then applies the independently recovered
zero-action rule to its expected model. FH4's reference metadata matches without
that adjustment. This is a disclosed parity difference, not a claim of complete
reference-writer equality or a production fix. No handler executes here, so no
application exception consequence is assigned to this controlled observation.

| Evidence | SHA-256 |
| --- | --- |
| Four complete native lifetimes | `0dcbb1062e64faa7c76b591caccd1943a480707fbf3d9f24c1448873914ce84d` |
| Whole-image/data/metadata comparisons | `62eaf871a7bdb1fd00aa0be7392cb984c597058fe23ea3fffe8f36c426394607` |
| Retained aliasing diagnostics | `ab778075fa91c3efa1c975e4e49d11b91d2370207b7230484ef92749d71a29ae` |
| Complete emitter extent | `a1f497de6cf0e5b910b8061b13b38351601e9dbde6f66ca67e9645f9d8827f55` |
| Native fixture source | `b1c2a8ca4941cf40e3bbd389ae5cfef826a1ca055183348fa67fd75d232dbd59` |
| Native fixture executable | `cdba36a4f59500dbf0c5a89fffa845dc5b9ba02222a60b1ebdb08bd8bff5e553` |

Evidence is `evidence/20261030-handler-image-emission`: `original-03` is
canonical, `audit-01` passes, and both earlier diagnostic outputs are retained.
The full emitter and both symbol-preparation extents are read before filtering:
10,799 instructions across 51,660 bytes. The canonical producer raises eight
expected handled C++ exceptions; emission and destruction add zero C++ or other
exceptions.

The borrowed metadata lookup tree and owned raw source retain the preceding
chapters' input boundary. This is complete component emission, not whole-source
metadata discovery, installation, handler execution or application execution.
Typed FH4 and other handler-family full-output connections remain further work.
Product source inventory 298 and compiled build 241 are unchanged. No optimizer
app is built or released; releases remain paused until RE is complete.
