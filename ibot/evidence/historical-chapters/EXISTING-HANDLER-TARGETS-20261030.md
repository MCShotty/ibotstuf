# Existing function targets in C++ exception metadata — 30 October 2026

Checkpoint 256 connects existing-function lookup to the complete original
two-function pipeline. Eight native lifetimes and an independent model match
**2,912 output bytes**, metadata, target symbols, auxiliary records and both
relocation queues. The checkpoint 255 observer executable is reused unchanged;
there is no new executable build or optimizer release.

Exact entry addresses bypass thunk creation. Interior addresses do not match
the function lookup and still receive a shared thunk. The complete output also
exposes a format-specific distinction: **FH3 retains a known cleanup target's
raw source RVA, whereas FH4 rewrites it to the generated function entry**.
Both formats rewrite the corresponding catch-handler target correctly within
the supplied output model.

## Controlled source changes

The inputs extend checkpoint 255's regular FH3 and typed regular FH4 source
images. Functions A and B remain at source RVAs `0x7000` and `0x7100` with
their original 128-byte bodies and actual producer-created exception records.
Each input changes only two raw DWORDs shared by both functions: the first
active cleanup action and catch handler. The main handler remains `0xb000`.

Each format has four controls: target B's exact entry or B plus four bytes,
with either A or B made hotter by the `[100000,10000]` / `[10000,100000]`
profile counts. FH4 source field positions are derived by decoding its
compressed cleanup and catch records. The independent audit reconstructs
every input byte from its sealed predecessor and the two recorded changes.

The actual complete source constructor/insertion, lifting, profiling, default
optimization, emission and destruction remain the same as checkpoint 255.
The source metadata tree is the previously declared borrowed valid two-node
view of actual original data/control pairs. No synthetic backend function or
precomputed destination symbol is supplied.

## Lookup and writer behavior

The FH3/FH4 preparation methods search the context's function tree using the
absolute target address. An exact existing entry skips the missing-target
helper, leaving the expanded cleanup and catch fallback-symbol fields null.
The entry is absent from the shared thunk cache. An interior address misses
that lookup, invokes the original thunk helper and fills both fields with the
same cached thunk symbol.

The output resolver at `0x118c20` can resolve a target directly from the
function tree even when its supplied fallback symbol is null. It selects the
existing function's first entry symbol and writes its output RVA. This is the
path used by both catch writers and by active FH4 cleanup entries.

FH3 has an earlier guard. At `0x12020a` it loads the prepared cleanup symbol;
`0x12020e..0x120211` skips resolution if that symbol is null. The raw action
DWORD has already been copied into the output. The known-entry control
therefore keeps `0x7100` in both FH3 cleanup records. Its catch handler still
uses the common resolver and becomes B's generated entry. FH4 instead guards
on cleanup kind and calls the resolver for the active action regardless of
the null fallback symbol.

| Source target | FH3 cleanup output | FH3 catch output | FH4 cleanup/catch output |
| --- | --- | --- | --- |
| B entry `0x7100`, A hotter | `0x7100` | 16 | 16 / 16 |
| B entry `0x7100`, B hotter | `0x7100` | 0 | 0 / 0 |
| B interior `0x7104`, either order | thunk 31 | thunk 31 | thunk 31 / thunk 31 |

Zero in the B-first output names its generated entry; it is not an absent
target in these rewritten records. The interior thunk's absolute pointer slot
names **source base plus `0x7104`**, rather than generated B plus four bytes.
Both cleanup and catch references reuse that one thunk within each owner.

There are sixteen known-entry references across the four exact controls:
twelve receive generated entries, and the four FH3 cleanup fields retain their
source RVA. All sixteen interior references use the shared fallback thunks.
This records the original serializer's behavior; application exception
execution is outside this chapter.

## Placement and independent composition

Source-address order still assigns all auxiliary records to backend function
A. Profile counts still reverse emitted function order. Shared thunk code
follows both nine-byte bodies, with the first body padded to 16 bytes. The
first output record reports the global auxiliary-data span, independently of
which source function owns the vector.

| Format / target | Shared thunks | Hot-code end | Auxiliary-data end | Complete image |
| --- | ---: | ---: | ---: | ---: |
| FH3 exact entry | 3 | 48 | 104 | 424 |
| FH3 interior | 4 | 56 | 120 | 440 |
| Typed FH4 exact entry | 2 | 40 | 88 | 288 |
| Typed FH4 interior | 3 | 48 | 104 | 304 |

The independent model accepts raw metadata and profile counts. It predicts
exact function membership, skipped/created thunk targets, shared type data,
body ordering, 3/5/7-byte NOP alignment, pointer slots and both functions'
metadata. All eight complete images match byte for byte. Both relocation
queues match; a separately materialized model disassembles every thunk's
indirect jump and checks its pointer-slot destination. The actual output-origin
allocation changes only at the expected absolute pointer slots.

The unchanged generic reference writer differs from the original in twelve
explicit FH3 DWORDs. Eight are the previously recovered base-plus-zero cleanup
thunk behavior. Four are this checkpoint's known-cleanup source-RVA retention:
the reference resolves them to generated B's entry. The audit records each
field's reference and original value and models these differences explicitly.
FH4 requires no reference adjustment. Product code and reference sources remain
unchanged.

## Validation and evidence

Across eight owners, checks cover sixteen source functions, 24 shared thunks,
32 auxiliary records including eight type records, 2,080 metadata bytes and
24 entries in each relocation queue. Default optimization removes 1,904 NOPs,
reducing 1,952 architectural instructions to 48. Each owner destructor clears
the original shared cache while retaining its sentinel. All output, source
objects and produced records are destroyed. Raw source and original DLL text
remain unchanged, with no additional pipeline or destructor exceptions.

Evidence is `evidence/20261030-existing-handler-targets/`. All eight native
`original-01/` controls and the independent `audit-01/` pass on their first
attempt. Five complete exception-directory intervals are retained before
interpretation: both preparation methods, both output methods and the common
target resolver, totaling **15,960 bytes and 3,876 instructions**. Static checks
bind the exact-match branches, FH3 null guard, FH4 kind guard and late target
lookup to their original instruction bytes.

The source functions are controlled emission inputs; no generated handler,
cleanup, installer or application executes. Broader mixed-handler ownership,
whole-module discovery and optimization parity remain separate work. Optimizer
app releases remain paused until reverse engineering is complete; product
source 298/build 241 and the existing r37 release are unchanged.

Native aggregate:
`e9c9f920e3bba1bd47503baaf1d7af91ed11129b64cb47b83fabad6e4904198a`.
Independent comparisons:
`f5235ee5f9418da18910a0221a79786d5f133817acc5cb78212adebbff66ff0c`.
Reused executable:
`29bb4c1084a83120e71c9f6fd95fd50a4737511deae4b2d1d71216168fdd7ce5`.
