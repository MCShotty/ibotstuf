# Original function-ordering policies — 30 October 2026

Checkpoint 270 binds the eight registered ordering names to the exact compiled
dispatch table and recovers the original `none` and `exec-count` behaviors.
Seventeen native owners independently match **170 sorting controls, 6,120
output slots and all 51 function-index fields**. The original padding-string
parser supplies an unexpected input to execution-count ordering.

All native controls and the complete auditor pass on their first executions.
Product source 298/build 241 and r37 are unchanged. Optimizer releases remain
paused until reverse engineering is complete; this chapter produces no
optimizer application or package.

## Registered names, default and dispatch

Initializer `0x1f7c30` constructs eight forty-byte literal records. Constructor
`0x30d8f0` reads their names, descriptions and byte-sized enum values, and copies
default **2** into the option object at `0x215efd8 + 0x80`. The complete ordering
method reads that same value at `0x215f058`.

An isolated execution of the original 115-instruction literal-construction
prefix reproduces every record, string and value. Its stack/prologue register
inputs are disclosed. It stops before vector allocation; it does not claim
execution of the complete initializer or option parser.

| Registered name | Value | Original dispatch RVA | Established behavior |
| --- | ---: | --- | --- |
| `none` | 0 | `0x356f9d` | Common source-order fallback; native controls here |
| `exec-count` | 1 | `0x35587b` | Original count sorting and index assignment; native controls here |
| `hfsort` | 2 | `0x3559a1` | Calls `0x830380`; covered by earlier ordering chapters |
| `hfsort+` | 3 | **zero** | Registered literal with a zero-RVA table entry; not invoked |
| `cdsort` | 4 | `0x3559cf` | Inline compiled branch; algorithm closure remains open |
| `pettis-hansen` | 5 | `0x355fb8` | Calls `0x834210`; algorithm closure remains open |
| `random` | 6 | `0x355fce` | Calls original CRT `srand`, then `0x830e70`; closure remains open |
| `user` | 7 | `0x355fef` | Named-order branch; complete format/behavior remains open |

The dispatcher sign-extends the option byte, loads a DWORD from `0x3579c0`,
adds the image-base register and jumps. Consequently value three's zero RVA
would target the **PE image base**, rather than an absolute null pointer.
The zero slot is preserved. No substitute target is invented and this mode
is not executed. This refines checkpoint 267's unlabelled zero-slot record;
the new registration binding does not establish a successful whole-frontend
command-line invocation for that mode.

The random branch reads seed `0x217d680`, the same storage used by splitting.
This is not an independent random-order seed. Future controls must explicitly
separate it from the inherited research header's split-seed field.

## `none` is an index-assignment policy

Both modes zero and one skip private call-graph construction. Their pass graph,
arc list and graph-to-function mapping remain empty in all seventeen owners.
The common placement helper still runs and the original pass publishes its
finalized byte afterward.

For an unassigned function, common placement requires a known function count
and profile quality exactly one. It assigns consecutive indices in source
address order. Known count zero is accepted. This fallback does not test the
ignored-function byte or sort by count.

Thus source caller/current/callee receive `0,1,2` under `none`, even when the
current function is ignored and has a larger count. Giving the current
function partial profile quality or the unknown-count sentinel leaves it
unassigned and gives caller/callee `0,1`.

## Exact execution-count comparator and publication

Mode one collects actual function pointers in source address order. At up to
32 entries it calls `0x3585c0`; larger vectors use `0x358750` with a temporary
buffer. The recovered comparator applies these rules in order:

1. An ignored left operand compares false; an eligible left operand precedes
   an ignored right operand. Ignored functions therefore stay after others,
   retaining their relative order.
2. A function with a nonzero `pad-funcs` result precedes an unpadded function.
   If both results are nonzero, their numeric values are not compared.
3. Within that group, a known count precedes the unknown sentinel.
4. Known counts sort in descending **unsigned 64-bit** order. Equal counts
   retain their input order.

Profile quality is not a comparator input. The subsequent index-assignment
loop skips only functions whose count is `UINT64_MAX`. A known-count ignored
function still receives an index, after sorting; a partial-quality function
also receives an index. These differ from the common fallback's admission
rules, rather than representing one shared eligibility predicate.

Examples below list indices in source caller/current/callee order; `unset`
means `0xffffffff`.

| Input difference | `none` | `exec-count` |
| --- | --- | --- |
| Counts `100000000,100000,100000000` | `0,1,2` | `0,2,1` |
| Current quality zero | `0,unset,1` | `0,2,1` |
| Current count unknown | `0,unset,1` | `0,unset,1` |
| Current ignored, count one billion | `0,1,2` | `0,2,1` |

Separate mode-one controls check equal positive counts, all-zero counts and
counts above the signed 64-bit boundary. All ties retain source order; the
two high-bit counts retain unsigned descending order.

Each owner also passes borrowed arrays to the actual original small and large
sorting helpers. Array lengths are `0,1,2,3,31,32,33,64,65,129`: 102 small and
68 large controls overall. The arrays repeat pointers to three real lifted
functions, making equal-key order observable. They establish stability and
the tested merge/buffer paths, not a 129-distinct-function whole pass. Original
sorting leaves all three borrowed function headers unchanged.

## Padding strings affect function order

Query `0x7affd0` reads the original `pad-funcs` string vector. The registration
describes it as a list of functions and byte amounts. The query parses the
colon-separated amounts, populates an original ordered name map and calls
the original anchored name matcher. The matcher checks symbol names and
alternate names; broad regex grammar remains separate scope.

The research bridge supplies short string records, without writing returned
amounts, graph edges, indices or phase bytes. Actual query results include
`[0,7,0]` for `owned.handler:7`, and `[1,0,99]` for caller/callee entries.
The count comparator treats one and ninety-nine as the same nonzero category.
Within that category the equal-count caller stays before the callee.

Other controls verify zero amounts, an ignored padded function, an unknown-
count padded function and duplicate `owned.handler` entries ending in zero.
For the duplicate key, the original parser overwrites the earlier amount;
the final zero result removes the ordering preference. A padded unknown
function may sort ahead of known unpadded functions, but the subsequent
publication loop still leaves its index unassigned.

Mode and the borrowed input vector are restored before owner teardown. The
query's original lazy map is process-local and is not asserted to have been
reset by that vector restoration. Every native case uses a fresh process.
The initial research description of this effect as a generic name priority
is superseded by the actual `pad-funcs` registration and query binding.

## Connection to actual late splitting

Every owner runs original early splitting, whole ordering and actual late
dispatch. The original supplies all indices and phase flags; the bridge
supplies the disclosed count/quality/ignored fields and block layout.

Independent models match all final fragment assignments and counters, plus
27 estimated block ranges for the nine admitted current functions. The other
eight current functions fail existing ignored/profile admission gates; no
new sizing result is inferred for those paths.

Two source-order layouts retain warm fragments with 22/10 hot/cold bytes:
ordinary `none` and the unsigned-count control. All other cases stay all hot.
Both warm layouts have three logical fragment IDs, including the empty middle
fragment. None proceeds to image emission or the separate serializer.

## Evidence and remaining scope

Evidence is `evidence/20261030-order-policies/`. `original-01` holds the first
`none` control; `original-02` holds the other sixteen. Their C source is
identical and executable identities are recorded separately. `audit-01` is
the first, passing independent audit.

The audit preserves complete covering runtime-function intervals for sixteen
relevant working routines. The chunk-merge helper's terminal CRT `memmove`
tail call is explicit; four unresolved dispatches inside that external CRT
implementation are excluded from the working helper's closed flow, rather
than silently treated as resolved.

GNU decoding corroborates **2,362 original instruction boundaries**, with
35 bound code/data ranges totaling 10,357 bytes. Of those boundaries, 115
belong to the actually emulated initializer prefix. The others are static
checks, not a native instruction trace.

The complete `cdsort`, Pettis-Hansen, random and user-order behaviors,
additional graph/profile shapes, production differences, EH outlining and
remaining frontend work are still open. Existing execution holds remain
unchanged. No optimizer app is issued with this checkpoint.
