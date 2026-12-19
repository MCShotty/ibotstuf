# Interleaved access preparation and helper IR — checkpoint 306

Checkpoint307 captures the original generated counter and its actual Use
graph, identifying the missing phi. See `HELPER-INDUCTION-20261101.md` for
that evidence and the remaining deferred/full definition-merge route. The
checkpoint306 observations below remain unchanged.

The original preparation stage is an adaptation of LLVM's interleaved memory
access analysis. Its descriptor producer, group layout and compiled group
factor limit are now recovered. Twenty-one original predicate queries match
the frozen prediction, including the actual default limit of eight.

The earlier null-pointer failure is explained by a specific empty row. A fresh
array-memory source produces all four predicted descriptors and returns from
preparation. It then reaches helper IR setup, whose nested worker rejects its
synthetic loop. The original caller ignores that result and dereferences an
unset output pointer. Both whole-pass owners remain failed observations;
successful prefix predictions do not imply completed transformations.

Evidence: `evidence/20261031-vector-preparation/`.
Canonical audit: `audit-02/contract.json`, SHA-256
`884918109274dc0a10cfec4452af358bd4fcdb865df59b007842e1973713688d`.
Comparisons: `audit-02/comparisons.json`, SHA-256
`c82554eec779882e320a233539c066b54ce1bad205ef449b6fcfb2679db32604`.
Product source 298, compiled core 241 and release r37 remain unchanged.
No optimizer application is issued.

## Preparation contracts

`80dbe0` corresponds structurally to `collectConstStrideAccesses`, `80ed00`
to `analyzeInterleaving`, and `80e700` populates the dependence map. These
identifications use original dataflow and the retained official LLVM 19.1.0
comparison sources. They do not establish identity with Intel's private
revision or make public LLVM source authoritative over the supplied binary.

The original option is `max-interleave-group-factor`: object `20f6d80`,
value at `20f6e00`, name at `1eb59d0`. Initializer `1fc930` stores literal
eight at `1fca39`, with a second default copy at `1fca63`. Predicate `456ae0`
accepts signed strides whose absolute value is between two and that limit.
The original queries accept fourteen cases and reject seven; the complete
option bytes remain unchanged across those queries. The group limit and the
worker's separate literal eight have distinct roles.

`4566f0` looks up an instruction's group. `456b00` constructs a 48-byte group:
factor DWORD at zero, reverse byte at four, alignment-log byte at five,
member map at eight, key bounds at `20/24`, insertion instruction at `28`.

The output state supplied to `80dbe0` has a 24-byte map prefix followed by a
SmallVector header: row buffer at `18`, count at `20`, capacity at `24`.
Its rows and descriptors are both 32 bytes:

| Record | Offset | Meaning |
| --- | --- | --- |
| Row | `00` | AbstractInstruction/value pointer |
| Row | `08/10/18` | Descriptor vector begin/end/capacity |
| Descriptor | `00` | Signed element stride |
| Descriptor | `08` | Address SCEV pointer |
| Descriptor | `10` | Allocation size in bytes |
| Descriptor | `18` | Alignment logarithm byte |

Noncall memory values use flag `84` and memory object pointer `180`. Calls
use their 16-byte memory-reference list at `190..198`. Memory object field
`1e0` is the symbolic MC displacement expression pointer: three actual caller
references match their source MC expression addresses exactly. It is not the
symbol address. Constructor `7f6400` stores this pointer from its seventh
argument, initializes pointee type `1f8` to null and alignment `200` to one.

The producer inserts a row before checking its memory operands. A nonzero
symbolic displacement skips descriptor generation and can therefore leave an
empty row. Pointee type and DataLayout supply the allocation size; padded
types are excluded. `7fd020` requires a matching-loop, constant-step AddRec
and an integral step/allocation-size quotient. Alignment uses the logarithm
of field `200`, rather than an arbitrary bit mask.

The LLVM type-size switch at `80e20b` has 22 entries. Its zero targets are
IDs 7, 9, 12, 14 and 20: void, metadata, token, function and typed pointer.
The closed walk explicitly follows the supported nonzero cases only. It is
not a claim about arbitrary unsized inputs. the static decompiler's initial producer C has
a bad-data default and retains that qualification. The independent original
RIP-reference search finds the option initializer that the static decompiler's incomplete
reference database misses.

## Two retained original observations

The first source has three symbolic caller loads, one indexed byte store
and three calls. Its seven preparation rows have descriptor counts
`[0,0,0,1,0,0,0]`. The indexed store has stride one and size one. The empty
rows are `VMULSSrm_Int`, `VMOVSSrm` and `VFMADD231SSm_Int`; each carries the
source MC displacement expression for the constant data symbol.

At `80f3a6`, the inner earlier-access row A is the third load, while B is
the byte store. The outer path checks B's descriptor range. The inner path
checks that A is not a call, then reads its first descriptor without checking
whether that range is empty. The original faults at `80f3aa`, with RCX zero.
B need not have an interleaved stride for this dependence scan to execute.

The second source changes only the caller's three memory accesses to
`[R13+RBX*4]`; R13 preserves the array argument. Its four saved registers
and 40-byte shadow area maintain the Windows call alignment. The helper's
sixteen required symbolic references and caller's outside-loop initializers
remain present. New constants, return values and profiles give this owner a
separate frozen input. No earlier owner is rerun.

All five fields of the conditional descriptor prediction match: four noncall
memory rows, counts `[1,1,1,1]`, sizes `[4,4,4,1]`, strides `[1,1,1,1]` and
zero symbolic caller displacements. Preparation returns at `31e0c7`, and
helper setup is reached at `31e276`. The observer reports zero dropped
records. Its frozen native timeout is 60 seconds; the attempted optional
outer-source timeout substitution did not match, as recorded before its run.

The subsequent original failure is at `31bf4f`, dereferencing RSI equal to
two. The crash event's RCX equal to one is incidental to this instruction.
The original stack includes `31b8fb`, `31e27b` and `31f552`.

## Helper construction and remaining boundary

`31b7e0` invokes `31bc10` for the helper. `31a830` clones its source blocks
and instructions, omits returns and constructs a synthetic loop. Its counter
comes from the original module's register factory. Builder slots `1f0`,
`208` and `1a8` resolve to `7a3610`, `7a3880` and `7a2000`: the selected
integer forms emit XOR-zero, ADD-one and a register compare. The builder
selects 32- or 64-bit forms from the type. This describes original code;
it does not establish why the later abstract recurrence is missing.

`31bc10` creates the helper's abstract function and calls `31df40` in mode
one, passing `RBP-20` as the output slot. The nested count path sees a
constant left SCEV (type zero) and unknown right SCEV (type fifteen), with
predicate 33. It cannot compute the count and the nested worker returns
false. This differs from checkpoint 305's constant-right-bound rejection.

After `31be1c`, the caller does not test the returned AL before it reads the
output slot at `31bf4b` and dereferences it at `31bf4f`. No fake output,
instruction patch, changed original RIP or assertion suppression is used.
The remaining task is to trace this synthetic induction variable through the
abstract definition/SCEV bridge. A new whole-pass input needs a concrete
contract from that trace; another unchanged original run adds no evidence.

## Verification and workspace repair

The audit checks both frozen input packs, source snapshots and prediction
receipts. There are 200 selected decisions, 12,038 watched-boundary
observations and 6,174 distinct watched boundaries. Both outer workers are
admitted; one preparation call returns. Neither whole pass returns normally,
so final cleanup and whole-owner preservation are unverified for these two
failed observations. No machine lowering, application execution or completed
vector transformation is recorded.

Twenty-one closed normal flows contain 4,604 operations, under the explicit
type-switch domain above. GNU independently matches 9,944 selected instruction
boundaries. Fifty-nine cached ranges, totaling 43,423 bytes, match the original
DLL `450c09e3...`. Cached identity receipt SHA-256:
`ec5437722c2490de2ddd87e18e54582455976ff6bb9ddf243874c16118c872d5`.
The cached executable metadata still names `fc5f7d3b...`; selected-range
agreement is not a whole-cache identity claim. Audit 01's mistaken derivation
filename is retained; audit 02 corrects that path without changing native
results or models.

The workspace was also repaired at the user's request. Consolidating identical
historical evidence reclaimed 1,702,055,936 net bytes and left about 2.8 GB
free. Every path and file content was retained; 1,458 paths now share storage
with an identical historical file. The unchanged checkpoint-305 root manifest
still verifies all 181,072 entries. static-analysis, the static decompiler's existing project, Wine,
the compiler and required Python modules work without reinstalls. Detailed
receipts and the post-repair root verification are in `workspace-repair/`.
