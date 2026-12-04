# iBOT optimization parity

This is a new reconstruction record dated November 25, 2026. The surviving
task records end at original research checkpoint 380. [Retained observations
and original fingerprints](../evidence/retained-checkpoints.json) identify
which claims and inputs came from that work. This restart uses a separate
series of local reconstruction milestones.

## Reconstruction 1 · Control flow

Checkpoint 380 recorded 28 late empty-block removals and 28 edge forwards.
Its MOV control retained block 13 through early normalization and visited calls
in order `15, 4, 22`. The NOP input dropped block 13 and visited calls in order
`22, 4, 15`. The two orders are observations on separate inputs after early
normalization. Deleting an empty block from a fixed ordered list preserves
the order of the remaining call sites.

The first [offline normalization model](../reference/control_flow.py)
forwarded acyclic chains of empty or NOP-only blocks in a decoded CFG.
It protected the function entry, declared anchors, and exception handlers.

Four [regression checks](../tests/test_control_flow.py) passed. A separate
enumeration of 4,000 small graphs also preserved observable operations,
termination or cycling, and anchors. These checks establish the behavior
of the new graph code on constructed inputs. Original Intel pass decisions,
CALL visitation, and PE emission remain open.

## Reconstruction 2 · Official Intel reference and pass order

The uploaded Intel Platform Performance Package matched its published
SHA-256. The WiX manifest identified `KPEInstallerPackage.msi`, and the
MSI File table identified the cabinet member for `ibtpgo64.dll`. Both the
attached cabinet and KPE installer matched the manifest hashes. The
extracted DLL is version `1.0.10072.1125`, 36,988,664 bytes, with SHA-256
`a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`.
It has a separate identity from the checkpoint 380 DLL.
[Acquisition record](../evidence/intel-1.0.10072.1125/acquisition.json)

The dispatcher at RVAs `0x175ef0` through `0x1773e9` contains 23 identified
pass invocation sites. RTTI and relocated vtable entries identify the pass
objects. The audit followed 19 direct calls and four calls through those
objects' vtables. GNU objdump and Capstone agreed on the byte spans of all
1,309 instructions in the routine.
[Dispatcher audit](../evidence/intel-1.0.10072.1125/pass-dispatch.json)

| Selected site in dispatcher order | Call RVA | Method RVA |
| --- | --- | --- |
| Remove NOPs | `0x1763a4` | `0x331560` |
| Early CFG normalization | `0x176611` | `0x330050` |
| Indirect call promotion | `0x176868` | `0x359b60` |
| AngelFire inliner | `0x1768d8` | `0x3657c0` |
| Reorder basic blocks | `0x1769bc` | `0x3307c0` |
| Reorder functions | `0x176da8` | `0x3824b0` |
| Fix up branches | `0x176e19` | `0x331480` |
| Late CFG normalization | `0x176e83` | `0x330050` |

Both normalization sites call the same method and check the same 32-bit
option. Each reads the pointer at RVA `0x22502b0`, follows the field at
`+0x1f8`, and skips its call when the value at `+0x30` is zero. NOP removal
has its own earlier call site. Future test cases should therefore capture
NOP removal, early normalization, and indirect call promotion separately
before comparing the inliner's CALL visits. The normalization option's
default remains open.

## Reconstruction 3 · Historical audit and branch repair

The review indexed 240 task turns and recovered eight original research
chapters covering competing-call scheduling, exception metadata, layout,
branch repair, vector lowering, LBR integration, and prefetch.
Checkpoint 380's original report and verifier receipts are preserved.
The earlier summary's before and after labels now reflect the MOV and NOP
input controls. [Historical review](HISTORICAL-REVIEW.md)

On Intel build `1.0.10072.1125`, the normalizer checks for an empty
instruction vector and preserves both profile words when forwarding an
edge. When it finds two equal successors or rewires an incoming edge,
it invokes branch repair. The ordinary duplicate-collapse path stores
one successor, adds known counts as 64-bit words, carries forward the
all-ones unknown-count sentinel if either count is unknown, and sets
the merged miss count to zero. The dynamic-branch guard can retain a
duplicate. GNU objdump and Capstone agreed on all 388 instructions across
the six selected ranges. [CFG repair audit](../evidence/intel-1.0.10072.1125/cfg-repair.json)

This audit identified the need for separate NOP removal and guarded
duplicate-successor repair in the offline model.

## Reconstruction 4 · Graph passes and inliner queue

The NOP dispatcher passes a worker and a function skip predicate to the
shared scheduler. The predicate reads the function byte at `+0xfe`.
The worker visits decoded instructions in 32-byte slots from the end of
each block and erases a slot when the builder method at virtual offset
`+0xf8` accepts it. The offline model exposes this as `remove_nops` with a
function preserve flag and handles instructions already decoded as `nop`.
The builder's full opcode eligibility rules are still open.

`normalize` works on empty instruction vectors and retains the Count and
Miss of each forwarded incoming edge. It stops when a guarded predecessor
is encountered and keeps still-referenced blocks. Its ordinary conditional
repair uses 64-bit Count addition, the unknown-count sentinel, and a merged
Miss of zero. The model uses logical edges and derives predecessor order
from the supplied block and successor order. Nine graph tests and 6,912
constructed graph cases checked the model's forwarding and protections.
[Graph model](../reference/control_flow.py)

The per-function inliner at `0x3670e0` seeds its heap from the block layout
array at function offsets `+0x410` and `+0x418`. The same fields are used by
branch repair to find a neighbor in the layout. The inliner pops a block
and then scans its 32-byte instruction slots. The queue compares live block
Count words at `+0x98` as unsigned values, with all-ones treated as zero.
During descent it favors the right child on a tie. During ascent an equal
parent holds its place. When the cascade byte at RVA `0x2208eb0` is set,
the caller pushes the clone worker's returned block list in list order.

The offline queue matched all slots after 5,461 initial layouts, 41,868
pops, and 10,920 pushes against isolated instruction spans from the exact
DLL. The cases included 5,456 live Count updates. GNU objdump and Capstone
agreed on instruction boundaries across the ten audited spans. The queue
code establishes scheduling given the layout, counts, and inserted blocks.
[Queue model](../reference/inline_heap.py) · [Audit receipt](../evidence/intel-1.0.10072.1125/inline-heap.json)

## Reconstruction 5 · Clone continuation and callee profile

The `inline-cascade` option initializer stores `1` at the same RVA the
inliner reads before reinsertion. The clone worker registers its first
block, any continuation it creates by splitting after the CALL, and the
remaining eligible copies in the callee’s stored block order, as verified
with a different physical order in checkpoint 555. A callee entry block
with predecessors can cause a split at the CALL before the first registration.
For a multiblock callee when the CALL is already at block end, the worker
looks for a successor to reuse. That lookup takes a sole successor or
scans for a successor with a zero label field.

| Clone result | Instruction where the caller resumes |
| --- | --- |
| Continuation present | First slot in the continuation, for both a split and a reuse |
| Single-block callee | Cursor advanced through the copied instructions, at the caller suffix |
| Multiblock callee without a continuation | End slot of the returned block, which finishes the scan |

The caller charges the **returned block's** effective Count to the callee
profile. A reused continuation can supply a different Count from the original
CALL block. The statistic accumulates the requested amount before the callee
update clamps it to the available entry Count. The update scales block Count
and edge Count and Miss by the fraction of the entry Count that remains.
During scaling an unknown block Count becomes zero and unknown edge words
keep the sentinel. A zero request or zero or unknown callee entry Count
bypasses the update.

Isolated DLL runs reproduced three cursor returns, four successor lookups,
and seven profile updates. A request of nine against an entry Count of five
left an entry Count of zero. The audited cursor and clamp paths agree with
the corresponding observations in the surviving checkpoint 246 report.
Full clone construction, profile transfer to copies, and the original
checkpoint 380 CALL sequence still need a combined replay.
[Clone audit receipt](../evidence/intel-1.0.10072.1125/inline-clone.json) · [Checkpoint 246](../evidence/historical-chapters/COMPETING-INLINE-FRONTIER-20261030.md)

## Reconstruction 6 · Indirect promotion site selection

The `indirect-call-promotion` initializer sets `all`, enabling both the
profiled call and jump-table paths. The two modes can also run separately.
The scan uses the `CallProfile` annotation for the call path and gives a
recognized jump table its own gate. It skips a CALL when the builder
can already resolve its target.

The `icp-top-callsites` initializer sets `99`. A zero value bypasses this
preselection pass. The pass sums the target weights returned for each site
and sorts the 24-byte site records. The verified small-range sort orders
records by descending unsigned weight, then instruction and function
pointer values. The selection budget uses single-precision multiplication
and truncation to an integer. Selection continues through sites tied with
the last admitted weight after the budget runs out. The pass writes `DoICP`
to mark each chosen site. The rewrite worker checks the marker when the
percentage setting is nonzero.

Isolated DLL runs checked all four mode values, 12 site gates, 720 input
orders for the six-record sort, and five budget cases. These establish the
site preselection rules.
[Promotion selection audit receipt](../evidence/intel-1.0.10072.1125/icp-selection.json)

## Reconstruction 7 · Indirect promotion target thresholds

The selector at `0x3533a0` checks the containing block's known Count against
`execution-count-threshold-for-icp`, initialized to 100. The site total
comes separately from the sum of the candidate records' Count words.
An empty record list or zero site total exits without selecting a target.
The general trial limit initializes to three. The call and jump-table
overrides initialize to zero, which keeps the general limit. A zero general
limit with no override uses the entire candidate list.

| Frequency path | Minimum fraction of site total | Minimum fraction of remaining Count |
| --- | ---: | ---: |
| Calls | 30% | 50% |
| Jump tables | 5% | 30% |

The selector takes a prefix in candidate order and subtracts each admitted
target's Count before checking the next target. Both comparisons admit
equality and use unsigned 64-bit products. The verified index loop accepts
records with a single index. The surrounding worker can change the jump-table
mode. The `icp-jump-tables-targets` initializer sets its setting to `1`.

The optional mispredict selector accumulates a prefix until its double-precision
miss rate reaches the requested threshold, then checks that the sum gives a
positive rate at or above the threshold. Its mode byte and percentage both
initialize to zero. The frequency path can also check the selected prefix's
miss rate after target selection.

The offline model matched 14 block gates, 60 trial limits, eight mispredict
mode gates, 4,653 frequency prefixes, and 864 mispredict prefixes against
isolated DLL instructions. These comparisons start with synthetic candidate
records. Candidate collection, mode switching, and CFG reconstruction have
separate paths in the worker.
[Target model](../reference/promotion.py) · [Target audit receipt](../evidence/intel-1.0.10072.1125/icp-targets.json)

## Reconstruction 8 · Promoted call layout and profile handoff

The promotion driver passes the builder's generated blocks through
instruction rewriting at `0x358620` and then profile and CFG repair at
`0x359390`. The repair uses the sum of Count across the supplied candidate
records as its denominator, with a zero sum replaced by one. It multiplies
each target Count and Miss by the source block's known Count and truncates
the division. In the by-index arithmetic each target may supply several
copies. It divides both words across those copies, rounding the raw words
up and the scaled words down.

For an ordinary call, the worker moves the source block's old successors
and full Count to the continuation, then positions that continuation just
after the first direct-call block. Each guard gets the Count still in play.
Its bypass edge gets the residual Count and zero Miss, and its direct edge
gets the target's scaled Count and Miss. Promoted calls and the indirect
fallback connect to the continuation with zero Miss. Tail-call promotion
keeps a guard and fallback chain with terminal direct-call blocks.

The audit ran the original repair, successor append, successor transfer,
and successor clearing instructions on synthetic blocks. The probe supplies
allocation and memory movement and records the final insertion request.
The model matched 36 profile vector cases, 42 ordinary-call CFGs, and 42
tail-call CFGs. Feeding all 84
repaired layouts and their Count words into the inliner's original heap
routines reproduced the model's pop order. In the two-target example the
continuation and source both hold Count 101, and the continuation pops first.
[Profile and layout model](../reference/promotion.py) · [Call CFG audit receipt](../evidence/intel-1.0.10072.1125/icp-call-cfg.json)

## Reconstruction 9 · Jump-table guards and fallback profile

The jump-table branch of the repair worker moves the original successors
to the indirect fallback at the end of the generated block list. Each guard
takes the remaining Count, adds its existing jump-table destination with
the scaled Count and Miss, then adds the bypass edge with the new remaining
Count and zero Miss. The fallback receives the final remaining Count and
the generated blocks retain their input order. The worker writes the source
guard's known Count back to the block, so an unknown source Count becomes zero.

For each promoted comparison, the worker locates the first matching edge
in the fallback and subtracts the corresponding raw Count and Miss. The
two subtractions clamp independently at zero. An index group can lower
several comparisons targeting the same block, so that fallback edge can
be debited several times. In the verified three-index case, each direct
edge receives Count 8 and Miss 4. The fallback's matching edge changes
from Count 11 and Miss 7 to Count 0 and Miss 1.

The model matched 42 by-target cases and 70 by-index cases against the
original repair instructions, including repeated destinations, duplicate
fallback edges, and independently exhausted profile words. The audit executed
the original edge lookup and successor helpers on synthetic blocks, using
the same allocation and layout insertion probes as Reconstruction 8. All
112 repaired layouts reproduced the inliner heap's pop order.
[Jump-table layout model](../reference/promotion.py) · [Jump-table CFG audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-cfg.json)

## Reconstruction 10 · x86 promotion guard builders

The context stores the builder returned by the factory at offset `+0x3e8`.
The x86 constructor sets its vtable to `0x1ba4d90`. The driver's two slots
resolve to the target-address builder at `0x3b03e0` and the index builder at
`0x3b18a0`. The index slot is used for a recognized jump table when target
mode is disabled. The opcode and register names below are from the DLL's
own x86 catalogs.

The DLL initializes `icp-old-code-sequence` to enabled and
`icp-address-relativizer` to disabled. The old sequence's scratch-register
path applies to calls outside recognized jump tables with an empty
method-target list. It uses R10 when available, uses R11 when R10 is
occupied, and returns an empty rewrite when the operand set contains
both registers. It selects `MOV64ri` for the
default address load and `LEA64r` with the relativizer enabled. In the
verified legacy transfer path a symbolic destination uses `CALL64pcrel32`
or `JMP_4` for a tail call. The scratch-register form uses `CALL64r` or
`JMP64r`.

The ordinary target guard uses `JCC_1` with condition 5 to bypass a
nonmatching address. Target-address jump-table guards use condition 4 to
branch to a matching destination. The index builder reads `JTIndexReg`,
requires a nonzero register, and builds a `CMP64ri32` with the original
instruction's location and a sign-extended 32-bit case value. It calls the
shortening method before building `JCC_1` with condition 4 and the case
destination. An out-of-range case clears the generated result.

The audit matched four builder dispatch cases, eight scratch gates, four
register availability cases, both address loads, four transfer opcodes,
and three target guard branches. The index probe checked both register
choices and two destination slots across 36 accepted and 12 rejected case
values. It checked operands before shortening and used a synthetic symbol
expression for the destination. Reconstruction 11 follows the index
builder's shortening call.
[Guard builder audit receipt](../evidence/intel-1.0.10072.1125/icp-builders.json)

## Reconstruction 11 · x86 instruction shortening

The original shortener at `0x3a2670` narrows `CMP64ri32` and `CMP64mi32`
when the last prime operand is an immediate in the signed interval
`[-128, 127]`. It narrows `MOV64ri` to `MOV64ri32` for a signed 32-bit
immediate. The operand scan treats a marker followed by immediate
annotations as metadata. Symbol operands keep their original opcode.
The original signed-byte lookup maps 219 of the 19,817 catalog opcodes
to short immediate forms.

The x86 analysis classifier comes from the registered target factory.
For eligible branches the shortener selects `JCC_1` or `JMP_1` from the
two- and four-byte displacement forms. The builder's classifier excludes
tail calls. These are opcode choices before branch displacement
resolution.

The DLL enables `x86-strip-redundant-address-size` by default. In the
verified 64-bit forms, it removes the address-size override when the
address already uses the default width. It replaces the EIZ and RIZ
pseudo-index registers with NoRegister independently of that option.
The return value reports an opcode change, so a prefix or index edit
alone returns false.

Synthetic MC instructions exercised the complete original shortener
and its original helpers across 54 immediate, 21 branch, and 12
address-size and index cases. The index builder replay reached the
original virtual call with both index registers and both destination
slots. It narrowed 16 guards to `CMP64ri8`, kept 20 as `CMP64ri32`,
and rejected 12 before shortening. The guard replay uses synthetic
context objects and a substitute symbol-expression result.
[Opcode model](../reference/x86_shortening.py) · [Shortening audit receipt](../evidence/intel-1.0.10072.1125/x86-shortening.json)

## Reconstruction 12 · Guard bytes and branch fixups

This PE build constructs its optimization context from
`x86_64-pc-linux-gnu`. The registered x86 encoder is at `0x768a20`.
It emitted 16 index compares from the original builder and shortener
probes, with four bytes for `cmp r10, -128` and seven bytes for
`cmp r10, 128`. The paired equality branch emits a one-byte
PC-relative fixup at byte 1. The symbol expression carries an addend
of −1, making the displacement relative to the end of that field.

The backend keeps a resolved one-byte fixup for values from −128
through +127. An unresolved value or a displacement outside that range widens a
relaxable branch. The widened forms use two displacement bytes in
16-bit mode and four in 32- and 64-bit mode. In 64-bit mode the widened
symbolic equality branch carries `reloc_branch_4byte_pcrel` at byte 2
with an addend of −4. The audit replayed the encoder, relaxation
methods, and fixup writer, then disassembled all 90 resolved results
to check their target addresses. It also checked nine unresolved cases
through re-encoding with the widened fixup.

The backend's 219 arithmetic widening entries are the exact inverse of
the signed-byte lookup. It considers widening a short arithmetic form
when the operand is symbolic. For CCMP the gate skips two trailing
condition operands to find the immediate. The shortener uses the last prime
operand even for CCMP. The isolated replay of `CCMP64ri32 r10, 128`
with a trailing equality condition produced `CCMP64ri8` and emitted
−128. GNU objdump decoded both original encoder outputs. This identifies
a semantic change in the helper replay. Reachability from the active
optimizer passes remains under investigation.

The replay uses synthetic targets and verifies fixup application to
individual instructions. Whole-image layout and emitted PE relocations
remain to be compared.
[Displacement model](../reference/x86_relaxation.py) · [Emission audit receipt](../evidence/intel-1.0.10072.1125/x86-emission.json) · [Earlier Linux/ELF trace](../evidence/historical-chapters/COMPETING-INLINE-FRONTIER-20261030.md)

## Reconstruction 13 · Complete jump-table index builder

The original builder at `0x3b18a0` returns one compare and equality
branch per case, in the input order, followed by a fallback block.
It preserves repeated case indices and repeated destinations. The first
block has a null label. Each guard creates the label for the following
block. Its equality branch uses a symbol reference to the case destination.

The fallback copies the fetch list in order, excluding entries whose
address is the source jump's address. An instruction with a separate
address and identical contents is copied. The builder appends a copy
of the source jump with its flags, location, and operands. An empty
case vector still produces the fallback when the index register is
present.

The audit called the original builder through return across 40 accepted
inputs, 18 out-of-range inputs, and two inputs with no index register.
It stepped the original shortener, vector helpers, and symbol reference
constructor. Annotation lookup, temporary label creation, and the
allocator and byte-copy calls use synthetic fixtures. Every accepted
result owned all of the tracked vector allocations. An out-of-range
case returned an empty vector and released the partial result's
storage even when earlier guards had been constructed.

Only the generated `CMP64ri32` reached the shortening call in this
builder. A `CCMP64ri32` in the fetch list retained its opcode and
operands in the fallback. This bounds the CCMP finding from
Reconstruction 12 for the jump-table index path.
[Index promotion model](../reference/promotion.py) · [Complete builder audit receipt](../evidence/intel-1.0.10072.1125/icp-index-vector.json)

## Reconstruction 14 · Legacy target-address guards and fallback

The legacy target-address path at `0x3b03e0` pairs each address guard
with a promoted transfer block. The guard loads its candidate into R10
or R11 through `MOV64ri`, or uses a RIP-relative `LEA64r` when the
relativizer is enabled. A register source produces `CMP64rr`. A memory
source produces `CMP64rm` with the scratch register followed by the
original five address operands. The following `JCC_1` condition 5
bypasses the promoted transfer when the target does not match.

The input's symbol field determines the promoted transfer. A symbol
becomes `CALL64pcrel32` or `JMP_4` for a tail call. A numeric address
uses `CALL64r` or `JMP64r` through the scratch register. An absolute
symbolic load requests the `NeedOriginalAddress` annotation. The
relativizer path places the symbol expression or numeric operand in
the displacement slot of the LEA. Promoted tail transfers carry
annotation kind 4 with value 1.

For an ordinary call, the first promoted transfer falls through to
the merge. Later transfers and the cold fallback explicitly jump to
its label. The builder appends an empty block for this label.
Reconstruction 8 follows the separate CFG repair that moves it after
the first promoted call. A tail-call vector ends with the fallback.
The fallback preserves fetch order and appends the original indirect
transfer after filtering fetch entries by source identity.

The replay reached the original return for 48 ordinary call and 48
tail-call cases with an empty method-target list, both address-load
modes, and both register and memory sources. It also checked four
rejections with R10 and R11 occupied. The labels, allocator, and
`NeedOriginalAddress` annotation storage are synthetic. The original
builder constructs the symbol expressions, selects the typed operands,
and writes the requested annotation value. Alternate builder paths,
profile annotation propagation, and final PE relocation remain open.
[Legacy target-address builder audit receipt](../evidence/intel-1.0.10072.1125/icp-target-vector.json)

## Reconstruction 15 · Immediate target guards and paired method targets

Disabling the legacy sequence selects the immediate guard. A nonempty
method-target list selects the same sequence with either legacy setting.
The guard copies the source register or five memory address operands,
then appends the comparison operand to `CMP64ri32` or `CMP64mi32`.
The replay covered a memory source using both R10 and R11.

With an empty method-target list, a named target supplies a symbol
reference. A numeric target must equal its sign-extended 32-bit value.
Failure clears the result and releases the vector storage, including
storage for earlier guards. Numeric values such as −128 and 127 retain
the imm32 opcode in this path.

A paired method target supplies the comparison symbol and its signed
addend. Zero produces a plain symbol reference. A nonzero addend
produces an expression adding that constant to the symbol. The promoted
`CALL64pcrel32` or `JMP_4` takes its operand from the original target
pair. In a verified memory-call example, the guard compares a method
symbol minus 4096 and the transfer retains the numeric target
`0x400000000`. Final relocation of that operand is a separate stage.

The original builder matched 48 immediate-guard cases, 64 paired
method-target cases, and 48 numeric rejections. They cover register
and memory sources, ordinary and tail transfers, both relativizer
settings, and rejection at the first, middle, and last case. The
symbol expressions, signed addends, and vector cleanup use original
instructions. The replay supplies synthetic operands, labels, and
allocation callbacks.
[Immediate guard model](../reference/promotion.py) · [Immediate guard audit receipt](../evidence/intel-1.0.10072.1125/icp-immediate-guards.json)

## Reconstruction 16 · Target-address jump-table builder

The builder recognizes the jump-table annotation and reads
`JTIndexRegByTarget`. Each candidate gets a guard ending in `JCC_1`
condition 4 with the case destination as a symbol or numeric operand.
An equality match branches directly to the destination. The returned
vector contains the guards in input order and ends with a fallback
that copies the fetch list by identity and appends the original jump.

The legacy path with a nonzero annotation uses the named register for
the candidate load and compare. The load is `MOV64ri` or `LEA64r`
according to the relativizer, and the builder requests
`Mov64ImmToReg` for both forms. For the verified legacy register-jump
form with a zero annotation, the guard uses `CMP64rm` against RIP-relative
memory. The displacement is a symbol from the separate memory-target
vector. The branch still takes its destination from the promoted
target pair.

The immediate path uses the same typed operands and paired method
expressions as Reconstruction 15. The audit matched 16 annotated
register cases, eight memory-slot cases, 32 immediate cases, 32 paired
method cases, and 12 signed-range rejections. It verifies the original
memory-displacement rewrite, case branches, and complete fallback
with synthetic annotation storage, input vectors, and allocator calls.
[Target-address jump-table audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-targets.json)

## Reconstruction 17 · Jump-table register selection and option gates

The caller gathers register operands before the annotation marker. It
reuses a nonzero `JTIndexReg` when the jump operands and live-register
mask leave it free. Reuse writes `JTIndexRegByTarget` and preserves the
incoming `ByTargetOrIndex` annotation, including its absence.

The fallback walks the original 31-member x86 register class in its
recorded order and skips registers used by the jump or live at the
instruction. The first eligible register sets `ByTargetOrIndex` to 1.
Exhaustion writes a zero register and clears the mode. The class puts
R16–R31 between R11 and RBX. Profile selection requires known register
state with EFLAGS dead. The missing-state replay followed the path
that had already reused an index before reaching this check.

The caller tests `icp-for-jumptable-by-target` when `ByTargetOrIndex` is
set. Its scratchless path also requires a jump table, a zero register
annotation, and `icp-for-jumptable-by-memory`. Both options initialize
to false in the pinned DLL. The replay exercised 222 register cases,
all four target-gate conditions, and all 16 memory-gate conditions
with synthetic operands, state masks, and annotation allocation. It
executed the original operand scan, register-class lookup, annotation
writes, and gates. The upstream state solver and downstream construction
of the memory-target vector remain open.
[Register selection model](../reference/promotion.py) · [Register selection audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-registers.json)

## Reconstruction 18 · Jump-table memory slots and builder handoff

The scratchless by-target path visits the promoted target pairs in
order. The original COFF symbol interner formats each target symbol
pointer as lowercase hexadecimal after `FunctionDataOfSymbol0x`.
Repeated target symbols reuse the same slot symbol even when their
numeric fields differ.

The caller appends a 48-byte function data record for every candidate.
The record has kind 1, the original target symbol, an empty payload
vector, and the slot symbol. It also appends the slot symbol to a
parallel vector for the guard builder. Existing data records and their
payloads survive growth. An empty target vector skips the append loop.

The caller passes the resulting vector to the target-address builder.
With the legacy sequence enabled, each guard compares the jump register
with its slot through RIP-relative memory. With it disabled, the caller
still constructs the records and the guard uses the target symbol in an
immediate comparison. Both paths branch to the original target on
equality and retain the indirect fallback.

The replay verified three empty cases, 24 legacy memory constructions,
and 24 immediate constructions. It checked 276 appended records and 12
cases that grew the native symbol table. The replay uses synthetic
target symbols, a COFF context, and runtime allocation callbacks.
It executes the original name formatting, symbol lookup, record
construction, builder, and result transfer. Emission and relocation
of the function data records remain open.
[Memory-slot construction audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-memory.json)

## Reconstruction 19 · Aggressive jump-table index qualification

The selector permits at most one instruction marked `PICJumpTableLEA`.
It looks for two consecutive instructions marked
`PICJumpTableRelatedInstr` immediately before the jump. The native scan
also reaches the qualification check if its input range ends on the
second marked instruction. It clears both local mode flags if the
scan fails.

The pinned DLL initializes
`icp-jump-tables-always-aggressively-by-index` to true. A qualifying
pair gets the `AggressivePromotionByIndex` byte annotation with value
1. With the option disabled, the selector checks whether the second
instruction defines the first result register. It uses the original
x86 superregister metadata for that query. If the second instruction
leaves the first result intact, the first result must be dead. The
second result must also be dead. A conflict leaves the aggressive
annotation absent and clears both local mode flags when the jump has
the `MovIndexIsSelfDefined` marker.

The replay matched 96 shape cases, 104 register-state cases, and four
cases without a jump table. It executes the original scans, register
definition and superregister checks, and typed annotation writer.
The instruction marks, live masks, and annotation allocator are
synthetic inputs. The downstream fetch removal remains to be checked
with the same instruction and register states.
[Aggressive index qualification audit receipt](../evidence/intel-1.0.10072.1125/icp-aggressive-index.json)

## Reconstruction 20 · Aggressive index fetches move to the fallback

The instruction rewrite enters fetch extraction for a jump table in
index mode with the `AggressivePromotionByIndex` annotation present.
It copies out instructions marked `PICJumpTableRelatedInstr` and erases
them from the source block. It restarts the scan after each erase.

For an instruction marked `PICJumpTableLEA`, the scan checks all operands
until the next marked related instruction or the end of the block.
An operand naming the LEA's exact result register keeps it in the source
block. The replay covered a destination operand, a subregister, and an
immediate with the same numeric value as the register ID. The latter
two allow removal. With the aggressive option disabled, removing the
LEA also requires known live-out state with its result register dead.

The worker reverses the extracted list and inserts each instruction at
the front of the last generated block. The fallback therefore starts
with the extracted fetches in their original order, before its existing
instructions and indirect jump. The verified earlier guard block retains
its original instructions.

The replay exercised 64 mode-gate cases, 104 fetch and LEA cases, and
14 fallback insertions, including spare capacity and buffer growth.
It executes the original annotation lookup, operand scan, erasure,
reversal, and insertion with synthetic blocks and profile state.
[Aggressive index fetch audit receipt](../evidence/intel-1.0.10072.1125/icp-index-fetch.json)

## Reconstruction 21 · PIC jump-table classifier and annotation producer

The x86 classifier finds the ADD that defines the jump register and
scans backward for an indexed load and a RIP-relative LEA. It skips
instructions that leave the relevant registers intact. The verified PIC
form uses scale four and a nonzero index in the load, and scale one,
no index, and no segment override in the LEA. A segment override also
disqualifies the load.

The original matcher accepted both register arrangements for
`MOVSX64rm32`. It accepted `MOV32rm` in the tested arrangement where
the load defines EAX and the subsequent ADD supplies the RAX jump
target. The opposite arrangement with EDX was rejected. The replay
accepted both numeric and symbolic LEA displacements, and a signed
nonzero displacement on the indexed load. A fixed-entry RIP-relative
load before the LEA takes a separate classification.

The PIC annotation producer adds the indexed load's displacement to
the resolved table address and records its index register. It marks
the LEA as `PICJumpTableLEA` and the load and ADD as
`PICJumpTableRelatedInstr`. If the load defines its own index,
including the tested EAX-to-RAX case, it marks the jump
`MovIndexIsSelfDefined`. The marked instruction operands are preserved.
The later call at `0x2983f0` passes the recovered index to the original
`JTIndexReg` word setter.

The replay covered 72 PIC candidates with 54 accepted, nine malformed
addressing cases, three fixed-entry sequences, and 18 PIC annotation
writes. It executes the original classifier and writer with decoded
synthetic instructions, iterator callbacks, and a supplied table address.
Table discovery and validation before the final register setter remain
open.
[PIC classification and annotation audit receipt](../evidence/intel-1.0.10072.1125/icp-pic-classification.json)

## Reconstruction 22 · Virtual-method fetch classification

The virtual-method path requires the function's memory-profile flag
and `icp-eliminate-loads`, which initializes to true in this DLL.
The caller requests `MemoryAccessProfile` from the last instruction
in the fetch vector produced by the classifier.

For a memory-indirect call or jump, the classifier accepts a numeric
offset from a general-purpose base, unit scale, and no index or
segment override. It excludes RBP and RIP as bases. The transfer
itself is the fetch, and the method and vtable register outputs
both take its base register.

For a register transfer, the classifier scans backward to the first
definition of the method register. The definition must read memory
through the same addressing form. Its base becomes the vtable
register and its displacement becomes the method offset. When the
displacement is zero, the classifier also searches for an earlier
`ADD64ri8` or `ADD64ri32` defining the vtable register. It uses that
instruction's immediate and inserts the ADD before the load in the
fetch vector. A zero-displacement load also qualifies on its own.

The native replay matched all four precondition combinations, 18
memory transfers, 114 register transfers, and 19 rejections. It
checked the fetch order with both buffer growth and spare capacity.
Instruction iterators and inputs are synthetic. The subsequent
resolution of memory-profile addresses into paired comparison symbols
and addends remains open.
[Virtual-method fetch audit receipt](../evidence/intel-1.0.10072.1125/icp-method-fetch.json)

## Reconstruction 23 · Pairing virtual-method guards with vtable symbols

The worker adds a sample's displacement to its memory object's base,
or uses the displacement itself for an absolute sample. It skips zero
addresses. The pointer read at each remaining address must resolve to
an exact method-data symbol. The worker subtracts the method offset
from the sampled address to obtain the vtable address and stores it
under the method symbol. Later samples replace earlier entries for
the same method regardless of sample count.

The worker walks the selected targets in their existing order. For
each one it finds the data object containing the recorded vtable
address and emits its symbol and the offset from the object's start.
The lookup can fall back to a containing parent, and accepts a
zero-size object at its start. A missing method or vtable mapping
discards the complete pair and fetch vectors.

When the method and vtable use different registers, the worker checks
for definitions of the vtable register from the first fetch up to the
transfer. A definition discards both vectors. This includes the earlier
ADD that the zero-displacement classifier can put first in the fetch
vector. The same-register path accepts the verified ADD sequences.

The replay covered 36 cases. It used the existing classifier's fetch
vector, original mapping and lookup code, and original result handling.
The sampled addresses, data catalog, and PE pointer reads were
synthetic inputs.
[Virtual-method pairing audit receipt](../evidence/intel-1.0.10072.1125/icp-method-pairing.json)

## Reconstruction 24 · Jump-table validation

The memory classifier tries a PIC table first and then an absolute
table. It skips absent, virtual, and code sections. The PIC scanner
reads signed four-byte entries using the table address minus the
indexed load's displacement as the base. The absolute scanner reads
pointers at the configured width, with eight bytes in the replay.

The scan respects the section end, the size of a data object found at
the exact table address, and an optional next-table boundary. With
relocations present, a PIC entry requires its address in the
PC-relative relocation map. An absolute entry requires a relocation
at its section offset. The first failed entry ends the scan.

A candidate qualifies with two interior entries or one interior
entry plus a special target. Repeated interior destinations count
separately. Function-start and function-end targets contribute at
most one credit between them. A zero raw entry becomes the function
end address. The scanner checks the destination's instruction map
when the function is disassembled, and recognizes entries in a
related fragment. For an absolute table, it trims trailing end
markers when the end address names a function. The verified
one-interior-entry case still qualifies after that trim.

The 184-case replay executed the original section and function
lookups, data readers, relocation gates, and destination-vector
construction with synthetic sections and metadata. Registration and
the annotations written after validation remain separate paths.
[Jump-table validation audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-validation.json)

## Reconstruction 25 · Jump-table registration and reuse

The registry finds the nearest table that starts at or below the queried
address. Its coverage is the greater of the raw-address and symbol-entry
counts, multiplied by the entry width. An empty table matches its start,
and a populated table covers the half-open interval up to its end.

The caller checks the registered kind before trying to classify new
bytes. A PIC fetch requires a PIC table. An ordinary fetch rejects a
PIC table and returns its unclassified result when neither table
format qualifies.

Reuse returns the table's offset-zero label, including for an interior
reference. If the table has one owner and a second function refers to
it, the worker adds the second owner, inserts that referring address
in its local registry, and marks both functions as sharing indirect
targets across fragments. A repeated reference from an existing owner
leaves the owner list intact.

Creation uses an existing data symbol when available. Names starting
with `SYMBOLat`, `DATAat`, and `HOLEat` trigger the generated-name path.
The constructor initializes the entry width, kind, and offset-zero
label, appends the first owner, and inserts the same table into both
registries. Four bytes are used for PIC and the configured pointer
width for absolute tables.

The replay covered 54 containment probes, 16 reuse cases, 12 creations
with repeat references, and 10 dispatch cases. It executes the original
registry search, constructor, and insertion with synthetic image
objects. The two name-service callbacks supply a generated symbol
when that path is selected.
[Jump-table registry audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-registry.json)

## Reconstruction 26 · Operand and index annotations after registration

Intel records the indexed load's displacement and the LEA destination
register on the registered table. A nonzero displacement also records
the symbol underlying the old base expression, including when that
expression contains a constant addend.

For a PIC load with a nonzero displacement, Intel leaves the LEA's operand
intact and replaces the load's displacement with the new table label
minus the complete old base expression. It marks the LEA with
`Mov32PICJumpTable` and the load with `Mov32PICJumpTableMov`. It also
converts `MOV32rm` to `MOVSX64rm32`, keeping the operand register IDs.
For a zero-displacement PIC table or an absolute table, it replaces the
displacement on the LEA or memory jump with the new label directly.

The base instruction receives `JumpTableAddress` with the table address
plus the load displacement. The indirect jump receives the table address
and the original 16-bit register ID as `JTIndexReg`. The function also
appends an instruction-offset and table-address pair. The native index
setter checks the indirect-branch flag before writing either annotation.

The replay covered 56 registration-to-annotation cases and six
index-setter cases. It exercised validation of newly discovered tables,
reuse of existing tables, both PIC load opcodes, both displacement
signs, and function-vector growth. Image data and annotation name
and allocation services were supplied by the fixture. The operand
edits, descriptor checks, and typed annotation writes executed in the
original code.
[Jump-table annotation audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-annotations.json)

## Reconstruction 27 · Register annotation handoff to index guards

The original index builder resolves `JTIndexReg` through the builder's
string map, scans the jump's annotation operands for that ID, and reads
the 16-bit register from the typed annotation. The same value written
during table registration becomes the register operand of each
`CMP64ri8` or `CMP64ri32` guard. An attached zero value returns an empty
result before guard construction.

The replay carried the registered index through both `JMP64m` and
`JMP64r` with RDX and R11 as indexes. It checked 64 accepted cases,
32 out-of-range cases, and two zero-register cases. Guards preserve
the input target order and the builder discards the result if any
index exceeds the signed 32-bit range. In the biased PIC example,
the fallback contains the LEA, the rewritten sign-extending load,
the add, and the indirect jump, in that order.

The Windows lock operations and temporary label service use fixture
callbacks. The original name hash, string lookup, annotation read,
comparison builder, and operand copies executed in the replay. The
fixture supplies the already selected targets and ordered fetch list.
[Index handoff audit receipt](../evidence/intel-1.0.10072.1125/icp-index-handoff.json)

## Reconstruction 28 · Live-register lookup at promotion sites

The promotion pass gets the cached liveness analysis for the function
and looks up the current jump's position. When another instruction
follows in the block, the jump's live-out state comes from that
instruction's `LivenessAnalysis` annotation. For the final instruction,
the pass reads the block's live-out vector from the block map.

The lookup preserves the distinction between an empty live-register
set and an unavailable state. A missing annotation, missing block
entry, or unknown instruction leaves the state pointer null. An
unknown instruction also inserts an empty position entry. The pass
reads `JTIndexReg` independently of the state lookup. The flags gate
allows promotion only when the state is available and EFLAGS is dead.

The replay covered 96 known-state cases and 144 unavailable-state
cases. Half of the known-state cases passed the flags gate. It
executed the original position and block searches, annotation reader,
and EFLAGS check using a cached analysis with synthetic masks. The
solver at RVA `0x35dab0` constructs those records when analysis is
first requested.
[Live-register lookup audit receipt](../evidence/intel-1.0.10072.1125/icp-live-state.json)

## Reconstruction 29 · Live-register initialization and transfer

The liveness solver starts a block with successors with an empty
live-out mask. For an exit block, the default sets all 388 register
bits and clears EFLAGS. The `assume-abi` option defaults to false.
With it enabled, an exit block starts with the aliases of RAX, RDX,
RCX, XMM0, XMM1, RBX, RBP, and R12 through R15.

For ordinary x86 instructions, the backward transfer copies the
live-out mask, clears registers defined by the instruction, and
adds the registers it reads. The instruction descriptors supply
both explicit and implicit operand counts and implicit registers.
The transfer looks up the corresponding definition alias set for
register writes and the full alias set for register reads. ADD
kills EFLAGS. ADC kills and then regenerates EFLAGS through its
implicit read. A conditional branch reads EFLAGS, and a CFI
instruction passes the mask through.

The replay exercised 16 block seeds, 192 ordinary transfers, and
24 CFI transfers. It uses synthetic alias caches with the original
x86 descriptor data and native bit-vector operations. The
availability replay in Reconstruction 28 now also uses the full
seven-word register mask. Call-specific transfer, alias cache
construction, and solver convergence remain open.
[Liveness transfer audit receipt](../evidence/intel-1.0.10072.1125/icp-live-transfer.json)

## Reconstruction 30 · Call liveness without a callee summary

The register-analysis constructor derives its unknown-call policy from
`assume-abi`. With the default setting, a call without a callee summary
removes the return-register aliases from its live-out set. With
`assume-abi` enabled, it keeps only the preserved-register aliases
that survive that removal.

Both settings then add the return-register aliases and the aliases of
RSI, RDI, RDX, RCX, R8, and R9 as call inputs. The instruction's own
operands and implicit uses are added as well. `CALL64` reads RSP and
SSP, and a register-indirect call or tail call reads its target
register. An ordinary call or unconditional tail call clears EFLAGS
from the generated uses. A conditional tail call keeps the flags
read by its branch. In the ordinary-call example, EFLAGS from
live-out survives with the default setting and is killed with
`assume-abi` enabled.

The replay executed the original constructor and transfer in 120
cases covering direct, indirect, and conditional forms. It supplied
synthetic alias caches and live-out masks and omitted the call graph
to exercise the unknown-callee path. The handling of available
callee summaries remains open.
[Call liveness audit receipt](../evidence/intel-1.0.10072.1125/icp-live-calls.json)

## Reconstruction 31 · Call liveness with a callee summary

The original liveness transfer selects the same callee-summary map for
its clobber query and its use query. Both calls pass selector 1, which
reads the map at register-analysis offset `+0x08`. The lookup helper's
selector 0 reads the alternate map at `+0x18`.

A plain symbol reference resolves through the symbol-to-function map.
An unresolved symbol or one with a variant falls back to the
unknown-call policy. A resolved function with no summary entry
leaves the supplied mask alone. That mask starts empty in the
liveness transfer. A summary with every register bit set triggers
the unknown-mask replacement. With `assume-abi` enabled, the check
also counts the preserved-register aliases when testing for a
full mask.

The replay checked 504 transfers and a selector-0 lookup for each
one. It exercised the original symbol and function lookups, both
summary maps, missing entries, and the full-mask check on direct
calls and conditional tail calls. The association tables and
summary contents are fixture inputs. The pass that builds those
summaries and the CFG solver's convergence remain open.
[Callee liveness audit receipt](../evidence/intel-1.0.10072.1125/icp-callee-liveness.json)

## Reconstruction 32 · Successor liveness merge

The solver visits successors in stored edge order. It skips a successor
whose byte at `+0xc1` is zero. For a successor with instructions, it
reads live-in from the first instruction's `LivenessAnalysis`
annotation. For an empty successor, it reads the block's live-out
vector. Each visit ORs that vector into the current mask. Repeated
edges repeat the visit and leave the union unchanged.

The solver selects a second visitor when the current block has
either of the fields at `+0x50` and `+0xb0` set. That visitor queries
the exception-handler predicate on the first instruction of a
nonempty successor before the same merge.

The replay matched 90 ordinary visitor cases and 270 cases using
the exception-handler visitor. It executed the original visitor
selection, traversal, state queries, and bit-vector union. The
fixture supplies the successor blocks and their masks. The worklist
and convergence across multiple solver iterations remain open.
[Successor liveness audit receipt](../evidence/intel-1.0.10072.1125/icp-live-successors.json)

## Reconstruction 33 · Liveness change detection and worklist

A changed block live-out vector sets the predecessor scheduling flag.
For a nonempty block, a change to the first instruction's live-in
vector also sets the flag. Changes to later instructions write their
new annotations. Those changes alone leave the scheduling flag clear.

The solver appends ordinary predecessors first, then exception
predecessors, in their stored order. Duplicate pointers are appended
for each occurrence, including a pointer that appears in both
vectors. Pending entries retain their order through ring wraparound
and growth of the pointer map.

The original comparison, mask writes, predecessor loops, and deque
growth matched 96 empty-block and 384 nonempty-block cases. The
pointer map grew in 28 cases. The fixture supplies the old and new
masks and the current queue. A complete solver run over a cyclic
CFG remains open.
[Liveness worklist audit receipt](../evidence/intel-1.0.10072.1125/icp-live-worklist.json)

## Reconstruction 34 · Whole liveness solver on small CFGs

The original solver starts with blocks in reverse layout order. It
constructs a live-out vector for each block, attaches a live-in vector
to each instruction, and records where to read live-out at each
instruction position. The worklist revisits predecessors as masks
change and drains when the graph converges.

The complete native routine matched a fixed-point calculation in 36
cases across eight graphs. These include a diamond, a closed cycle,
a loop with an empty block, and duplicate edges. Reversing and
interleaving the layout changed visitation order while the final
masks matched the calculation. The replay checked every block's
live-out mask, every instruction's live-in mask, and the position
used to look up each instruction's live-out state.

The CFGs use ordinary x86 instructions and synthetic register alias
caches. The fixture supplies a pre-interned annotation ID and
allocation bookkeeping. The original routine performs its own block
map insertion, annotation creation, position insertion, mask
traversal, and worklist cleanup.
[Whole liveness solver audit receipt](../evidence/intel-1.0.10072.1125/icp-live-solver.json)

## Reconstruction 35 · Native x86 register alias caches

The builder starts both masks with the register itself. For the
overlap mask, the native helper walks the register's units and their
root and superregister lists. It sorts and deduplicates the other
registers before appending the queried register. For the definition
mask, the builder unions the masks of the register's subregisters.

The EAX overlap mask includes RAX. The EAX definition mask contains
AH, AL, AX, EAX, and HAX. AH and AL each overlap AX, EAX, and RAX and
have distinct byte-register entries. XMM0 overlaps YMM0 and ZMM0,
and its definition mask contains XMM0 alone. The tables also cover
the APX registers through R31. EFLAGS has a single-bit mask in both
tables.

The replay matched all 776 native bitvectors and 387 cached alias
lists against an independent decode of the DLL's metadata. It used
those same native tables in 18 whole-solver graph and layout cases.
The fixture provides storage for the two cache vectors and CRT
services.
[x86 register alias audit receipt](../evidence/intel-1.0.10072.1125/x86-register-aliases.json)

## Reconstruction 36 · Primary callee summary construction

The primary worker scans a function when its analysis flag at
`+0xf8` is set and its state is 2, 3, or 4. For an ordinary
instruction it collects the full overlap mask of each explicit and
implicit definition. For example, a write to EAX adds RAX to this
summary. The worker uses the unknown-function mask when the flag
or state rejects the function.

A call merges the primary mask of a resolved callee. A callee that
resolves without a summary entry contributes zero when the map
already contains entries. With an empty map or unresolved target,
the worker applies the unknown-call rule. Under the default policy,
that rule fills the mask and ends the scan. With `assume-abi`
enabled, it adds the complement of the preserved-register mask.

The replay covered 24 admission cases, 10 local instruction cases,
and 30 call cases with native alias tables. Four cases changed on
the second visit because the map had acquired its first entry. A
resolved callee with a missing entry then contributed zero. The
native worker reported a change when it inserted or replaced the
mask and reported stability on an equal repeat.

The original worker, map insertion, and symbol lookup execute on
synthetic decoded functions and associations. The Reconstruction
31 fixture now stores the actual entry counts in both summary maps.
The alternate summary producer and interprocedural scheduling
remain open.
[Primary callee summary audit receipt](../evidence/intel-1.0.10072.1125/icp-callee-summary.json)

## Reconstruction 37 · Alternate callee summary construction

The alternate worker applies the same function admission check.
For ordinary instructions it scans every explicit register operand,
including destinations, and the descriptor's implicit reads. Both
sources use the definition alias table. An EAX destination adds EAX
and its subregisters. A conditional branch adds EFLAGS.

Calls merge the resolved callee's alternate mask. The lookup is gated
by the primary map's entry count. With an empty primary map, the worker
uses the unknown-call mask even when an alternate callee mask already
exists. Inserting the first primary entry can therefore change a
later alternate result. The worker stores the result and reports
whether its mask changed.

The replay covered 24 admission cases, 12 local instruction cases,
and 36 call cases with native register aliases. Four cases changed
after insertion of the first primary entry. The fixture supplies
decoded functions and symbol associations.
[Alternate callee summary audit receipt](../evidence/intel-1.0.10072.1125/icp-alternate-summary.json)

## Reconstruction 38 · Interprocedural summary scheduling

The `RegAnalysis` constructor installs two callbacks and seeds a FIFO
queue with call-graph postorder. Intel starts traversal from the layout
vector in reverse storage order and explores successors from last to
first. It records a function once, when its traversal frame closes.
An active traversal mark prevents recursion around a cycle.

Each queue visit removes the function from the pending set and runs the
primary callback followed by the alternate callback. A change in either
mask queues callers in predecessor order, deduplicating against the
pending set. A recursive function can queue itself for another visit.
In the mutual recursion case a change to the alternate mask alone
queues its caller again.

The replay ran the original constructor, traversal, pending set, queue,
and both summary workers with the native register aliases. An independent
scheduler matched every callback result and both final maps across 30
cases, including empty graphs, chains, duplicate edges, and cycles,
under both ABI settings. The fixture supplies decoded functions, call
graphs, symbol associations, allocation, and lock services.
[Summary scheduling audit receipt](../evidence/intel-1.0.10072.1125/icp-summary-scheduler.json)

## Reconstruction 39 · Call-profile candidate collection

The collector reads `CallProfile` by its registered annotation name and
requires a source function symbol. Each accepted row becomes a 72-byte
candidate with the source symbol, target symbol or address, and the original
Count and Miss. A row with both a symbol and an address becomes a symbolic
target with a zero numeric field. Rows with neither target are skipped.
Identical target symbols can appear in multiple candidate rows.

Call candidates have empty index vectors. Intel sorts them by descending
unsigned Count, descending unsigned Miss, then ascending unsigned numeric
address. Equal keys retain their input order. After sorting, the default
`icp-for-original-call=false` removes numeric-only candidates. The enabled
option keeps them, so it can change both the threshold denominator and
which targets are promoted.

The replay ran the original annotation lookup, vector append and growth,
sort, and filter. It matched 12 admission cases and 2,056 rows across 18
small and 20 large sort cases. With one profile, the default leaves a total
Count of 100 and admits two symbolic targets. Enabling the option raises
the total to 250 and admits just the numeric target. Both results matched
the original frequency selector. The fixture supplies the decoded call,
annotation payload, function and symbol records, and runtime services.
[Call candidate model](../reference/promotion.py) · [Call candidate audit receipt](../evidence/intel-1.0.10072.1125/icp-call-candidates.json)

## Reconstruction 40 · Jump-table candidate collection

The collector resolves the instruction's table address in its function's
jump-table registry. The `icp-jump-tables-targets` setting defaults to
enabled. Turning it off skips this path for PIC tables. The table's label
offsets define half-open subtable ranges. Each index is relative to the
selected range, including gaps where the collector skips either function
end symbol.

For each destination label Intel looks up its CFG block and reads the
first matching successor's Count and Miss. It sorts the rows by target
symbol and combines repeated labels by appending their indices. A group
keeps one copy of the edge profile. Two labels for the same block retain
separate groups and each contributes to the site total.

Insertion sort preserves equal-label entry order through 32 rows. Larger
ranges can reorder equal labels during partitioning. The grouping step
carries that order into the index vector. The final stable sort uses
descending Count, ascending index-vector length, then descending Miss.
Jump-table candidates all have a zero numeric target field.

The replay matched 32 option and subtable cases, all candidate and index
orders in 207 grouping cases, and nine forced heap-fallback sorts. It
also passed the original frequency selector the resulting groups. In the
example, by-target selection accepts four groups and the single-index
path rejects the first group because it holds two indices. The replay
supplies registered tables and valid successor profiles.
[Jump-table candidate audit receipt](../evidence/intel-1.0.10072.1125/icp-jump-candidates.json)

## Reconstruction 41 · Hardware branch profile attachment

The attachment worker takes an already matched hardware branch record and
appends its successors to the instruction's `CallProfile` annotation in
record order. On first use it allocates a 152-byte annotation owner, with
inline storage for four rows. A later visit reuses that owner and appends
rows, growing the vector when needed.

For each successor address, Intel requires an exact entry in the binary
data map and walks the entry's symbol aliases in order. It skips an alias
when function lookup fails or the resolved function has its exclusion byte
set. A resolved target is written using the function's primary symbol and
a zero address. Otherwise the worker stores the raw address and a zero
symbol. It copies Count as an unsigned 64-bit word and sets Miss to zero
in both paths. Duplicate rows, zero counts, and all-ones Count words are
preserved in the annotation.

The replay matched 20 first attachments and 15 appends to existing owners.
It compared 366 rows, including 17 cases that grew past inline storage. The
original collector consumed each resulting annotation directly in 40
handoffs with both values of `icp-for-original-call`. The fixture supplies
the matched branch record, lookup maps, annotation name, and prepared arena.
[Hardware profile attachment audit receipt](../evidence/intel-1.0.10072.1125/icp-profile-attachment.json)

## Reconstruction 42 · New promotion blocks and annotation cleanup

After placing the first builder record into the source block, Intel
allocates one CFG block for each subsequent record in builder order. It
registers the block label in the function, records the supplied source
offset, and initializes its Count to unknown. As it copies instructions,
it counts pseudos using the x86 instruction descriptors.

Before copying, the worker erases the `CallProfile` operand from each
instruction classified as a call or annotated tail call. This includes
the indirect fallback when it is a call. A plain indirect jump retains
its annotations. The removal leaves the annotation marker, other typed
operands, and the shared profile payload intact. It looks up the name
first and skips removal when the name is absent.

The replay ran the native block allocation, label insertion, call and
pseudo classification, annotation removal, and vector copy. It matched
64 blocks and 40 removed annotations across 32 cases, including empty
blocks, both vector growth paths, and a profile owner produced by
Reconstruction 41. The fixture supplies the labeled builder records.
[Block materialization audit receipt](../evidence/intel-1.0.10072.1125/icp-block-materialization.json)

## Reconstruction 43 · Matching hardware records to decoded branches

The worker adds the instruction's 32-bit original-offset annotation to the
source function's recorded profile base. A missing annotation contributes
zero. The hardware branch map must contain that exact PC. An indirect
transfer also requires a nonzero successor count before the worker takes
the `CallProfile` attachment path from Reconstruction 41.

Intel sends register and memory indirect calls and indirect jumps to
that vector path. A direct call or an unconditional-tail annotation takes
the scalar `Count` path. A conditional-tail annotation uses `CTCTakenCount`
and `CTCMispredCount`. Both scalar paths accumulate the record's counts
with 64-bit addition. The conditional-tail path contributes zero misses
for each hardware count. Ordinary conditional branches and nontransfers
skip these attachments.

The replay matched 128 instruction cases and eight end-of-block exits. It
checked adjacent records, empty exact records, missing offsets, and
truncation of the tagged offset to 32 bits. The native matcher and writers
attached 12 vector profiles, eight scalar call counts, and four pairs of
conditional-tail counts. The fixture supplies decoded blocks and hardware
branch records.
[Branch profile matching audit receipt](../evidence/intel-1.0.10072.1125/icp-profile-matching.json)

## Reconstruction 44 · Rewriting the source and continuation

The rewrite worker first reads the original offset annotation. If present,
it copies that offset to every instruction in the builder's output and
uses it for the new blocks. With no annotation it uses the source block's
recorded offset for the new blocks.

For an ordinary call, the worker removes the instructions after the call,
restores their original order in a temporary vector, and appends them to
the final continuation block. A tail call retains the consecutive pseudos
after the transfer in the source block after the first builder record.
A registered jump table follows the terminating path and skips the
ordinary continuation append.

The worker applies the requested instruction removals from the end of the
list. If that list ends with the original transfer, it appends the first
builder instruction range to the source block. Otherwise it replaces the
transfer. Pseudo counts are updated through the native descriptor checks.

The full native rewrite matched 36 ordinary calls, 36 tails, 12 registered
jump tables, and nine cases with explicit removals. It moved 60 suffix
instructions to continuations and preserved 48 tail pseudos in the source
blocks. The fixture supplies the builder output and selected removals.
[Source rewrite audit receipt](../evidence/intel-1.0.10072.1125/icp-source-rewrite.json)

## Reconstruction 45 · Function data lowering

The post-pass image writer reads each function's vector of data records and
creates one labeled block per record, in order. A promotion target slot
uses kind 1. The writer resolves its symbol through the function's symbol
map and lowers it to data opcode `0x4d75`. The interleaved-load path uses
kind 2. It emits one `0x4d76` immediate per 64-bit word and can produce an
empty block. Kind 3 carries a symbol into `0x4d77`.

The writer adds the block to its function block list and its data block
list. It associates the supplied label with the new block and records an
eight-byte unit in the block's layout descriptor. A repeated label maps
to the last block while both blocks stay in the output lists. The symbol
expressions keep the assembler's variant setting.

The replay matched 48 fixtures and 96 lowered instructions. It covered
24 promotion slots, 24 immediate records, and 16 other symbol records,
including duplicate labels and block-list growth. The fixture supplies
the records, symbol map, and initial writer state. The output at this
stage is the labeled blocks and their data instructions.
[Function data audit receipt](../evidence/intel-1.0.10072.1125/function-data.json)

## Reconstruction 46 · Data words and symbolic fixups

The sizing walk assigns eight bytes to each of the three lowered data
opcodes. It writes the immediate word to the staging buffer for
`0x4d76`. The two symbolic forms stage eight zero bytes and enqueue a
fixup carrying the instruction. The append walk copies the staged bytes
to the writer's byte vector and records the laid-out address of each
queued fixup.

The late resolver handles `0x4d75` as a normal jump-table item. It writes
the symbol's absolute address to the instruction's data buffer. With the
relocation byte clear, it calls the diagnostic reporter, then checks two
symbol maps. An exact match in either map yields a 40-byte row in the
second fixup vector. The row records target and site offsets relative
to the original image base in the replay. The initializer clears the
relocation byte.

The `0x4d77` path handles an exception trampoline. It writes the
absolute symbol address to the recorded layout address and appends a row
to the first fixup vector. That row uses a separate base for its target.

The native replay matched 160 cases and 416 staged words. It verified
128 normal-item address writes, 96 trampoline address writes, and all
160 fixup rows, including vector growth. It supplied resolved symbol
addresses and the initial writer state. The diagnostic reporter was
substituted with a recorder, and the byte vector and layout addresses
were distinct fixture regions. The next boundary is the consumer of
these fixup rows.
[Data emission audit receipt](../evidence/intel-1.0.10072.1125/function-data-emission.json)

## Reconstruction 47 · Relocation metadata

The normal-item and exception-trampoline fixup vectors feed separate
callbacks in `SerializeTranslationImageInformation`. Each callback
indexes its vector in 40-byte steps and passes the selected row to
the `Relocation` serializer. A third callback reads a separate vector
and uses the same serializer.

The FlatBuffers table carries three one-byte fields, three 32-bit words,
and a 64-bit addend. The default builder omits zero fields, and the
original reader restores them as zero. The replay checked all seven
relocation kinds and both values of the other two byte fields. The
native reader recovered every field in 112 standalone round trips.

The metadata callbacks also serialized 48 native rows from the data
emission replay and 16 supplied rows for the third vector. An independent
reader and Intel's reader agreed on all 64 rows across 16 shared buffers,
including builder growth. This verifies the data-to-metadata handoff for
the two native vectors. The outer image format and patch application
remain separate verification points.
[Relocation metadata audit receipt](../evidence/intel-1.0.10072.1125/relocation-serialization.json)

## Reconstruction 48 · Branch widths after layout

The image writer selects short or near forms for direct conditional and
unconditional branches. A forward target can use the short form when it
is within 127 bytes of the block start. A target at or behind the start
can use it when it is within 128 bytes of the current block end. The
layout rule acts before the final instruction-relative displacement is
written.

For a local target later in the block order, the lookup adds the source
block's movement to the target's previous offset. A target already
visited uses the updated offset directly. A width change re-encodes the
instruction, updates the block size, and requests another pass.

The native loop and x86 encoder matched 123 fixtures, with 17 widenings
and 26 shortenings across 166 layout iterations. In the cascading case,
an unconditional jump widened on the first pass and moved a later
target. The earlier conditional branch widened on the second pass, and
the third pass confirmed the final offsets. The fixture supplies the
block order, starting encodings, and sizes of other instructions, with
zero block alignment.
[Branch layout audit receipt](../evidence/intel-1.0.10072.1125/branch-layout.json)

## Reconstruction 49 · Final branch displacement writes

After layout, the writer sets each queued branch fixup's location to
the instruction address plus the displacement field offset. The
assembler reads the target symbol and the encoded addend, then
subtracts the field address. The writer puts the result in the
instruction's one-byte or four-byte displacement field.

For the local targets tested, the writer also emits a relocation row
with the target, instruction, and field offsets relative to the image
base. It records kind 3 with an addend of one for the short branch and
kind 1 with an addend of four for the near branch. Shifting the whole
layout changes those image-relative offsets. Applying the same section
offset to the target and field leaves their displacement equal.

The audit fed the original width loop's output directly into the
binding and resolution routines. All 504 patched instructions
disassembled to their intended targets across 492 cases, including
288 short and 216 near forms. All 504 relocation rows matched. The
fixture supplies the laid-out fragment and the object writer's
same-fragment resolution callback. The bytes are read from the
instruction buffers.
[Branch fixup audit receipt](../evidence/intel-1.0.10072.1125/branch-fixup.json)

## Reconstruction 50 · Block alignment and padding bytes

The writer rounds a block's position up to its requested boundary.
For an optional alignment, it can drop the padding when the gap exceeds
the block's encoded size. A prior position can hold a block in place
when moving it would bring it earlier and the current pass has yet to
shorten a branch. A branch shortening permits an earlier placement
later in the same pass.

`Settings::AlignerJmpNopSize` defaults to 32. Padding through that
size uses NOPs in chunks of up to ten bytes. Above the threshold,
the writer emits a two-byte jump past the padding and fills the
remainder from the same NOP table.

The placement replay matched 2,560 cases, including 64-bit offsets,
optional alignment, and retention of the previous position. The byte
writer matched all 1,300 cases for padding lengths zero through 129.
Disassembly confirmed every NOP and every jump destination. At the
default threshold the jump first appears at 33 bytes. The fixture
supplies the requested alignment and prior layout state.
[Block alignment audit receipt](../evidence/intel-1.0.10072.1125/block-alignment.json)

## Reconstruction 51 · Aligned branch layout through emission

The combined replay passes the stabilized block positions to the
displacement writer and the padding counts to the padding writer.
The original loop made 145 branch-width changes across 241 aligned
layouts. In one case shortening a backward jump moved the next
eight-byte-aligned block from its estimated offset 16 to offset 8.

Every final padding count covered the exact gap before its block.
Intel emitted 8,900 padding bytes, including 75 jumps. Each jump
landed at the aligned block. All 321 patched branches disassembled
to their selected targets. The fixture supplies the requested
alignment, block order, and initial size estimates.
[Aligned branch layout audit receipt](../evidence/intel-1.0.10072.1125/aligned-branch-layout.json)

## Reconstruction 52 · Pass dispatch defaults

The options constructor installs the named defaults used by 21 checks
in the pass dispatcher. Both normalization calls read
`Settings::DoNormalizeCFG`, which starts at one. The address-map
pass and data reordering share `Settings::DoReorderData`, which starts
at zero. Branch repair has no separate check in this part of the
dispatcher.

The constructor defaults admit 13 of the 23 invocation sites. They
cover NOP removal, both normalizations, indirect promotion, inlining,
misprediction optimization, block and function reordering, false
dependency removal, hot/cold splitting, branch repair, TPAUSE, and
alignment. The vector passes, prefetch removal, and non-temporal store
optimization start disabled at these checks.

All 168 native gate replays matched. The static translation flag is
read as one byte and the other gate values are read as 32-bit words.
This comparison uses constructor values. Configuration overrides and
checks inside the passes can affect which transformations run.
[Pass gate audit receipt](../evidence/intel-1.0.10072.1125/pass-gates.json)

## Reconstruction 53 · Default layout strategy selection

The command-line initializer selects ExtTSP for block reordering.
The block worker checks the function's block count, profile count
sentinel, and exact profile quality of 1.0 before choosing a
profile-based strategy. With the default `tsp-threshold` of ten,
it selects the precise TSP worker through ten blocks and the ExtTSP
worker above ten. Mode 1 has its own path ahead of the profile checks.

Function reordering initializes to HFSort, mode 2. Its jump table
routes that mode to the HFSort entry. A separate compatibility path
sets CDSort, mode 4, for the deprecated HFSort+ selection. The
`split-functions` flag is enabled by default and its worker also
checks the supplied profile state and split strategy.

The native replay matched 768 block admission cases, eight block
strategy constructions, seven function strategy destinations, and
48 split admission cases. The fixture supplies function profile
fields and the selected option values. The strategy checks end
at the selected algorithm entry.
[Layout strategy audit receipt](../evidence/intel-1.0.10072.1125/layout-modes.json)

## Reconstruction 54 · Precise TSP block ordering

The small-function worker assigns block ordinals in current layout
order and creates a directed matrix from successor Count words.
Unknown counts leave the matrix cell as it was. Repeated known edges
to a destination overwrite that cell in successor order.

The solver starts at the first physical block and maximizes the sum of
counts on consecutive edges. It keeps the first highest-scoring
prefix it encounters. When two predecessors give the same score
during reconstruction, it takes the lower ordinal. It then appends
blocks outside the selected prefix in their original layout order.

The offline model matched Intel's matrix and final block vector for
131 control-flow graphs up to ten blocks. In 88 cases exhaustive
enumeration independently confirmed the optimal score. The tied
four-block fixture produced order `0, 2, 1, 3`. The replay supplies
the graph and allocated table storage.
[Precise TSP model](../reference/block_order.py) · [Precise TSP audit receipt](../evidence/intel-1.0.10072.1125/precise-tsp.json)

## Reconstruction 55 · ExtTSP graph construction and instruction sizing

The ExtTSP wrapper assigns consecutive block ordinals and copies the
fragment IDs before collecting three solver vectors. Block sizes come
from summing instruction sizes with a minimum of one byte per block.
The native size loop skips pseudo instructions, consults the original
size annotation, and encodes the remaining instructions to measure
them. The default `no-threads` option uses the shared encoder from the
binary context. The alternate path requests a worker-local encoder.

The wrapper converts missing block execution counts to zero and
preserves raw edge counts in physical block and successor order.
Repeated edges remain separate. An empty layout returns immediately.
Layouts with at most two blocks, a missing function count, or partial
profile quality keep their physical order.

The replay matched 70 solver input graphs and 20 fallback layouts. It
verified 840 block sizes, 820 native encoder calls, 1,764 edge rows and
1,014 output block pointers. The fixture supplies a solver permutation
and the worker-local encoder's lifetime on the alternate path. Both
encoder paths run the original instruction emitter.
[ExtTSP input model](../reference/block_order.py) · [ExtTSP input audit receipt](../evidence/intel-1.0.10072.1125/ext-tsp-inputs.json)

## Reconstruction 56 · ExtTSP solver graph and edge weights

The solver clamps each node size to one byte and raises the entry count
to at least one. It counts all outgoing rows when deciding whether a
weighted jump is conditional. Self-edges contribute to that degree.
The successor and predecessor arrays skip self-edges and retain zeros
and repeated rows. Only nonzero counts between different nodes enter
the weighted jump graph. Each such count raises either endpoint's
execution count if it is greater than the current value.

Each node starts in its own chain. The hot list contains chains whose
adjusted count is positive, in node order. An undirected chain edge
groups all positive jumps between a pair, preserving their native
insertion order for later scoring.

The replay matched the graph initializer on 164 inputs, with 1,430
nodes, 2,919 topological edges, 2,429 weighted jumps, and 1,952 chain
edges. The original code built every vector from synthetic size, count,
and jump words. The public LLVM 18.1.8 source describes the same
initialization rules.
[ExtTSP graph model](../reference/ext_tsp.py) · [ExtTSP graph audit receipt](../evidence/intel-1.0.10072.1125/ext-tsp-graph.json) · [LLVM graph initialization](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/llvm/lib/Transforms/Utils/CodeLayout.cpp#L613-L688)

## Reconstruction 57 · ExtTSP scoring and default tuning

Intel measures displacement from the end of the source block. A
fallthrough multiplies the count by 1.0 for a conditional jump or 1.05
for an unconditional jump. The other four direction and condition
weights default to 0.1. Their score falls linearly to zero at 1,024
bytes forward and 640 bytes backward. The chain evaluator places up to
three node segments back to back and accumulates each jump in the order
of the supplied lists.

The initializer stores a maximum chain size of 512 blocks, a split
threshold of 128 blocks, and a density ratio limit of 100. The recovered
gate uses a strict maximum on combined chain size. It allows equality
at the density ratio limit and at the splitting threshold. The gain
comparison uses `1e-8`.

All 11 default option stores matched. The native scorer and offline
model agreed bit for bit on 6,480 jump scores and 492 chain scores.
The fixtures included overridden weights, both distance boundaries,
64-bit counts, and different segment and jump orders. The gain replay
still needs to establish which candidate merges the worker chooses.
[ExtTSP scoring model](../reference/ext_tsp.py) · [ExtTSP scoring audit receipt](../evidence/intel-1.0.10072.1125/ext-tsp-score.json)

## Reconstruction 58 · ExtTSP chain selection and final layout

Intel first joins blocks with a mutually unique successor and
predecessor. It breaks a forced cycle at its smallest ordinal. The
scored phase tries concatenation, splits that can create a fallthrough
at either end of the second chain, and other eligible cuts in smaller
chains. It preserves the original entry and uses chain-head ordinals
to resolve tied gains.

The final adjacency phase visits successors in reverse order. It can
join chain ends with equal hot or cold status when the entry stays
first. The writer concatenates the surviving chains in decreasing
execution density, with the entry chain first and head ordinal as
the density tie breaker.

The full solver matched the model on 737 graphs, including 323 forced
merges, 1,892 scored merges, 118 scored splits, and 1,218 adjacency
merges. Boundary cases changed the chosen order at the split limit
and the scored decision at the chain-size, density, and gain limits.
For 70 graphs, the original wrapper produced the inputs and looked
up the solver's final ordinals in its native block vector.
[ExtTSP layout model](../reference/ext_tsp.py) · [ExtTSP layout audit receipt](../evidence/intel-1.0.10072.1125/ext-tsp-layout.json)

## Reconstruction 59 · HFSort call graph aggregation

The function reordering pass builds a directed call graph and normalizes
its arcs before selecting HFSort. The constructor retains the order in
which each function's distinct callers and callees appear. Repeated calls
add their weights and their weighted callsite offsets to the existing arc.

Normalization divides each accumulated weight by the callee's sample
count. It divides the weighted offset by the arc weight when that weight
is positive. The native probability field can exceed one. A zero callee
count produces the floating-point result of dividing by zero.

The original constructor, node and arc insertion, hash growth, and
normalization matched 115 graphs and 4,646 arcs from 5,457 call records.
The fixtures supplied the function sizes, sample counts, call weights,
and offsets. The comparison also checked the order of every predecessor
and successor vector.
[HFSort call graph model](../reference/function_order.py) · [HFSort call graph audit receipt](../evidence/intel-1.0.10072.1125/hfsort-graph.json)

## Reconstruction 60 · HFSort clustering and tie order

HFSort processes functions with nonzero sample counts. It ranks them by
unsigned 64-bit cross-products of samples and size and tries each
function's strongest predecessor. Equal arc weights preserve the first
predecessor. A merge needs probability at least 0.1, combined size at most
1 MiB, and a caller density within eight times the combined density.
The chosen predecessor must belong to a different, unfrozen cluster.

The original worker appends the callee cluster's functions to the caller
cluster. It sorts the resulting clusters by density. The model reproduces
the small insertion sort and the partition path used above 32 entries.
Many equal-density rankings change tie order on the partition path.

The complete clustering worker matched 204 graphs, 5,695 ranked
functions, 1,414 merges, and 4,281 output clusters. The fixtures passed
native normalized graphs to the worker and exercised all three merge
thresholds, predecessor ties, zero-size freezing, and the large sorts.
[HFSort clustering model](../reference/function_order.py) · [HFSort clustering audit receipt](../evidence/intel-1.0.10072.1125/hfsort-layout.json) · [LLVM HFSort implementation](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/bolt/lib/Passes/HFSort.cpp#L131-L239)

## Reconstruction 61 · Function order indices and clustered offsets

The worker traverses the ordered clusters and assigns indices in the
order of their function vectors. It also records cumulative byte
offsets using the call graph's size for each function. It then traverses
the original function map in address order and assigns the remaining
indices to functions with a recorded count and profile quality exactly
1.0. That second traversal honors previously assigned indices.

The original clustering worker fed 195 native index assignments.
The model matched 7,237 function records, including 5,676 clustered
indices and 251 assigned by the address-ordered traversal. All 195
replays reached the original store that marks the function order
finalized. The replay supplies function records and the node-to-function
mapping.
[Function placement model](../reference/function_order.py) · [Function placement audit receipt](../evidence/intel-1.0.10072.1125/hfsort-placement.json)

## Reconstruction 62 · Function order in the image writer

The image writer reads `Settings::FunctionReorder`. With the default
value, it inserts indexed functions by unsigned index and assigns keys
to unindexed functions in original address order. The unindexed keys
begin at the number of indexed functions. A repeated indexed key reports
a duplicate and the later record takes that key. A cardinality mismatch
reports a second diagnostic and the writer walks the resulting tree.

The disabled setting uses original address order for every function.
The writer skips excluded functions as it traverses either tree. Its
function records and original-address metadata rows follow the selected
order.

The native replay consumed 195 sets of indices from the earlier HFSort
replays. Across 408 writer runs, the model matched 13,358 order entries,
10,658 emitted function records and their metadata RVAs, and both
diagnostic paths. The fixtures allocate the record vectors and supply
the secondary writer settings.
[Function emission order model](../reference/function_order.py) · [Function emission order audit receipt](../evidence/intel-1.0.10072.1125/function-emission-order.json)

## Reconstruction 63 · Finalized translation metadata buffer

Intel builds three vectors of relocation-table offsets and stores them
in one FlatBuffers root. The layout, trampoline, and third relocation
vectors occupy vtable slots at byte offsets 12, 10, and 8. Each vector
preserves its input order and has an explicit empty representation.
Slot 14 holds a vector of 32-bit words copied from the writer. Slots 4
and 6 carry the earlier metadata references when supplied.

The native parent serializer and vector builders produced 56 finished
buffers. The offline reader recovered all 776 relocation rows and 312
words. Intel's row decoder independently agreed on the relocations and
56 supplied tables. The input included 48 layout and trampoline rows
from the native data writer. The fixtures supply the earlier metadata,
the third relocation rows, and the word vector.
[Translation metadata reader](../reference/translation_metadata.py) · [Translation metadata audit receipt](../evidence/intel-1.0.10072.1125/translation-metadata.json)

## Reconstruction 64 · Original callsite relocation metadata

The producer groups callsite evidence by original destination and walks
the function translation map in its stored order. It checks the decoded
destination for each callsite in the first list. For the second list, it
checks the destination's eligibility in function metadata. Within each
function, it emits decoded matches followed by admitted recorded sites,
preserving each list's order and any repeated entries.

The model matched 682 relocation rows from 62 native replays. A further
51 comparisons matched the native distance check on either side of its
signed range. The writer supplied the first two vectors for 16 mixed
buffers. Intel's serializer and both readers preserved 698 native rows
across the complete set. The fixtures supply callsite evidence and the
original and translated address maps.
[Callsite relocation model](../reference/translation_metadata.py) · [Callsite relocation audit receipt](../evidence/intel-1.0.10072.1125/callsite-relocation.json)

## Reconstruction 65 · Translation file header and compression framing

Intel writes the compressed metadata immediately after a version 4
`AGLF` header. The first 64 bytes carry the original and framed lengths,
Intel's compression ID 3, and the build identifiers. An eight-byte
extension length precedes the header flags, padded image identity and
two string records, and a zero terminator. The image identity uses a
FlatBuffer with either a 20-byte field set or a 64-byte payload.

The compression wrapper requests `COMPRESS_ALGORITHM_XPRESS_HUFF` from
Windows Cabinet and sets compression level 0. It prefixes the Cabinet
output with two 32-bit lengths, compressed then original. The native
reader checks the compressed length before calling Cabinet and requires
the returned decompressed length to match the original. [Windows Compression API](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-createcompressor)

The native writer and both header readers matched 120 files, including
114 full 4 KiB writes and 160 payload length rejection cases. The
uncompressed bytes came from Intel's original metadata writer. The
fixtures replace Cabinet calls and disk writes with deterministic
in-memory services and stop at the final buffered file flush.
[Translation file reader](../reference/translation_metadata.py) · [Translation file audit receipt](../evidence/intel-1.0.10072.1125/translation-file.json)

## Reconstruction 66 · Misprediction pass admission and region limits

The pass visits eligible functions in state 2. Its optional function
limit defaults to zero, which permits every eligible function. A
candidate block needs two successors and a conditional branch as its
last non-pseudo instruction. The profile gates require at least 1,000
block executions, 10,000 known mispredictions, and a 5% misprediction
rate. Intel divides the miss count by the 32-bit sum of the edge
counts. The unknown-miss sentinel is rejected before that division.

The proposed region can have up to two intermediate blocks and ten
instructions in their instruction vectors. The region builder passes
a flag that excludes the entry and exit from both counts. A later
check permits up to five stack instruction records before numbering
the region's temporaries. The default region start is zero. Dry run
counts selected regions and functions while skipping the rewrite call.

The nine option stores matched. The replay also matched 720 function
admission decisions, 4,800 branch decisions, 720 region limits, 72
sets of region counts, 180 stack checks, and 96 execution decisions.
It supplies decoded instructions and hypothetical profiles and follows
the native logic through the call to the rewrite worker.
[Misprediction pass model](../reference/mispredict.py) · [Misprediction admission audit receipt](../evidence/intel-1.0.10072.1125/mispredict-admission.json)

## Reconstruction 67 · TPAUSE replacement and emitted bytes

The enabled-by-default TPAUSE pass schedules one worker per supplied
function. The worker walks its block vector and replaces the first
`TPAUSE` in each block with a fresh `PAUSE` at the same position.
The replacement has no operands or original source location. A
later `TPAUSE` in the same block survives that invocation. The worker
preserves the other instruction records, including existing `PAUSE`,
`UMWAIT`, and pseudo instructions.

All 560 native worker invocations matched the offline model across
2,904 block visits. The native encoder confirmed 1,896 replacements
from four-byte `TPAUSE` to two-byte `PAUSE` without fixups. The
fixtures supply the function blocks and initial counter. Intel's
worker, instruction vector mutation, and byte encoder run in the
replay.
[TPAUSE model](../reference/wait_instructions.py) · [TPAUSE audit receipt](../evidence/intel-1.0.10072.1125/tpause.json)

## Reconstruction 68 · Applying a lowered misprediction region

The rewrite worker removes the region head's old outgoing edges and
the corresponding predecessor entries. It removes the last non-pseudo
instruction when the x86 descriptor identifies a conditional branch.
It then appends the lowered instructions in order and preserves their
operands, flags, and source locations. It leaves one edge to the
region exit. The edge carries the head's execution count and zero
misses. An unknown head count becomes zero on that edge.

All 2,400 native replays matched the model. They included 960 branch
removals, 6,000 copied instructions, and 480 unknown-count cases.
The replay checked both sides of the predecessor and successor
updates, including an exit that was also an old successor. The
fixtures supply the region boundaries and the lowered instruction
sequence.
[Misprediction rewrite model](../reference/mispredict.py) · [Misprediction rewrite audit receipt](../evidence/intel-1.0.10072.1125/mispredict-rewrite.json)

## Reconstruction 69 · Conditional-region entry and arm order

Intel takes the region exit from the branch head's immediate
postdominator. A successor already at that exit becomes a direct
edge. Intel checks the other successor blocks in second-to-first order,
then follows each accepted path in the same order. A failed check
records a negative result for the head. A successful result also
records the original x86 branch condition.

The original entry, block scan, and cache code matched 3,072 replays.
The fixtures included cached decisions, already-seen heads, absent
exits, and both branch orientations. Intel attached 40 direct exit
edges, including two links when both successors target the exit.
The replay supplies the postdominator records and the outcomes of
instruction suitability and recursive path workers.
[Misprediction region model](../reference/mispredict.py) · [Region entry audit receipt](../evidence/intel-1.0.10072.1125/mispredict-region-entry.json)

## Reconstruction 70 · Native traversal of conditional-region arms

The path worker rejects a return to the region head or a block on the
active path. A block already in the region, or the selected exit,
attaches directly to the current parent. For a new suitable block with
one successor, Intel adds the block to the region and follows its
successor. A successful return removes that block from the active
path. A failed return leaves the partial path and links in the
working state while rejecting the candidate.

The native worker matched 1,440 graph replays, 3,456 visits, and
2,526 region links. They included shared tails, repeated targets,
cycles, incomplete paths, and both successor orders. The fixture
supplies the block graph and instruction suitability. Intel's
recursive worker, membership tables, and predecessor attachment
run in the replay.
[Misprediction path model](../reference/mispredict.py) · [Arm traversal audit receipt](../evidence/intel-1.0.10072.1125/mispredict-arm-paths.json)

## Reconstruction 71 · Nested conditional regions and exit continuation

When an arm contains another conditional, Intel builds the inner
region, merges its members into the enclosing region, and links the
inner head to the preceding node. The enclosing traversal then
continues from the inner region's exit. The inner region keeps its
own membership and branch condition, including when both regions
share the same exit.

The native replay matched 288 graphs, 196 nested entry visits,
1,008 path visits, and 812 links. It checked the saved conditions and
membership of both accepted and partially built regions. The
fixtures supply the postdominators and instruction suitability.
Intel's region entry, recursive traversal, and set allocation
logic run together in the replay.
[Nested region model](../reference/mispredict.py) · [Nested region audit receipt](../evidence/intel-1.0.10072.1125/mispredict-nested-regions.json)

## Reconstruction 72 · If-conversion stage order and instruction staging

Intel constructs the region passes in this order. `LegalityCheck`,
`LinearizeRegion`, `ConvertSimpleMOV`, `SanitizeLoadStore`,
`RestoreRegisters`, `AddComputeEFLAGS`, `SpillAndRestoreEFLAGS`,
`OffsetStackRef`, and `MoveStackPointer`. The driver stops invoking
passes at the first zero return. A complete sequence marks the region
ready for later checks.

The native block preparer wraps source instructions in their original
order through the first instruction that the x86 builder classifies
as a branch. The branch ends the scan. Each preceding record keeps a
pointer to its original instruction. The replay matched 272 records
across 45 blocks. Intel's constructors, stage-name methods, and
dispatch loop also matched all 1,024 stage-return fixtures. The
fixtures supply the individual pass return values.
[Conversion stage model](../reference/mispredict.py) · [Conversion stage audit receipt](../evidence/intel-1.0.10072.1125/mispredict-stages.json)

## Reconstruction 73 · Live EFLAGS legality

Intel's `LegalityCheck` starts at the region head and follows the first
arm before the second. The stage skips live-register checks at its head
and exit, and the traversal stops following edges at the exit. Intel
marks a node when it removes it from the worklist. Two paths can queue
the same node before that first visit, so it can be checked twice.

Intel looks up the live-register mask through the first instruction's
annotation or the block's cached entry when the block is empty. The
first intersection with the decoded x86 `EFLAGS` alias mask rejects the
region. Native region construction and the legality worker matched 792
cases and 2,130 lookups, with 21 repeated lookups across shared paths.
The fixtures seed the cached live-register masks. The checker preserves
those masks and releases its temporary storage.
[Legality model](../reference/mispredict.py) · [Live EFLAGS audit receipt](../evidence/intel-1.0.10072.1125/mispredict-legality.json)

## Reconstruction 74 · Region ordering and linear chain

Intel's `LinearizeRegion` visits the first eligible branch arm before the
second. It waits for every in-region predecessor before queueing a join.
Predecessors outside the membership vector are ignored. The output
vector contains the interior nodes in visit order.

When predicate synthesis succeeds, Intel links the original head, a
synthetic prologue, the ordered interior, a synthetic epilogue, and the
original exit. It writes both directions and clears the conditional
marker on each node before the exit. A failed predicate stage leaves the
linear links unset.

The native replay matched 160 cases, 592 ordered nodes, and 536 final
links. It covered shared joins, nested arms, and vectors that grew beyond
inline capacity. The fixtures supply the synthetic boundary nodes,
membership vector, and predicate-stage return value.
[Linear order model](../reference/mispredict.py) · [Linear order audit receipt](../evidence/intel-1.0.10072.1125/mispredict-linear-order.json)

## Reconstruction 75 · Branch predicate synthesis

Each interior block must have exactly one in-region predecessor.
Intel copies the predicate of a non-conditional predecessor. For a
conditional predecessor, it uses the predecessor's `Jcc` on the first
arm and its negation on the second. When that predecessor already has
a nontrivial predicate, Intel adds a reference to it before the branch
term. Conjunction construction flattens nested `AND` groups in order
and unwraps a single surviving term.

The replay ran Intel's linearization stage through predicate synthesis
and final link construction on 144 graphs. It matched 348 stored
predicates, including the partial assignments left by rejected graphs.
Another 49 native conjunction cases confirmed term order, cloning, and
storage growth. The fixtures supply the region members, boundary nodes,
and operands for the standalone conjunction cases.
[Branch predicate model](../reference/mispredict.py) · [Branch predicate audit receipt](../evidence/intel-1.0.10072.1125/mispredict-predicates.json)

## Reconstruction 76 · Simple register-move conversion

`ConvertSimpleMOV` replaces the staged records for `MOV8rr`, `MOV16rr`,
`MOV32rr`, and `MOV64rr` with source and destination register records.
It also records `LEAVE` and `LEAVE64` as `RBP` to `RSP` at this stage.
The original instruction bytes and operand data remain available in the
decoded block. The default wrapper skips the region head and exit.

The native classifier matched all 19,817 opcode entries and 96 additional
operand cases. Intel's region builder, linearizer, block preparer, and
move conversion ran together on 200 graphs. The replay matched 1,848
replacements among 3,584 staged records. A second pass preserved the
existing move records. The fixtures supply decoded instructions and
region inputs. Subsequent stages consume the register records.
[Simple move model](../reference/mispredict.py) · [Register-move audit receipt](../evidence/intel-1.0.10072.1125/mispredict-simple-moves.json)

## Reconstruction 77 · Default memory address sanitization

The original option initializer enables `ibt-mispredict-opt-use-gep`.
For a staged load or store with a scratch register and fold metadata,
Intel inserts a GEP record holding the original address. It copies the
instruction and changes its address to the scratch register with unit
scale and zero index, displacement, and segment. Opcode, flags, source
location, and the other operands survive the copy. A missing scratch
register or fold entry stops the stage and preserves earlier rewrites.

The native lookup matched all 8,367 recovered fold entries and 11,450
absent entries. The native memory stage matched 352 region cases and
628 GEP and instruction pairs, including 314 symbolic addresses. The
fixtures supply scratch-register results and the initialized remap slot.
Intel's address decoder, opcode lookup, instruction copy, and list
rewrites ran in the replay.
[Memory address model](../reference/mispredict.py) · [Memory stage audit receipt](../evidence/intel-1.0.10072.1125/mispredict-memory-gep.json)

## Reconstruction 78 · Scratch-register selection

Intel enables both register-liveness options by default. The scratch
chooser reads liveness at each interior block's first instruction and
block boundary, then at the requested position. It adds region-live
registers from the spill-candidate mask to the caller's exclusions.
It chooses the lowest-numbered general-purpose register that is dead
at the requested position and outside those exclusions and the frame
pointer aliases.

If that search finds no register, Intel scans the spill-candidate mask
in register order, skipping cached regional exclusions and per-call
exclusions. The replay matched 2,430 choices and 4,860 live-mask reads.
It reproduced 528 dead-register choices, 1,308 choices that reused a
spill slot, and 594 unavailable results. The fixtures supply cached
live masks, the spill-candidate mask, and preexisting spill slots.
[Scratch register model](../reference/mispredict.py) · [Scratch register audit receipt](../evidence/intel-1.0.10072.1125/mispredict-scratch.json)

## Reconstruction 79 · Scratch spill slots and save order

When a scratch register requires a new spill, Intel creates a stack slot
named `scav.` followed by its decoded register name. It caches the slot
by register, appends the save in the region prologue, and prepends the
restore in its epilogue. This restores multiple registers in reverse save
order. Another request for the same register reuses the existing slot.

The original chooser, string construction, spill cache, and list
insertion ran together on 856 requests across 72 regions. The replay
matched 336 named slots, 672 save and restore records, and 448 reuses.
Every exhausted-pool request preserved the existing records. The
fixtures supply the cached live masks, candidate register pool, and
runtime allocation services.
[Scratch spill model](../reference/mispredict.py) · [Spill creation audit receipt](../evidence/intel-1.0.10072.1125/mispredict-spills.json)

## Reconstruction 80 · Cold spill exclusions and memory pass handoff

When the spill-exclusion cache is empty, Intel reads the original
instructions of the interior blocks. It collects implicit and explicit
register aliases and skips CFI and standalone x86 prefix records. It
normalizes each register to its widest alias and adds the frame pointer.
The original register-class initializer produced all 388 cached widths
from 134 register classes. Later spill requests reuse the exclusion set.

The native replay matched 384 cold regions, 1,152 inspected instructions,
1,602 exclusions, and all 384 repeated requests. The memory sanitizer,
scratch chooser, exclusion scan, and spill insertion also ran together
on 32 regions. They produced 40 address and instruction pairs, with a
shared spill slot for the two memory operations in each accepted region.
The fixtures supply decoded code, live masks, and the candidate pool.
[Spill exclusion model](../reference/mispredict.py) · [Native composition receipt](../evidence/intel-1.0.10072.1125/mispredict-spill-exclusions.json)

## Reconstruction 81 · Register-restore candidates

`RestoreRegisters` reads explicit and implicit register writes from the
original and copied instruction records. It intersects those writes with
the spill candidates' aliases, then resolves each surviving register to
its widest alias. The liveness check omits registers that are dead at
the relevant successors. It skips that successor check when the source
block dominates the successor. Typed simple-move records go through a
different part of the pipeline.

The native scan matched 4,860 fixtures, 8,640 instruction records,
4,766 selected writes, and 6,912 successor liveness reads. The fixtures
supply the dominance tree and cached live masks. The replay captures
the original decisions at the handoff to restore-record construction.
[Restore candidate model](../reference/mispredict.py) · [Candidate selection audit receipt](../evidence/intel-1.0.10072.1125/mispredict-restore-candidates.json)

## Reconstruction 82 · Save and restore placement around a block

After the interior walk succeeds, `RestoreRegisters` uses each block's
spill map to place saves before its staged instructions and restores
after them. The saves appear in reverse bucket order and the restores
in forward bucket order. Both records reference the same slot and the
restore carries mode `0x0101`. An unsuccessful walk skips placement and
releases the temporary tables.

The native stage matched 320 regions and emitted 440 save and restore
pairs. It preserved the instruction lists in all 120 rejected regions,
including 108 that had already collected spill rows. The fixtures
supply the worker results, spill-map rows, and named stack-slot objects.
[Restore placement model](../reference/mispredict.py) · [Restore placement audit receipt](../evidence/intel-1.0.10072.1125/mispredict-restore-records.json)

## Reconstruction 83 · Block-local register spill slots

The complete `RestoreRegisters` stage allocates one slot per block and
widest register alias. It names the slot after the first written register.
A later write through a different alias widens the map entry and keeps the
original name and slot. The stage emits the save and restore for the widest
register, using the same slot for both.

The native replay matched all 1,764 regions, including 814 that allocated
no spill slots. It verified 3,010 named slots and their paired records,
560 entries widened after a narrow write, and 1,050 repeated writes through
the same alias. The model and the native stage matched slot allocation
order and record placement. The fixtures provide decoded blocks, liveness,
dominance, and the spill candidate pool.
[Spill-slot model](../reference/mispredict.py) · [Native restore-slot audit receipt](../evidence/intel-1.0.10072.1125/mispredict-restore-slots.json)

## Reconstruction 84 · EFLAGS computation records

`AddComputeEFLAGS` visits the interior blocks in first-arm-first depth
order. It requests two scratch registers at the first original
instruction of each block, using block state for an empty block. The
second request excludes the first register. If either request fails,
the stage stops and keeps records and scratch spills already created.

When both succeed, Intel allocates a `<block>.eflags` slot in the
dedicated flag-slot vector. It prepends a kind-6 record with mode 1,
both registers, and the slot, then records the slot on the block.
The native replay matched all 480 regions, 2,204 scratch requests,
914 flag records, and 32 failures after earlier flag records had
already been inserted. It exercised native scratch selection, new spills,
and reuse of existing spills. The fixtures provide decoded instructions,
cached liveness, and the spill pool and exclusions.
[Flag computation model](../reference/mispredict.py) · [Native flag computation audit receipt](../evidence/intel-1.0.10072.1125/mispredict-flags-compute.json)

## Reconstruction 85 · Condition capture and EFLAGS reloads

`SpillAndRestoreEFLAGS` creates a `<head>.jcc` slot and appends its
capture record to the synthetic prologue. For an interior conditional
block, it searches backward for the last staged original or copied
instruction whose descriptor implicitly defines EFLAGS. It places the
block's condition capture immediately after that instruction. A
conditional block without such an instruction rejects the region.

The forward scan marks flags dirty at each implicit definition. When
the next predicated operation needs the incoming flags, Intel inserts a
reload immediately before it, clears the dirty marker, and uses the
block's `.eflags` slot. It requests one temporary register at the most
recent original instruction position. It checks the low mode byte for
staged memory, address, and spill records. A failed reload stops the
walk and keeps the captures and reloads already created.

The native replay ran the preceding `AddComputeEFLAGS` stage and verified
319 condition captures and 609 reloads across 224 regions, including
342 reloads that used a spill register. It also verified 7 rejections for
missing definitions and 55 for unavailable reload registers. The fixtures
supply decoded records, staged record variants, and cached liveness.
[Flag preservation model](../reference/mispredict.py) · [Native flag preservation audit receipt](../evidence/intel-1.0.10072.1125/mispredict-flags-preserve.json)

## Reconstruction 86 · Stack reference rebasing and frame movement

Intel reserves eight bytes per register spill slot, one byte per flag
slot rounded up to an eight-byte group, and eight bytes for a top slot
when present. `OffsetStackRef` scans original and copied instructions in
the interior blocks. For memory with RSP as its base, it converts original
records to owned copies and updates copied records in place. It adds the
frame size to immediate displacements and preserves symbolic operands.

For a nonzero frame, `MoveStackPointer` prepends `LEA RSP, [RSP - size]`
to the synthetic prologue and appends the inverse to the epilogue. Both
instructions preserve flags. The native replay matched 252 regions,
1,344 copied originals, 672 updates to already copied records, and 246
prologue and epilogue adjustment pairs. It checked the scalar and SSE4.1
rounding paths, zero-size frames, and preserved non-RSP references.
[Stack frame model](../reference/mispredict.py) · [Native stack frame audit receipt](../evidence/intel-1.0.10072.1125/mispredict-stack-frame.json)

## Reconstruction 87 · Slot numbering and linear instruction emission

The final stack check counts kind-5 records in the member vector. After
it passes, Intel numbers the optional top slot first, then the register
spill slots. Flag slots receive consecutive byte offsets after the
eight-byte register slots.

Lowering walks from the head's linear successor to the exit boundary.
It emits the prologue, ordered interior blocks, and epilogue. Borrowed
and owned instructions both become independent copies in the output.
Unconditional register saves and restores become eight-byte stack moves.
A failed record stops the walk and leaves the prefix already emitted in
the temporary output vector.

The native replay matched 360 regions, 1,348 numbered slots, and 1,980
emitted instructions. It checked 120 rejections before slot numbering
and 60 rejections during emission using a staged save with a nonzero
predicate mode. The fixtures supply the staged records and slot groups.
[Slot numbering and spill emission model](../reference/mispredict.py) · [Native lowering audit receipt](../evidence/intel-1.0.10072.1125/mispredict-lower-list.json)

## Reconstruction 88 · Conditional moves and address emission

Intel lowers 16-, 32-, and 64-bit register moves to conditional moves
with a tied destination and an explicit condition operand. The x86
converter also accepts the three equivalent memory-source forms when
the call allows a load and the base is RSP or RBP. It inserts the
condition before trailing annotations. The native default is condition
4, `E`, and inversion changes it to `NE`.

A staged address record emits an LEA and a conditional move from RSP
into the address register. The LEA adds the region frame size for an
RSP base. It emits an immediate displacement even when the staged record
contains an expression pointer. A predicated register restore uses a
memory-source conditional move from its assigned spill slot.

The native replay matched 256 direct conversions, 32 staged register
moves, 120 address records, and 72 save or restore records. It checked
both predicate directions, rejected widths and memory bases, and cases
where the address emitter retained its LEA after the second step failed.
[Conditional emission model](../reference/mispredict.py) · [Native conditional emission audit receipt](../evidence/intel-1.0.10072.1125/mispredict-conditional-lowering.json)

## Reconstruction 89 · Condition bytes and predicate formula emission

Intel captures the original branch condition with `SETcc` into the
numbered `.jcc` byte. A reload compares the saved `.eflags` byte with
1. Lowering an `AND` formula loads `.jcc` and parent `.eflags` bytes into
the low-byte aliases of the two scratch registers. It XORs negated
terms with 1, combines successive terms with AND, and XORs the result
with 1 before `SETE` writes the new flag byte.

Top-level `NOT(Jcc)` adds zero to the source byte to set flags, then
writes the result with `SETE`. The formula emitter requires a group at
the root. It rejects direct Jcc or parent-predicate leaves at the root,
and rejects an `AND` nested inside another formula term. If a later
term fails, it leaves the instructions emitted for earlier terms in
the temporary vector.

The native replay matched 112 captures, 112 reloads, and 288 formulas,
including 48 that emitted a prefix and then failed. It verified the
16 x86-64 general-purpose low-byte aliases. The fixtures supply staged
flag records, expression trees, and numbered slots.
[Flag emission model](../reference/mispredict.py) · [Native flag emission audit receipt](../evidence/intel-1.0.10072.1125/mispredict-flags-lowering.json)

## Reconstruction 90 · Complete default branch conversion replay

The replay ran Intel's nine stages in the original dispatcher, then
numbered slots, lowered the records, and applied successful results to
the native CFG. For the tested two-way shapes, a sole interior on the
second arm received a `NOT(Jcc)` group and could lower. A sole first-arm
interior and a two-arm diamond reached lowering with a direct Jcc leaf
and were rejected there. An eight-bit move on the second arm also
rejected during lowering. In every rejected fixture, the original head
instructions and successor edges were preserved.

Across 240 fixtures, 120 stopped at the live-EFLAGS check, 88 stopped
during lowering, and 32 installed the lowered instructions and a
single exit edge carrying the head count. The successful cases included
eight predicated loads and eight block-local register restores. The
fixtures provide the conditional CFG, postdominators, branch counts,
dominance, and cached liveness. The replay starts with an admitted
region and uses Intel's default memory-address conversion.
[Integrated native conversion audit receipt](../evidence/intel-1.0.10072.1125/mispredict-integrated.json)

## Reconstruction 91 · False-dependency admission

The false-dependency breaker defaults to a minimum count of 10,000,
15 for the minimum chain-length reduction, and 65,536 maximum
iterations. Register recovery is enabled. Reconstruction 463 traced
the caller and corrected the meaning of the count in this section.
The worker visits child loops first and considers the parent loop when
every child's header block has a count of zero and the parent's summed
backedge count reaches the threshold.

The instruction scan checks blocks assigned to the current loop.
It rejects an unknown block count, a return, a tail-call annotation, or
a call that fails validation. In a nonzero-count block, a call needs
exactly one symbol operand before annotations. A zero-count block skips
that call-form check. The replay supplies the result at the later
symbol-resolution boundary.

The native replay matched 4,608 worker visits over 1,728 trees. Of
1,776 visits that passed the profile gate, 1,203 reached dependency graph
construction. The fixtures supply block ownership, decoded instructions,
and profile counts.
[False-dependency admission model](../reference/false_dependencies.py) · [Native admission audit receipt](../evidence/intel-1.0.10072.1125/false-dep-admission.json)

## Reconstruction 92 · Scalar conversion merge source and lane restore

Intel's x86 builder recognizes eight legacy-width `VCVTSI2SD` and
`VCVTSI2SS` forms. It reports operand 1 and the range from bit 64 or
32 through the end of the 128-bit register. When it receives that exact
range, it replaces the merge source with XMM15 and keeps the rest of
the instruction. The dependency analysis decides when to request the
replacement.

The restore builder accepts XMM0 through XMM15 for both registers. For
the upper lane ranges it emits `VMOVSSrr` or `VMOVSDrr` with the
destination as the low-lane source and the requested source as the
upper-lane source. The native replay checked all 19,817 opcodes,
136 replacements, and 2,645 restore requests. It matched 512 emitted
restores, including cases where the source and destination were equal.
[Scalar merge model](../reference/false_dependencies.py) · [Native scalar merge audit receipt](../evidence/intel-1.0.10072.1125/false-dep-scalar-merge.json)

## Reconstruction 93 · Lane dependencies used by register recovery

The x86 recovery query supplies lane definitions for 12 opcodes. The
eight scalar integer-to-float forms compute the low destination lane
from a 32-bit register or memory source and copy the upper lane from
operand 1. The two `VMULSS` forms use both scalar inputs for the low
lane and copy the upper lane from operand 1. The two `VCVTTSS2SI` forms
define only the low 32 bits from operand 1.

The native replay matched all 19,817 opcode queries. It verified 22
definitions, 24 source ranges, and 10 upper-lane copy ranges. This is
the table the recovery worker uses when it decides how a subsequent
instruction depends on a rewritten merge source.
[Lane dependency model](../reference/false_dependencies.py) · [Native lane dependency audit receipt](../evidence/intel-1.0.10072.1125/false-dep-lane-effects.json)

## Reconstruction 94 · Chain score and iteration gates

The score gate compares the simulated score with the baseline count
multiplied by `100 - min_chain_reduction`. Both sides use 32-bit values
and the comparison is unsigned. The default multiplier is 85 and
equality passes. Intel records the selected block and lane range before
calling the recovery worker. If recovery rejects the candidate, the
pass resumes its candidate scan.

Six native iteration checks stop at the configured limit of 65,536.
The `no-recover` option controls two branches, one before construction
of a restore instruction and one before its insertion. The replay
matched 1,728 score cases, 120 iteration checks, and both reads of the
recovery option. It supplies the simulated scores and recovery worker
results at their call boundaries.
[Score and budget model](../reference/false_dependencies.py) · [Native score and budget audit receipt](../evidence/intel-1.0.10072.1125/false-dep-reduction.json)

## Reconstruction 95 · Applying and restoring the scalar merge rewrite

The recovery worker matches the requested source range against the
original opcode's lane definitions. For the tested block-end and
call-boundary cases, it builds the lane restore, changes the merge
operand to XMM15, and inserts the restore at the boundary. If the
restore builder rejects either register, Intel preserves the block.
With `no-recover` set, it applies the merge-source edit without
inserting a restore.

The native worker matched 384 fixtures and completed 84 rewrites,
including 36 restore insertions and 48 cases using `no-recover`. It
also matched all 388 entries in the superregister normalization table.
The fixtures supply the selected instruction and source range, and
exercise both in-place vector insertion and reallocation.
[Native merge recovery audit receipt](../evidence/intel-1.0.10072.1125/false-dep-recovery.json)

## Reconstruction 96 · Moving scalar restores past following instructions

The worker scans forward from the selected conversion within its block.
A call or a fusion-eligible compare followed by a conditional branch
ends the scan before that instruction. For other instructions, Intel
collects register masks and checks the opcode's lane definitions. An
instruction outside the lane catalog also ends the scan.

An overlapping read of the conversion's destination can pass only
when the same lane group copies the exact range back to that register.
An overlapping write to the original merge source ends the scan.
Both comparisons use the widest register alias. The replay also
observed that a write to the destination can pass if the instruction
doesn't read that lane and the original merge source uses a different
register. This establishes the recovery worker's behavior on a supplied
candidate. Candidate selection and its dependency constraints still
need to be recovered.

The audit matched 480 fixtures and 960 advances using the original
alias queries, read and write collectors, and lane tests. It checked
240 restore insertions, block-end placement, both recovery settings,
and the call and fused-branch boundaries.
[Recovery position model](../reference/false_dependencies.py) · [Native recovery scan audit receipt](../evidence/intel-1.0.10072.1125/false-dep-recovery-scan.json)

## Reconstruction 97 · Resolving callees and collecting their exits

On a block with a nonzero count, Intel resolves the call's plain symbol
reference and requires the callee's primary entry. A missing symbol,
secondary entry, or callee already recorded in the provisional map
rejects the call. The worker also requires equal bounds at `+0x18`
and `+0x20` in the object referenced by the callee's `+0xA8` field.
The zero-count shortcut bypasses these checks and adds no record.

The worker examines each callee block's last non-pseudo instruction.
It records returns with their block and instruction, rejects an empty
or pseudo-only block and a tail call, and requires a nonzero jump table
annotation on an indirect branch. A block without a return and with
zero successors enters a separate exit set. Intel stores both sets
alongside the caller block and call instruction on success.

The native replay matched 352 fixtures, including four recorded return
sites and three recorded exits without a return. It exercised the
original lookup, exit classifiers, map insertion, and rejection cleanup.
[Callee admission model](../reference/false_dependencies.py) · [Native callee admission audit receipt](../evidence/intel-1.0.10072.1125/false-dep-callee-admission.json)

## Reconstruction 98 · Instruction ordinals for dependency scoring

Intel seeds the instruction map with ordinal 1 for a fixed reference
instruction. Starting at 2, it visits the region's block list, then the
admitted callees in map bucket order. Within each block it advances by
one instruction record, including pseudo instructions. A repeated
pointer keeps its first ordinal, and the counter still advances. Empty
blocks and unused or deleted callee buckets consume no ordinals.

The native replay matched 48 cases with 1,924 indexed instructions and
260 duplicate visits. It exercised initial allocation, 16 cases of map
growth, and changes to both block and callee order.
[Instruction ordinal model](../reference/false_dependencies.py) · [Native instruction index audit receipt](../evidence/intel-1.0.10072.1125/false-dep-instruction-index.json)

## Reconstruction 99 · Register inputs to the dependency chains

The chain analysis builds a read mask from implicit x86 descriptor
reads and the register operands after the explicit definition slots.
It excludes instruction prefixes and CFI records. Exactly the `REP`
flag value adds RCX, and same-register XOR16, XOR32, and XOR64 omit
their explicit reads. Intel expands the reads through its alias masks,
drops register zero, and deduplicates the widest aliases before
searching the dependency chains.

The register-read audit exposed an incomplete implicit-register table
in the shared emulator fixture. The fixture now loads the full table
referenced by the original opcode descriptors. The restore placement
audit from reconstruction 96 produced the same receipt after the fix.
The new native replay matched 168 instruction cases and four additional
normalization cases.
[Register input model](../reference/false_dependencies.py) · [Native register read audit receipt](../evidence/intel-1.0.10072.1125/false-dep-register-reads.json)

## Reconstruction 100 · Stack offsets for dependency analysis

Intel combines predecessor stack offsets using separate unreachable and
conflict values. A known offset survives when all reachable incoming
paths agree. The region entry contributes zero, so a nonzero offset
flowing back to that entry produces a conflict.

The native transfer uses the push or pop width, subtracts eight at
calls to a resolved callee in the map, and adds eight at returns. A
return immediate doesn't change that adjustment. For other writes to
the stack pointer or its aliases, the replay verified immediate ADD
and SUB and LEA with just an RSP base and an immediate displacement.
An unrecognized stack-pointer write makes a known offset conflicting.
The worker preserves the two status values across these operations.

The audit matched 2,160 transfers and 312 joins. It checked both native
width queries across all 19,817 opcodes and found 34 push opcodes and
26 pop opcodes. The replay supplies the predecessor offsets and callee
associations.
[Stack offset model](../reference/false_dependencies.py) · [Native stack offset audit receipt](../evidence/intel-1.0.10072.1125/false-dep-stack-offsets.json)

## Reconstruction 101 · Propagating stack offsets across calls and CFG edges

Intel initializes before and after offsets for every owned instruction.
It starts a first-in, first-out worklist at the region entry. A changed
offset pair queues the next instruction or the owned CFG successors.
An admitted call queues the callee entry. The caller continues from
the callee's recorded returns, and its continuation merges their
outgoing offsets. A callee without a return leaves that continuation
unreachable.

The native solver matched 60 graph and budget combinations. It completed
26 and stopped at the configured limit in 34. Cases cover loops back to
the entry, disagreements at joins, duplicate edges, out-of-scope blocks,
worklist growth, returning callees, and a callee without a return. The
fixtures supply the decoded graphs and admitted call records.
[Stack propagation model](../reference/false_dependencies.py) · [Native stack flow audit receipt](../evidence/intel-1.0.10072.1125/false-dep-stack-flow.json)

## Reconstruction 102 · Stack slots in the dependency graph

The stack-reference worker first runs the stack solver. It rejects an
incomplete solve, an owned instruction with an unreachable or conflicting
incoming offset, and a recognized RSP access that lacks a simple load or
store form. RBP and other non-RSP bases are skipped.

Intel records simple integer and vector moves, scalar conversion loads,
and the tested push and pop forms. The slot key is the 32-bit sum of
the incoming stack offset and displacement, paired with the access
width. Loads and stores with the same key share a slot. In the tested
simple forms, an index or segment does not change the key and a symbolic
displacement contributes zero. The native record distinguishes a register
from a sign-extended immediate. A push-immediate records register zero.

The native collection replay matched 468 cases and an additional
unreachable-block check. It compared 606 instruction references and
384 slot entries, including references retained before a rejection.
[Stack reference model](../reference/false_dependencies.py) · [Native stack reference audit receipt](../evidence/intel-1.0.10072.1125/false-dep-stack-references.json)

## Reconstruction 103 · Register and stack entries for dependency analysis

Intel starts the dependency state with 90 aliases of 15 general-purpose
register roots and the 16 registers ZMM0 through ZMM15. The x86 builder
supplies both masks. Each entry starts with empty dependency links.

The initializer also visits the stack slot tree. References with the
same starting offset share one dependency entry even when their access
widths differ. The native replay matched 64 cases with 6,784 register
entries and 336 stack entries. It exercised map growth and compared
the empty dependency state after initialization.
[Dependency initialization model](../reference/false_dependencies.py) · [Native dependency initialization audit receipt](../evidence/intel-1.0.10072.1125/false-dep-resource-seeds.json)

## Reconstruction 104 · Updating register and stack definitions

Intel expands each instruction's register writes through overlapping
aliases, normalizes them to the widest registers, and updates the entries
it tracks. A stack store updates the entry for the recorded starting
offset. Each new definition records the instruction position and clears
both sets of prior links for that entry.

A call outside the admitted callee map becomes the definition of every
tracked register. Admitted calls preserve the incoming definitions in
this worker. `VZEROUPPER` also preserves the incoming definitions.

The native transfer matched 68 cases, including 872 register updates,
eight stack updates, and 316 cleared link sets. The fixtures supply
prior links, stack references, and the admitted call map.
[Definition update model](../reference/false_dependencies.py) · [Native definition update audit receipt](../evidence/intel-1.0.10072.1125/false-dep-resource-writes.json)

## Reconstruction 105 · Merging definitions from predecessor paths

For a single predecessor outside the region entry, Intel clones its
state directly. A predecessor at the end of its block also supplies
the block marker. At a general join, the last predecessor tied for
the highest nonzero low 32 bits of the execution count supplies the
direct definitions. Other executed paths contribute their definitions
as links, and all links from zero-count paths enter the cold set.
At the region entry, Intel adds a reference to the fixed starting
instruction for every tracked register and stack offset.

The native merge matched 208 cases, including 16 direct copies and
104 entry merges. It compared both definition maps and 2,952 links.
Fixtures vary the predecessor count, execution counts, prior links,
and the presence of direct definitions.
[Predecessor merge model](../reference/false_dependencies.py) · [Native predecessor merge audit receipt](../evidence/intel-1.0.10072.1125/false-dep-predecessor-merge.json)

## Reconstruction 106 · Detecting dependency state changes

The worklist compares the register and stack definition maps for each
instruction. It matches the two fields of every direct definition and
compares both link sets by membership. A change in either the incoming
or the outgoing definition maps takes the propagation path.

The native replay matched 1,512 comparisons and an additional empty-map
case. Definitions with equal content compared equal across different
block markers, bucket orders, capacities, and deleted slots. A change
to either part of a definition or link position broke equality.
[Dependency equality model](../reference/false_dependencies.py) · [Native state comparison audit receipt](../evidence/intel-1.0.10072.1125/false-dep-state-change.json)

## Reconstruction 107 · Dependency worklist across blocks and calls

Intel seeds incoming and outgoing maps for every owned instruction. A
FIFO starts at the region entry and propagates definitions when either
map changes. It visits the admitted callee entry from a call and uses
the admitted return positions as predecessors of the continuation. Its
iteration budget counts worklist visits and retains partial results if
it runs out of visits.

The original worklist, predecessor collection, state transfer, and
requeue logic matched 35 cases across linear blocks, joins, a loop,
and admitted calls with single or multiple returns. The replay compared
350 instruction states. Fifteen cases completed and 20 reached the
iteration limit. The fixtures supply decoded graphs, initial resource
entries, admitted call records, and stack references.
[Dependency worklist model](../reference/false_dependencies.py) · [Native dependency worklist audit receipt](../evidence/intel-1.0.10072.1125/false-dep-dependency-flow.json)

## Reconstruction 108 · Finding reads that cross the region entry

The chain collector checks the outgoing block marker at the region
entry's last instruction. It then examines normalized register reads
and recorded stack loads in owned blocks with a nonzero execution
count. Each read is paired with its incoming direct definition. An
absent definition, the initial anchor, or a strictly earlier writer
in the same block ends the search for that read.

Intel records a remaining read in the entry block directly. For a
read elsewhere, it follows the outgoing markers at the ends of blocks
until it reaches the entry, the writer's block, or a missing marker.
Both the read and each marker visit consume the iteration budget.
The result groups unique reader positions by register or stack offset.

The original DLL matched 1,512 read walks and 60 full collector
runs. The collector returned 63 reader positions, including 15 stack
loads. The walks exercise cycles, repeated reads, and budget boundaries.
The fixtures supply incoming definitions and outgoing block markers.
[Chain read model](../reference/false_dependencies.py) · [Native chain read audit receipt](../evidence/intel-1.0.10072.1125/false-dep-chain-uses.json)

## Reconstruction 109 · Scoring closed dependency paths

Intel walks direct register and stack definitions from a candidate
root in depth-first order. A path closes when a definition points back
to that root. The score is the number of intermediate instructions
on the longest closed path. Equal lengths keep the first path found.
The walker follows candidate-set members and skips positions already
on the active path. A simulated break suppresses the specific
instruction and resource edge, so other inputs to that instruction
remain available.

The original scorer matched 720 cases and two initial-position
checks. The replay found 122 nonempty scored paths and exercised
edge suppression, partial results after budget exhaustion, and path
storage growth. The longest tested score was eleven. The fixtures
supply the reaching definitions and candidate sets for this stage.
[Cycle scoring model](../reference/false_dependencies.py) · [Native cycle score audit receipt](../evidence/intel-1.0.10072.1125/false-dep-chain-score.json)

## Reconstruction 110 · Grouping instructions for cycle scoring

The preparation pass starts at owned instructions in blocks with a
nonzero execution count. It adds reverse edges from each reaching
writer to its readers and records the finish order of a forward walk.
The forward walk can reach writers outside the starting blocks. Both
walks use direct definitions and omit the anchor and any simulated cut
for the exact reader and resource.

Intel visits the reverse graph in reverse finish order and keeps
groups of two or more instructions. The original DLL matched 192
cases, including profiles with zero-count blocks, missing incoming
states, and a growing group vector. The audit compared 698 reverse
edges and 170 ordered groups containing 376 member positions.
[Cycle grouping model](../reference/false_dependencies.py) · [Native cycle grouping audit receipt](../evidence/intel-1.0.10072.1125/false-dep-chain-components.json)

## Reconstruction 111 · Scoring the whole region before and after a cut

The region scorer takes each resource reported by the read collector
and looks up its direct writer at the region entry. It starts a cycle
search only when that writer belongs to a prepared group. The caller
seeds each path with its root, so the region score includes that
instruction. All root visits share one budget and one longest path.
Simulated cuts affect both group construction and path traversal.

The original region scorer matched 576 cases, with 161 nonempty paths
and 27 partial paths retained on budget exhaustion. The audit compared
the exact ordered path and its membership table and checked that the
native scorer released its temporary storage. The fixtures supply
incoming definitions and the resources reported by the read collector.
[Region scoring model](../reference/false_dependencies.py) · [Native region score audit receipt](../evidence/intel-1.0.10072.1125/false-dep-region-score.json)

## Reconstruction 112 · False-dependency rewriting across the native pipeline

The replay runs Intel's stack analysis, dependency worklist, read
collector, region scorer, candidate trial, and x86 recovery worker from
one admitted CFG. On the register-source and stack-source conversion
loops, Intel scores the two-instruction cycle and removes the scalar
merge edge in a trial. The resulting zero-length score qualifies the
conversion for an XMM15 merge source. With recovery enabled, Intel
inserts a `VMOVSSrr` at the block boundary or before the next writer of
the old merge source.

The native pipeline matched 84 cases. It rewrote 12 conversions and
inserted six restores, including three instruction-vector relocations.
The other cases cover iteration caps, a single-instruction cycle, an
acyclic region, a missing eligible marker, and conflicting stack flow.
The fixtures supply decoded CFGs, ownership, and eligible markers.
[Native false-dependency pipeline audit receipt](../evidence/intel-1.0.10072.1125/false-dep-pipeline.json)

## Reconstruction 113 · Constructing the region graph before rewriting

For regions without an admitted callee, Intel puts every listed block
in the graph it caches for analysis. The earlier instruction scan
still checks ownership and rejects an empty owned block. The eligible
markers are the entry block's predecessors that belong to the loop
membership set. Intel copies the cached graph and assigns instruction
ordinals before it starts the rewrite worker.

The original graph builder matched 216 cases, including the execution
threshold, empty owned blocks, returns, unknown counts, and indirect
calls in cold blocks. It cached 80 regions and indexed 176 instructions.
Thirty-two graphs went through the original rewrite worker and 20
rewrote a conversion using Intel's generated markers. The fixtures
supply the decoded region layout and loop membership.
[Region graph model](../reference/false_dependencies.py) · [Native region graph audit receipt](../evidence/intel-1.0.10072.1125/false-dep-region-graph.json)

## Reconstruction 114 · Pruning and indexing admitted callee blocks

After resolving a hot call, Intel starts with every block in the callee
layout. It removes a block when any recorded nonreturning exit
postdominates that block's final instruction. A call in a retained
callee block rejects the containing region. The cached graph records
the original callsite and callee, with their return and nonreturning
exit records. Instruction indexing still visits the full callee layout.

The original graph builder matched 144 cases using cached
instruction postdominator masks. It cached 95 regions, 23 with an
admitted callee, and removed 45 blocks from those callee graphs. It
rejected 13 regions because a retained callee block contained a call.
The fixtures supply the masks and exercise bits in two words.
[Callee graph model](../reference/false_dependencies.py) · [Native callee graph audit receipt](../evidence/intel-1.0.10072.1125/false-dep-callee-graph.json)

## Reconstruction 115 · Computing instruction postdominators

Intel numbers every decoded instruction in layout order. It starts
with all bits set for instructions and blocks with successors and an
empty mask at exits. It intersects the active successor masks, then
walks backward through the block and adds each instruction's bit.
CFI pseudo-instructions get an ordinal and an annotation while the
transfer adds no bit for the CFI itself.

The original solver matched 54 ordinary CFG cases with 522 instruction
annotations and 29,256 compared bits across block and instruction masks.
The replay covers loops, empty blocks, inactive successors, reversed
layout, and masks spanning multiple words. It runs the native analysis
constructor, worklist, and annotation writer.
[Postdominator model](../reference/false_dependencies.py) · [Native postdominator audit receipt](../evidence/intel-1.0.10072.1125/false-dep-postdominators.json)

## Reconstruction 116 · Rewriting a dependency cycle through a callee

The original DLL resolves the call and computes the instruction
postdominators before constructing the region. A nested call on a
path guaranteed to exit without returning can be pruned with that
path. A nested call on a retained path rejects the region. The analysis
removes its annotations after pruning and leaves the operand marker.

In the admitted cases, the cycle crosses the caller conversion, the
callee multiply, and the return path to the next iteration. Intel
replaces the merge source with XMM15 and inserts the restore before
the call when recovery is enabled. The integrated replay matched 32
cases, with 16 native postdominator runs, 12 rewrites, and six restores.
The fixtures supply the decoded CFG and the symbol mapping.
[Native callee pipeline audit receipt](../evidence/intel-1.0.10072.1125/false-dep-callee-pipeline.json)

## Reconstruction 117 · Default x86 hot and cold splitting

The default strategy requires a function profile with quality 1.0,
known counts for all blocks, and at least one executed block. It assigns
zero-count blocks to a cold fragment, keeps the first and immovable
blocks hot, and clamps fragment numbers backward to preserve contiguous
fragments in the existing layout. It then compacts the fragment numbers.

The x86 worker retains the proposed layout when its aligned hot size
plus the size threshold is strictly smaller than the aligned original
hot size. The defaults use two-byte alignment and a zero threshold.
A rejected trial returns the function to a single hot fragment.

The original worker matched 480 cases. It installed 90 candidate
layouts, kept 24, and reverted 66. The replay compares the actual
fragment records, block ordinals, and retained byte counters. The
fixtures supply the emitted byte counts at the size measurement call.
[Cold splitting model](../reference/function_splitting.py) · [Native cold splitting audit receipt](../evidence/intel-1.0.10072.1125/cold-function-split.json)

## Reconstruction 118 · Measuring emitted hot and cold fragments

After section layout, Intel subtracts each fragment's start label from
its end label. The first fragment supplies the hot byte count and the
remaining fragment lengths sum to the cold count. Each block records
its own label as the start and the next block's label as the end. The
final block of each fragment takes the fragment length as its end.
Block fields keep the low 32 bits and byte totals use 64-bit arithmetic.

The original accounting stage matched 84 cases, with 252 fragments
and 552 block ranges. It read the original assembler symbol structures
and cleared their cached bindings at the end of measurement. The
fixtures supply finalized section and symbol offsets.
[Fragment measurement model](../reference/function_splitting.py) · [Native split measurement audit receipt](../evidence/intel-1.0.10072.1125/split-size-accounting.json)

## Reconstruction 119 · Emitting x86 fragments for measurement

The measurement path binds each block label after any requested
alignment and skips instructions marked pseudo in the x86 descriptor.
It streams ordinary instructions through the x86 ELF object streamer
and Intel's original encoder. If a fragment's first block has an
exception successor or is a landing pad, the emitter writes an `INT3`
byte before the first block label. That byte contributes to fragment size.

Either block-alignment option enables the alignment request. The
streamer uses the highest set bit of the requested alignment and defaults
a zero padding limit to that boundary. The assembler omits padding when
the required gap exceeds the limit.

The native emitter and section layout matched 84 cases with 132
fragments, 264 block labels, and 1,836 emitted bytes. The replay covered
72 exception prefixes and 18 suppressed alignment gaps. It supplies
decoded instructions and initialized assembler state and compares
fixed-width instructions through their original x86 encoding.
[Fragment offset model](../reference/function_splitting.py) · [Native fragment emission audit receipt](../evidence/intel-1.0.10072.1125/split-fragment-emission.json)

## Reconstruction 120 · Driving split decisions with native byte sizes

The original x86 splitter now runs with its own size calculator at
both measurement calls. The calculator analyzes decoded terminators,
emits each fragment, finalizes section layout, and records the block
ranges before the splitter compares the aligned hot sizes. The
fixtures supply profile counts, decoded blocks, and assembler context
services. They cover fixed-width instructions without branch fixups.

The 126-case replay matched 72 measurements and 228 block ranges.
The original worker kept 20 of the 36 measured split candidates and
rolled back 16. With two one-byte return blocks, a candidate reduced
the hot size from two bytes to one. The default two-byte alignment
rounded both hot sizes to two and the worker restored one fragment.
[Native split pipeline audit receipt](../evidence/intel-1.0.10072.1125/split-pipeline.json)

## Reconstruction 121 · Charging branches to the split candidate

The size calculator repairs fallthroughs before it encodes a candidate.
When a sole successor moves to a separate fragment, the original
builder emits a short jump. The assembler widens unresolved jumps to
five bytes and supplies a four-byte PC-relative fixup. It also widens
resolved jumps outside the signed 8-bit displacement range. Those
extra bytes count toward the split gate's measured hot size.

The native replay matched 78 split trials and 30 cross-section branch
fixups. It exercised same-section jumps on both sides of the short
range and observed all 19 rollbacks preserve the decoded trial jump.
Branch repair on the restored layout removed the redundant jump in
11 of those cases. The fixtures supply local symbol resolution and a
relocation callback and compare the original emitted bytes, fixup
kind, block ranges, and final fragment layout.
[Native branch sizing audit receipt](../evidence/intel-1.0.10072.1125/split-branch-sizing.json)

## Reconstruction 122 · Exception blocks and fragment order

The `split-eh` option defaults to false. With exception information
present, the splitter keeps blocks with exception successors, landing
pads, and blocks with exception predecessors hot. It starts the stable
fragment sort at the first block with neither an exception successor
nor a landing pad flag. A block with an exception predecessor can
therefore start the sorted suffix while remaining hot. The full reorder
option sorts the entire layout. Both sorts preserve ties by original
block order.

Native trials matched 384 cases covering the pin rules, the insertion
sort through 32 blocks, and buffered merging above 32. The replay
compared the candidate order and fragment IDs and checked 175
rollbacks. It supplies exception fields and the measured byte totals.
[Fragment ordering model](../reference/function_splitting.py) · [Native exception layout audit receipt](../evidence/intel-1.0.10072.1125/split-exception-layout.json)

## Reconstruction 123 · Random and per-block split strategies

The original `random2` strategy draws one cut after the entry and
assigns fragment 1 from that cut onward. `randomN` draws the number of
cuts, shuffles the non-entry positions, and sorts the selected cuts.
The `all` strategy assigns a distinct fragment number to each block in
layout order. Its strategy vtable disables fragment renumbering.

The random strategies share a Park–Miller generator with default seed
42. The DLL reduces the seed modulo `2^31 − 1` and replaces zero with
one. It uses different bounded draws for the cut count and the shuffle.
The replay matched 2,430 assignments and all final generator states,
including three successive functions per seed. It leaves the unsigned
sort of distinct cut positions to the fixture's CRT stand-in.
[Random split model](../reference/function_splitting.py) · [Native split strategy audit receipt](../evidence/intel-1.0.10072.1125/split-random-strategies.json)

## Reconstruction 124 · Choosing the profile-guided cut

The `cdsplit` strategy searches through the block before the first
existing cold fragment. It skips a cut when the next block is the sole
successor or the higher-count successor of a two-way branch. A trial
that grows the measured region receives zero. Other trials combine jump
and call frequency scores weighted by the corresponding distances. The
default jump power is 0.15, call power is 0.05, and call weight is 0.95.

The first strictly highest positive score wins. With no positive score,
the search uses the block before the first existing cold fragment, or
the last block if no cold fragment exists. The resulting fragment IDs
are 0 through the cut, 1 for zero or unknown counts beyond it, and 2 for
known nonzero counts beyond it. Layouts of at most two blocks retain
their existing IDs.

The original search matched 240 cases and 600 candidate scores, including
180 trials with a measured size increase, 50 positive ties, and 56
zero-score fallbacks. It uses supplied per-cut size and offset estimates,
incoming calls, and initial call and jump scores.
[Profile split model](../reference/function_splitting.py) · [Native profile cut audit receipt](../evidence/intel-1.0.10072.1125/split-profile-cut.json)

## Reconstruction 125 · Measuring and placing profile-guided trials

For each trial cut, Intel tags the prefix hot and the following blocks
warm up to the first existing cold block. It installs a trial layout
and measures it with the x86 assembler. The scorer starts from the
cached address of the first block, advances by the measured lengths,
and switches to the estimated warm base after the cut. It stops when
it reaches an existing cold tag. The block ranges keep the low 32 bits,
while the old and trial hot end addresses retain 64 bits.

The native replay matched 234 trials and 918 block ranges, including
208 cases near or above the 32-bit address boundary. It observed 144
empty cold sections and 108 existing cold blocks emitted after the
warm blocks during trial measurement. Those existing cold blocks keep
their emitter offsets during address adjustment. The fixtures supply
original address and size caches and the estimated warm base.
[Profile trial placement model](../reference/function_splitting.py) · [Native profile trial audit receipt](../evidence/intel-1.0.10072.1125/split-profile-measurement.json)

## Reconstruction 126 · Collecting call distances for a split

The `cdsplit` call collector walks functions with a layout ordinal,
complete profile quality, and a sampled entry. It reads each incoming
caller's block order and skips callers owned by the function being split.
For split entry order `T`, it keeps `caller < T < callee` and
`callee ≤ T < caller`. The distance runs from the cached end of the
caller block to the callee entry. An unknown caller count becomes zero.

Native replays matched 280 cases and 576 incoming call rows. They
preserved row order and duplicates, handled 148 distances above
32 bits, and bypassed collection entirely when the call weight was
zero. The fixtures supply the function list, incoming links, and caches.
[Call distance model](../reference/function_splitting.py) · [Native incoming-call audit receipt](../evidence/intel-1.0.10072.1125/split-profile-callers.json)

## Reconstruction 127 · Scoring outgoing calls in a trial

Intel uses each sampled caller block's trial end offset and the
callee's cached entry address. When the callee follows the last block
of the function being split, the scorer subtracts the saved bytes from
that entry address. Each recorded target contributes its caller count
times the call weight, divided by `(distance + 1)` raised to the call
power. A zero or unknown caller count contributes nothing. The result
seeds the same accumulator that later receives intra-function jumps.

The original worker matched 288 cases and 1,152 contributions. The
replay checked 320 adjusted callee addresses, equality at the last
block's order, duplicate targets, and counts above the signed 64-bit
range. It supplies the outgoing links, trial caller offsets, and cached
callee addresses and orders.
[Outgoing call score model](../reference/function_splitting.py) · [Native outgoing-call audit receipt](../evidence/intel-1.0.10072.1125/split-profile-outgoing.json)

## Reconstruction 128 · Running the profile-guided selection pipeline

The original evaluator now collects incoming calls, measures each
trial through the x86 assembler, adjusts the resulting block ranges,
scores the outgoing and incoming calls, and assigns fragment IDs.
The replay supplies decoded blocks, the input call graph, and the
original layout caches. It exercises fixed-width block contents.

Across 216 cases, the original DLL matched all 936 measurements and
candidate scores. The winning cut preceded the existing boundary in
64 cases, and 28 assignments included blocks in the warm category.
The replay also checked that all 396 measured size increases received
a score of zero.
[Native profile-guided pipeline audit receipt](../evidence/intel-1.0.10072.1125/split-profile-pipeline.json)

## Reconstruction 129 · Measuring the profile-guided baseline

Intel measures each function in enumeration order before scoring split
trials. It requires a layout ordinal, a known function sample total, exact
profile quality of 1.0, and at least one owned block. A zero sample total
or a zero or unknown entry count still qualifies for baseline measurement.

The original x86 assembler measures the blocks in their current layout.
The splitter caches a global ordinal, measured width, and estimated
address for each block. Every block advances the ordinal. Only blocks in
fragment zero advance the address, so existing cold blocks share the
preceding hot endpoint. The final address is the estimated warm base.

All 180 replay cases matched, including 252 measurements and 684 cache
rows. The replay supplies the decoded functions, their enumeration
order, and empty preallocated caches. It exercised alignment, exception
prefixes, and wraparound of the 64-bit counters.
[Baseline layout model](../reference/function_splitting.py) · [Native baseline measurement audit receipt](../evidence/intel-1.0.10072.1125/split-profile-baseline.json)

## Reconstruction 130 · Finding call edges for split scoring

Intel visits sampled blocks in each eligible function's owned block
order. The x86 classifier accepts direct calls and annotated tail calls.
For each plain symbol operand that resolves to a function with a layout,
the worker looks up the first owned block in its baseline order cache.
It appends the caller block to that entry's incoming list and the entry
to the caller's outgoing list. Each instruction appends its own row,
including calls that resolve to the same entry through different symbols.

The original worker matched all 240 cases and 1,756 call edges, including
592 tail calls and 980 repeated edges. The replay exercised native list
allocation and growth. It supplied the function enumeration, symbol
associations, and baseline orders. In 40 cases with a sampled caller
block missing from the cache, native indexing inserted order zero.
[Call index model](../reference/function_splitting.py) · [Native call index audit receipt](../evidence/intel-1.0.10072.1125/split-profile-call-graph.json)

## Reconstruction 131 · Ordering functions before profile-guided splitting

The original enumerator walks the function tree in ascending input
address order and then stably sorts by unsigned layout ordinal. Equal
ordinals retain address order. Functions without an ordinal appear at
the end, where the baseline and call-index workers apply their own gates.

All 17,688 positions matched across 48 replay cases. Intel used insertion
sort through 32 functions and merge sort above that. Once the merge
needed more than 512 temporary pointers, Intel attempted heap allocation.
The replay also matched the original stack-buffer fallback in six cases.
[Function order model](../reference/function_splitting.py) · [Native function enumeration audit receipt](../evidence/intel-1.0.10072.1125/split-function-order.json)

## Reconstruction 132 · Scheduling the split strategies

The original scheduler selects among `profile2`, `cdsplit`, `random2`,
`randomN`, and `all`. Before function order is finalized, `cdsplit` uses
the `profile2` worker for hot and cold blocks. After finalization,
`cdsplit` measures the baseline and builds the call index before scoring
hot, warm, and cold placements. Both `cdsplit` paths force full fragment
sorting and enable the warm section. The two random modes force serial
execution and initialize their generator from the configured seed.

The native dispatcher runs eligible functions in address order. When
threading is enabled, it partitions work by owned block count and uses
one unit per function if the 32-bit total is zero. The replay matched
1,440 strategy and context combinations, including 288 batch submissions
and 528 calls to the split worker. It ran each submitted range inline
and supplied the function predicate, profile preparation, and split
worker callbacks. It also verified the Linux kernel reserved-space error.
[Scheduler model](../reference/function_splitting.py) · [Native scheduler audit receipt](../evidence/intel-1.0.10072.1125/split-scheduler.json)

## Reconstruction 133 · Bridging exception handlers across fragments

When a call and its landing pad occupy different fragments, Intel creates
one bridge per calling fragment and landing-pad label. The bridge takes
the caller's fragment and the landing pad's execution count and CFI state.
It has one normal successor, the original landing pad. Intel
redirects the call's handler label to the bridge and preserves its action
value. Calls to the same handler from the same fragment share the bridge.

The original worker matched 320 cases, 704 bridges, and 1,152 call
redirects. It installed the fragment order, updated CFG predecessors, and
used the x86 branch repair to jump from each bridge to its handler. The
replay supplies decoded instructions, the landing-pad map, and temporary
labels. It verifies the decoded graph before PE exception table emission.
[Bridge placement model](../reference/function_splitting.py) · [Native exception bridge audit receipt](../evidence/intel-1.0.10072.1125/split-exception-bridges.json) · [LLVM BOLT trampoline source](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/bolt/lib/Passes/SplitFunctions.cpp#L928-L991)

## Reconstruction 134 · Correcting the registered split strategy names

Executing Intel's option initializer produced `profile2` at value 0,
`cdsplit` at 1, `random2` at 2, `randomN` at 3, and `all` at 4. The DLL's
descriptions identify `profile2` as hot and cold splitting and `cdsplit`
as hot, warm, and cold splitting. The initializer and dispatcher agree
with the two phases of `cdsplit` in the upstream BOLT implementation.

The earlier cut and trial receipts called the cache-directed worker
`profile2`. The updated receipts identify it as `cdsplit` and reproduce
the previously measured code ranges and comparisons. The scheduler's
result digest includes the corrected option names.
[Registered Intel options and scheduler replay](../evidence/intel-1.0.10072.1125/split-scheduler.json) · [LLVM BOLT split strategy source](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/bolt/lib/Passes/SplitFunctions.cpp#L715-L766)

## Reconstruction 135 · Keeping exception bridges after rejecting a split

Intel considers exception bridges when a function has exception ranges
and landing-pad data, the image can move, and at least two fragments
contain blocks. The bridge step also runs on an existing split when the
proposed layout matches the input layout.

When the x86 size check rejects a split, Intel restores original block
order and inserts each new bridge immediately before its original
landing pad. Bridges for the same handler follow the order in which the
native bridge map enumerates them. Intel resets all fragment IDs to zero
and retains the redirected handler labels. After function order is
finalized, branch repair removes redundant jumps to adjacent handlers.

All 256 cases matched, including 12 merges and 11 removed jumps. The
replay runs the original bridge creation, layout merge, and branch repair
with supplied size measurements.
[Rollback layout model](../reference/function_splitting.py) · [Native exception rollback audit receipt](../evidence/intel-1.0.10072.1125/split-exception-rollback.json)

## Reconstruction 136 · Refreshing exception state after inserting blocks

The helper called after bridge insertion updates each block's owned
ordinal. It then reads the function's selector byte at `+0x2a`. Selector 1
filters invalid landing pads from outgoing exception lists and fills an
uninitialized block's incoming throwers from its last initialized normal
predecessor. Each new link updates both blocks and suppresses duplicates.
The entry block's initialization flag gates this work.

Selectors 2 and 3 propagate the signed block field at `+0xb4` into blocks
whose value is below −1. They select the last initialized predecessor,
using depth-first search with a visited set for cycles. An initialized
entry is required for propagation.

All 288 native cases matched, including 320 signed state updates,
348 inserted exception links, and 24 removed landing-pad links. The
replay supplies the function selector and the starting block state.
[Exception refresh model](../reference/function_splitting.py) · [Native exception refresh audit receipt](../evidence/intel-1.0.10072.1125/split-exception-refresh.json)

## Reconstruction 137 · Measuring exception bridges in the x86 assembler

The split decision now runs with sizes measured by Intel's x86 assembler
before and after creating exception bridges. The replay checks the byte
ranges of direct calls, bridge jumps, alignment padding, and the trap
prefixes at fragment starts. It also checks the warm section and counts
the assembler's cross-section relocation requests.

All 224 measurements and 1,664 block ranges matched. The size check kept
88 layouts and rolled back eight. Four trial layouts grew the hot region.
Across the replay, Intel requested 448 cross-section relocations, 320
of them for direct calls. The fixture supplies the decoded graph, ELF
section objects, and a relocation sink. This comparison covers the
assembler's sizing path before final PE writing.
[Native exception assembly audit receipt](../evidence/intel-1.0.10072.1125/split-exception-assembly.json)

## Reconstruction 138 · Emitting the requested x86 NOP width

For x86 NOPs with a type-8 length annotation, Intel emits the low 32 bits
of the first matching value as a byte count. A zero count emits zero
bytes. The original x86 backend selects a maximum instruction width of
1, 4, 7, 10, 11, or 15 bytes from the subtarget features and fills the
requested span with the largest available patterns. Widths above ten use
extra `0x66` prefixes. The 16-bit mode uses its own four-entry table.

All 672 cases matched, including 1,344 backend requests and 25,032
explicit padding bytes. The replay compares the actual bytes and block
label positions. It also covers the ordinary encoding path for
instructions outside the annotated NOP gate.
[NOP padding model](../reference/x86_relaxation.py) · [Native annotated padding audit receipt](../evidence/intel-1.0.10072.1125/split-nop-padding.json)

## Reconstruction 139 · Building the cache-directed splitter's inputs

The `cdsplit` preparation now runs from the original function address
tree through Intel's layout sort, x86 baseline sizing, and call indexing.
Intel allocates the three caches from empty state, starting at 64 buckets.
It grows them before an insertion would reach three-quarters occupancy
and rehashes existing entries into the larger table.

All 48 cases matched, including 628 function measurements, 2,180 block
cache rows, and 2,116 call edges. The replay exercised cache growth,
duplicate calls, missing targets, and rejected function profiles. It
supplies the original address tree, decoded instructions, symbol
associations, profile fields, and assembler services.
[Native cache-directed preparation audit receipt](../evidence/intel-1.0.10072.1125/split-profile-preparation.json)

## Reconstruction 140 · Running cut selection on the native caches

The cache-directed evaluator now uses baseline sizes, layout positions,
and call links built by Intel from the decoded functions. The trials
include real x86 fallthrough repair and branch widening. The scorer reads
both the intra-function edge profiles and the decoded call index.

All 684 trial measurements and scores matched across 180 cases. Intel
skipped 72 cuts at edges favored by the sampled flow and assigned a score
of zero to 36 layouts that grew the hot region. The selection produced
warm blocks in 48 cases. The replay covers the selected fragment labels
before the outer worker installs and checks the final layout.
[Native cache-directed selection audit receipt](../evidence/intel-1.0.10072.1125/split-profile-selection.json)

## Reconstruction 141 · Installing the cache-directed split

The per-function worker now runs with the original `cdsplit` strategy
table and native caches. It applies the complete-profile gate, evaluates
the cuts, sorts the selected blocks by fragment, and measures the installed
proposal. The original size threshold decides whether to keep it.

The layout installer compares the proposal against the layout left by
the most recent trial. When the flow gate skips the final cut, that trial
can leave a different layout in place. The replay verified 18 cases where
the worker measured a proposal again even though its order and fragment
IDs matched the original layout.

All 216 final layout measurements matched. The worker kept 57 proposals
and rolled back 45 across three size thresholds. The replay supplies
decoded x86 functions, CFG profiles, and assembler services.
[Native cache-directed installation audit receipt](../evidence/intel-1.0.10072.1125/split-profile-installation.json)

## Reconstruction 142 · Inliner call selection and traversal

The original per-function worker admitted only call or annotated tail-call
instructions with one prime operand that resolved to a plain symbol at the
callee's primary entry. It required an existing candidate, a different
caller and callee, and a known nonzero Count on the current block. The
default `inline-functions-with-sp-at-tailcall` option permits a tail-only
candidate at a tail site and propagates that restriction to an existing
caller candidate. With `inline-ignore-trampolines` enabled, it skipped
single-block, single-instruction callees classified as indirect branches.
The same option admitted the direct-jump fixtures.

The worker resumed at the clone's returned cursor immediately. With
`inline-cascade` enabled, it also pushed the reported blocks into its
queue and used their live Count words for later pops. It accumulated the
returned block's Count for the callee update, preferred a present `Count`
annotation including zero, and otherwise summed `CallProfile` row counts.
The size statistic added the candidate estimate minus the call estimate.

All 2,033 fixture cases matched, including 2,384 block pops, 2,768
instruction visits, and 312 accepted calls. The replay supplied the
candidate table, annotation and size results, and clone edits and cursor.
[Call selection model](../reference/inline_traversal.py) · [Native traversal audit receipt](../evidence/intel-1.0.10072.1125/inline-traversal.json)

## Reconstruction 143 · Inliner candidate size and stack use

The original candidate worker checked six function fields, then scanned
owned blocks for instructions that restrict the candidate to tail sites.
An annotated tail instruction bypassed that restriction scan for its
slot. The default `inline-non-leaf-functions` setting restricted ordinary
calls. Enabling it still left the tested x86 direct call tail-only because
its descriptor accesses RSP. Explicit RSP and subregister accesses also
restricted a candidate. The worker exempted recognized push and pop opcodes.

Intel sized non-pseudo instructions with its x86 encoder or the decoded
length annotation. For a function with one owned block, it deducted a
regular return at the last non-pseudo slot. A tail-marked return and a
return in a multiblock function retained their size. The same encoder
measured Intel's representative direct call at five bytes.

The replay matched all 386 summaries, including 48 structural rejections,
156 tail-only candidates, and 594 native encoder visits. It supplied the
decoded blocks, function state, assembler context, and temporary symbol.
[Candidate model](../reference/inline_traversal.py) · [Native candidate audit receipt](../evidence/intel-1.0.10072.1125/inline-candidates.json)

## Reconstruction 144 · Native cloning of a single-block callee

The original clone worker erased the caller's transfer, copied the
callee's instructions into its place, and returned the slot at the caller
suffix. It skipped copied pseudo-instructions and removed ordinary
returns when inlining at a normal call. At an annotated tail site, it
kept the callee's return. The native instruction vector grew when needed
and preserved the caller's suffix, including existing pseudo-instructions.

The replay matched all 320 graphs, including 512 copied instructions,
192 removed returns, and 80 vector growth cases. It also checked copied
operands and source locations, the callee and block registrations, the
new ordinal, and the caller's effective Count. The fixtures supply
decoded instruction and function objects plus runtime allocation services.
[Native single-block clone audit receipt](../evidence/intel-1.0.10072.1125/inline-clone-worker.json)

## Reconstruction 145 · Multiblock clone graph and profile

The original clone worker installed a conditional callee in the caller,
created owned blocks for its two reachable arms, remapped the copied
branch to its new label, and skipped a detached non-entry block. It used
an existing sole successor when the call ended its block and split the
caller when instructions followed the call. In the latter case the new
continuation kept the caller's old outgoing edge and its profile words.
Both forms returned the first instruction of the continuation.

The worker copied original edge profiles when both functions had the
full-profile quality value and known entry counts. With a fully profiled
caller it scaled copied Count and Miss words by the call block Count
divided by the callee entry Count, using zero for an unknown or zero
denominator. Unknown edge words remained unknown. The inlined entry
block kept the call block Count after scaling.

All 144 graphs matched, including 468 final edges, 324 allocated blocks,
144 remapped branches, and 72 reused or newly split continuations. The
replay exercised the original block allocator, CFG edits, expression
retargeting, and profile scaling with supplied temporary labels.
[Native multiblock clone audit receipt](../evidence/intel-1.0.10072.1125/inline-multiblock.json)

## Reconstruction 146 · Original inliner with live clones and annotations

The per-function worker ran with its original call-size estimator,
annotation name lookup, clone constructor, heap, and candidate refresh.
Each candidate started with the summary produced by the original DLL.
After visiting the caller, the worker recomputed its size and tail-only
status from the modified instructions. A present zero Count took
precedence over a nonzero CallProfile. When Count was absent, the worker
summed the CallProfile entries it resolved through the annotation table.

All 448 cases matched, including 784 clone operations and 5,844
instruction visits. A tied block layout could change the clone sequence
from 4, 15, 22 to 22, 4, 15 on these fixtures. The replay checked the
whole caller, each callee's remaining Count, the refreshed candidate, and
the four inliner statistics. It used single-block callees and fixture
symbol, annotation, and candidate tables.
[Native inliner pipeline audit receipt](../evidence/intel-1.0.10072.1125/inline-pipeline.json)

## Reconstruction 147 · Inliner function scheduling

The inliner uses the same call-graph postorder routine as the register
summary pass. Its default path reverses the resulting queue. On the
chain 0 to 1 to 2, the default visited 0, 1, 2. Setting
`use-top-down-order` kept the postorder and visited 2, 1, 0. The worker
applied the function eligibility byte after building the order, so a
skipped function could still connect two nodes in the traversal.

All 824 schedules matched, with 2,644 worker visits and 528 skipped
functions. The replay covered cycles, duplicate edges, 32-node graphs,
and the count of functions whose worker reported an edit. It supplied
the decoded call graph and the per-function worker return values.
[Native inliner scheduling audit receipt](../evidence/intel-1.0.10072.1125/inline-schedule.json)

## Reconstruction 148 · Native NOP removal and early CFG normalization

The native workers first erased x86 NOP instruction slots and then
forwarded the empty blocks through their successors. The normalizer
preserved the incoming edge's Count and Miss words during each forward.
It kept the entry, blocks with retained instructions, and the empty
blocks with the tested protection byte. It then compacted the owned and
physical layout vectors, updated ordinals, and retained removed objects
in the function's retired block vector.

All 216 graphs matched the offline model, including 200 forwarded
blocks, 108 detached blocks, and 1,128 surviving layout slots. The
replay varied NOP count, MOV placement, protected blocks, and whether
the NOP worker ran. It used linear CFGs and checked reciprocal edges
and their profile words after repair.
[Native early CFG audit receipt](../evidence/intel-1.0.10072.1125/early-cfg.json)

## Reconstruction 149 · Early CFG changes reach inliner traversal

NOP removal, CFG normalization, and inlining now ran on the same native
function objects. A five-block fixture used starting layout
`[0, 1, 4, 2, 3]` and block counts `[19, 19, 38, 38, 38]`. The two
inputs differed by the MOV in the padding block. The original workers
produced these layouts and clone sequences.

| Padding | Layout after normalization | Call sites cloned in order |
| --- | --- | --- |
| NOP | `[0, 4, 2, 3]` | `22, 4, 15` |
| MOV | `[0, 1, 4, 2, 3]` | `15, 4, 22` |

The surviving counts were equal between the two runs. Removing the
padding block changed the heap's starting slots and therefore its tie
order. The constructed fixture reproduces the checkpoint 380 sequences
on Intel build 1.0.10072.1125. Exact checkpoint 380 verification
requires its archived input graph and DLL.

All 384 cases matched, with 1,024 clone operations and 2,384 heap pops.
The replay varied layout, block counts, padding length, protection,
and the NOP and cascade settings. It checked the forwarded edge
profiles, native call sequence, rewritten function, and callee counts.
[Combined CFG and inliner audit receipt](../evidence/intel-1.0.10072.1125/inline-early-cfg.json)

## Reconstruction 150 · Nested tail transfers and copied annotations

During cloning at a normal call, Intel converted supported nested tail
jumps to calls. The original table mapped `JMP_4` to `CALL64pcrel32`,
`JMP32r` to `CALL64r`, and `JMP32m` to `CALL64m`. At an outer tail
site the worker kept the copied transfer. It preserved the original
operands through each tested opcode substitution.

The default clone path retained annotation tag 4 and the named
`NeedOriginalAddress` and `InlineStack` records. The conversion to
a normal call removed tag 4. The tested Count, other named records,
and unsupported tags were stripped from the copy while the callee's
instruction records stayed intact.

All 170 cases matched, including 60 tail-to-call conversions and
382 removed annotations.
[Native nested tail clone audit receipt](../evidence/intel-1.0.10072.1125/inline-tail-clone.json)

## Reconstruction 151 · Function order and cascading inlining

The native scheduler and workers ran together on a three-function
chain. A middle function with a call to the leaf started as tail-only.
In the default caller-first schedule, the outer normal call was
skipped. The middle function then inlined the leaf and refreshed its
candidate. In the callee-first schedule, that refresh happened before
the outer call, so the worker could clone the middle function there.

An outer tail site allowed the default schedule to clone the middle
function even while it was tail-only. Cascade mode revisited the
cloned block and inlined the copied call to the leaf. The original
middle function's later visit used the block Count remaining after the
outer clone's profile charge.

All 128 cases matched, including 384 function visits, 148 cloned
calls, and eight nested clones in the outer function. The replay
supplied a call graph and used the original size estimates, profile
updates, candidate refresh, and scheduling.
[Interprocedural inliner audit receipt](../evidence/intel-1.0.10072.1125/inline-interprocedural.json)

## Reconstruction 152 · Building the inliner's call graph

The original graph builder discovered functions from the address tree
and appended a callee when its first resolved call appeared. It scanned
the physical layout for calls and used owned instructions for the
function's byte size. Direct calls supplied a symbol and the block
Count. An indirect call could instead supply targets and counts from
`CallProfile`. Repeated calls accumulated in one arc and kept the
first adjacency position.

The inliner selects all fragments, permits self arcs, and uses unit
weights for eligible targets, including zero or unknown Counts. The
weighted control used known Counts and assigned one to unknown
Counts. Both paths accumulated call offsets using the native x86
instruction sizes.

All 144 graphs matched, including 432 nodes and 324 arcs. The replay
compared node discovery order, both adjacency lists, sizes, weights,
and weighted offsets.
[Native inliner call graph audit receipt](../evidence/intel-1.0.10072.1125/inline-call-graph.json)

## Reconstruction 153 · Original inliner pass entry and cleanup

The Intel pass entry ran with decoded functions and their address
tree. It initialized the encoder-based call estimates, built its
own call graph and candidate map, scheduled the functions, and
refreshed candidates after cloning. The replay captured the native
summary stream and verified that pass allocations were released
apart from storage owned by the rewritten instruction vectors.

All 128 runs matched, including 256 call arcs, 384 function visits,
148 clone operations, and 24,772 summary bytes. Results agreed on
each surviving instruction, candidate, profile count, and statistic.
The cases varied the caller's transfer kind, Count, cascade, tail
admission, and traversal order on a three-function chain.
[Original inliner pass audit receipt](../evidence/intel-1.0.10072.1125/inline-pass.json)

## Reconstruction 154 · Cloning a callee with an entry backedge

When a callee edge returned to its entry and the call followed a
caller instruction, the original worker split the caller at the
call. The prefix kept its own block and flowed into the new entry
clone. The copied loop branch and its CFG edge targeted that clone.
When the call also had a suffix, Intel split again to create a
separate continuation. The returning arm reached the continuation and
the looping arm kept its backedge.

All 144 graphs matched, including 468 new blocks, 684 final edges,
and 36 separate continuation splits. The replay checked the returned
cursor, remapped branch operands, registered blocks, and profile words.
[Native entry-backedge clone audit receipt](../evidence/intel-1.0.10072.1125/inline-entry-backedge.json)

## Reconstruction 155 · Additional callee entries and terminal traps

A populated additional-entry map caused the original candidate worker
to reject the function. The lower-level clone worker still recognized
a mapped entry block when invoked directly with that function, and
copied it even with an empty predecessor list. With an ordinary call
and a continuation, a copied exit without successors could gain an
edge to the continuation. A last instruction of `INT3` suppressed that
edge.

All 256 graphs matched, including 256 candidate rejections and 64
continuation edges from an additional entry. The replay varied the
callee backedge, profile quality, call and continuation forms, and
the last instruction in the additional entry.
[Native additional-entry audit receipt](../evidence/intel-1.0.10072.1125/inline-secondary-entry.json)

## Reconstruction 156 · Prefetch policy and block selection

The optional `AngelFireRemovePrefetch` pass uses the original serial
scheduler. It visits functions in source-address order, owned blocks in
vector order, and instructions from the end of each block. The same
cursor spans every function. Reversing the function counts leaves the
policy order unchanged, as recorded in checkpoint 378.

An empty policy list deletes every matching hint in selected blocks
without advancing the cursor. In a populated list, exact `true` deletes
the hint and exact `false` writes a sign-extended 32-bit displacement.
The operand kind stays intact. Other strings consume an entry and leave
the instruction intact. Exhaustion stops further edits and increments.
A nonempty `remove-prefetch-bbs` set restricts consumption and edits to
addresses present in the set. The statistic counts edited blocks once.

All 320 pass calls matched, including 2,048 hint visits and 212 edited
blocks. The native classifier accepted eight of 19,817 decoded opcodes.
Intel encoded 1,268 retained or retargeted cache hints with the expected
displacements. The replay supplies CRT decimal parsing and hex formatting,
with the diagnostic `fault-bbs` list empty. The pass gate starts disabled.
[Native prefetch audit receipt](../evidence/intel-1.0.10072.1125/prefetch.json)

## Reconstruction 157 · Non-temporal store admission

The optional non-temporal store pass admits a one-block loop at or above
`ntstore-ec-threshold`, initialized to 100,000. The comparison is unsigned,
so the all-ones count also passes that gate. The loop may contain the
accepted compare, test, add, subtract, and branch forms. It must contain
at least two instructions from the eight `VMOVDQU` opcodes in the move
classifier, which includes loads and register copies. Other opcodes can
reject the loop.

Intel copies the original instructions into a fallback block before
editing the source block. The original worker converts `VMOVDQUmr`
and `VMOVDQUYmr` to their non-temporal forms. The conversion helper
also recognizes `MOVDQUmr`, which the tested loop gate rejects.
The worker takes operand zero from the last classified move as its
selector register. A trailing load or copy can supply a vector register.

All 336 loop cases matched, with 60 admissions and 80 opcode rewrites.
Ten accepted cases copied the loop without changing an opcode. The
audit checked the classifiers and converter across all 19,817 decoded
opcodes. It supplies the empty clone block and stops before edge wiring
and selector emission.
[Non-temporal store audit receipt](../evidence/intel-1.0.10072.1125/ntstore.json)

## Reconstruction 158 · Non-temporal loop guard and fallback

The original loop worker inserts the fallback after the loop, copies
its instructions, and wires its self-edge and exit. It assigns ten
percent of the recorded loop and backedge counts to the fallback. It
splits the preheader edge 90/10 and clears the misses on the new or
rescaled edges. The original loop keeps its block and outgoing counts.

The emitted preheader uses `TEST reg, 31`. After branch repair, the
tested layout falls through to the non-temporal loop on zero and jumps
to the fallback otherwise. The encoder used `RAX` when the selected
operand was `XMM0` and `RCX` when it was `YMM1`. The original stores
keep their bases and displacements. In the two-base fixture, a
32-byte-aligned `RCX` passes the guard and leaves the 256-bit store at
`[RCX - 16]` misaligned.

The 70 CFG replays include native fallback allocation, adoption, and
branch repair. The encoder and fixup worker matched 100 non-temporal
stores and 280 branches. Another 140 runs executed the emitted guard
to the selected block. The fixtures supply the decoded loops and layout
offsets. Loop discovery and Windows image emission remain open.
[Non-temporal loop audit receipt](../evidence/intel-1.0.10072.1125/ntstore-loop.json)

## Reconstruction 159 · Cascading through cloned branches

The original inliner ran from pass entry through cleanup on a caller,
a three-block callee with a nested call, and a leaf. With caller-first
scheduling, a tail call could copy the callee and enqueue both cloned
arms. With cascade enabled, the worker inlined the call in the copied
arm using that arm's scaled block count. The copied call had lost its
original `CallProfile` annotation. The original arm retained the
annotation until its own inline decision.

Callee-first scheduling could remove the nested call before cloning
the body. This made the body eligible for an ordinary call, which
received a separate continuation and an incoming edge from each cloned
return arm. A copied arm whose samples rounded to zero retained its
call even with cascade enabled.

The 192 complete pass runs matched the model's graphs, candidate
summaries, profile changes, and diagnostic output. They produced 270
clones, including six inline calls inside copied arms and 32 separate
continuations.
[Multiblock inliner audit receipt](../evidence/intel-1.0.10072.1125/inline-pass-multiblock.json)

## Reconstruction 160 · Vector loop-pair selection

Both late vector passes require two leaf loops and start with a 30,000
sample threshold. De-vectorization allows up to 40 parent blocks by
default and requires each child to contain one block. On the tested
path it selects a vector block with zero samples and pairs it with a
sampled sibling. Re-vectorization allows up to 11 parent blocks and
100 instructions in its selected vector block. It requires exactly one
vector candidate and checks that its count reaches the threshold and
equals or exceeds the first other block's count.

Both passes normally look for arithmetic in the same opcode family
across the pair. Intel classified `VADDPSYrr` and `VADDSSrr` in the same
family. Scalar `SS` and `SD` forms fail the vector instruction check.
The re-vectorization filter separately excludes `VPXORYrr`.

Both scans compare each full 64-bit count against a 32-bit running
value and truncate the new value after a larger count. One replay
admitted a re-vectorization pair when `2^32` preceded `30,000` in
the parent block vector. Reversing those counts failed the threshold.

All 3,963 cases matched, including 13 de-vectorization pairs, 81
re-vectorization pairs, and one overlong vector block. The replay runs
the original opcode classifiers and stops before dominance analysis
and lowering.
[Vector loop-pair audit receipt](../evidence/intel-1.0.10072.1125/vector-pairs.json)

## Reconstruction 161 · Vector width maps and stride emission

Intel's re-vectorization helper searches two sorted opcode maps. The
first maps 324 forms from 256 to 512 bits. The second maps 377 forms
from 128 to 256 bits. The replay matched the result of the lookup or
early check for each of the 19,817 source opcodes. The receipt records
every mapping by mnemonic.

The lane-insertion path returned `VINSERTI128` followed by
`VINSERTI32x8` for a 128-bit register and only `VINSERTI32x8` for a
256-bit register. The selector is one in both instructions, copying
the lower half into the upper half. All nine generated instructions
encoded with the expected register aliases and lane selectors.

The stride recipe doubles the immediate in `ADD64ri8` in place and
keeps the same opcode. For 128 of its 256 signed-byte inputs, the
doubled value falls outside the encoding. The original encoder
emitted `-128` when the requested doubled value was `128`. This
comparison covers the helper and encoder directly. Caller-side stride
limits and the rest of the widening recipes remain under review.
[Vector width and stride audit receipt](../evidence/intel-1.0.10072.1125/vector-widening.json)

## Reconstruction 162 · Widening memory and shuffles

The original helper doubles an immediate memory displacement after
sign-extending its low 32 bits. For instructions with an explicit
register definition, it emits one wide operation when the stride
equals the original destination width, or when the low 32 bits of
stride times index scale equal that width. A store with no explicit
register definition only checks for a nonzero stride. A symbolic
displacement retains its expression and bypasses the stride check.

When a nonzero stride fails both width checks, Intel looks up the
widened opcode in a 309-entry table. For the tested 256-bit inputs
with a match, it emits the original-width operation at the doubled
offset, then a 256-bit EVEX operation into YMM16 at that offset plus
stride. It inserts YMM16 into the upper half of the wide destination.
Zero stride and an absent split opcode can return an empty result
after mutating the helper's input.

Both tested 128-bit lane shuffles widen to `VSHUFI32X4Zrri`. Intel
changes selector `1` to `0x88` for `VINSERTI128rr` and `0x31` to
`0xdd` for `VPERM2I128rr`. Only those two selectors changed across
all 512 shuffle cases. Both 32-bit compare forms with a signed-byte
immediate double it and keep their opcode. The encoder truncates
these results to one byte and wide memory displacements to four
bytes when they exceed the respective signed ranges.

The replay matched 1,638 inputs and disassembled 1,857 emitted
instructions. This also corrected the encoder fixture to load Intel's
SIB scale table, which restores encoded index scales 2, 4, and 8.
The direct helper comparisons cover decoded operands and bytes.
The next checkpoint checks the block worker that supplies its strides.
[Widening recipe audit receipt](../evidence/intel-1.0.10072.1125/vector-recipes.json) · [Corrected encoder receipt](../evidence/intel-1.0.10072.1125/x86-emission.json)

## Reconstruction 163 · Stride discovery and block replacement

The native block worker scans the entire instruction vector before
replacing anything. For recognized ADD and SUB forms it records the
first immediate against the first explicitly defined register.
SUB negates the immediate. The last value for the same register ID
overwrites earlier values. This scan can treat a memory source's
index scale as the first immediate, as it did with `ADD64rm`.

For an instruction with a memory operand, the worker scans register
operands in order and passes the first matching stride to the widening
helper. The tested base register took precedence over the index even
when its recorded value was zero. An EAX update did not supply a stride
for an RAX-based address.

The worker works on a temporary copy of each instruction and installs
each successful replacement immediately. If the helper later returns
an empty vector, the worker leaves that instruction and the suffix in
place and returns failure. In 92 of the 570 cases, a failed run kept
an already rewritten prefix. The native map also grew from 64 to
128 slots on the mixed-width register fixture.

The block worker returned success for a fixture with a source
`ADD64ri8` stride of 64 and a `CMP32mi8` bound of 64. Both doubled
immediates encoded as `-128`. It also accepted a memory displacement
of `0x40000000` that widened and encoded as `-0x80000000`. These
block-level replays establish the behavior of the immediate caller.
[Block re-vectorization audit receipt](../evidence/intel-1.0.10072.1125/revector-block.json)

## Reconstruction 164 · Loop admission and the common dominator

The original loop worker looks for a common dominator of the vector
and scalar candidates and rejects either candidate as that dominator.
It walks up the deeper node until it finds a shared parent. Before
rewriting, it requires a vector instruction that passes the store or
push predicate. A vector load, vector arithmetic, or a scalar store
alone failed that gate. A vector store passed in either position
relative to the vector arithmetic.

After rewriting the vector block, the worker invokes its register-copy
cleanup and processes the common dominator. Zero or one compare or
test can reach the next stage. The tested 32-bit signed-byte compares
double their immediates, and `TEST64ri32` retains its operands. A
second compare or test stops the loop worker after the earlier edits.
When the vector block itself failed, the caller requested a block
dump and returned with the rewritten prefix still present.

All 480 loop cases matched, including 72 that reached the next
stage, 72 diagnostic calls, and 36 failures in the common dominator.
One admitted loop reached the next stage with its ADD, vector-loop
CMP, and dominator CMP doubled from 64 to 128. All three encoded as
`-128`. The fixture supplies the dominator tree and captures the
diagnostic call. The replay stops before the later loop edits.
[Loop re-vectorization admission receipt](../evidence/intel-1.0.10072.1125/revector-admission.json)

## Reconstruction 165 · Scalar sibling and preheader adjustments

The next re-vectorization stage scans the other blocks in the loop
and may append its preheader. The native preheader check allows
repeated edges from the same external predecessor when that block has
one successor. It rejects two distinct external predecessors and a
candidate with zero or multiple successors. The replay checked these
seven graph cases against the original helper.

The stage changes AND masks such as `31` to `63` and `-8` to `-16`.
It doubles positive ADD immediates divisible by 32 for register
destinations outside the stack pointer's alias set. The compare and
test rule changes exactly `32` to `64`. It skips the x86 memory
operand fields, including displacements with the same value.

The original helper selected longer encodings for the tested 32-
and 64-bit ADD forms whose new values exceeded the signed byte.
`ADD16ri8` kept its opcode, and a doubled 64 encoded as `-128`.
The integrated loop replay also gave a direct comparison of the
two paths. A source `ADD64ri8` with immediate 64 became an encoded
`-128` in the vector block and `128` in the scalar sibling.

Across 67 distinct instruction inputs, the replay compared 217
sibling edits and 62 preheader edits. It disassembled all 31 distinct
changed instructions plus the two integrated ADDs.
[Scalar path adjustment receipt](../evidence/intel-1.0.10072.1125/revector-scalar-path.json)

## Reconstruction 166 · Upper lanes and the completed loop worker

The final stage gathers registers read by the widened block, including
aliases and implicit reads. It keeps only registers present in every
instruction's live-in mask, then retains XMM0 through XMM15 and YMM0
through YMM15. The two native register-class masks matched all 388
register IDs.

Intel collects definitions up the dominator chain, scanning backwards
within each block and stopping before its first instruction. After
finding a definition, it removes that register's aliases from the
remaining search. It then looks for the closest dominator containing
a call or an overlapping definition before its final instruction.
It places the lane instructions after the last nonbranch instruction
found in its backward scan. The tested jumps follow the inserted
sequence.

The 56 cases matched 30 selected definitions and 42 emitted lane
instructions. The integrated replay ran the native loop worker
through selection, widening, sibling edits, lane insertion, and its
successful return. The worker incremented its processed-loop count.
This replay supplies the dominator tree and per-instruction liveness.
[Upper-lane initialization receipt](../evidence/intel-1.0.10072.1125/revector-lanes.json)

## Reconstruction 167 · Inverse mask and vector conversions

The copy cleanup recognizes six opcodes among the original 19,817.
They are the 128-, 256-, and 512-bit forms of `VPMOVD2M` and
`VPMOVM2D`. A candidate inverse must use the same two register IDs
in reverse order. Intel records the latest matching inverse. A
following instruction clears that choice when its operand set
contains the initial destination or an alias covering it. The set
includes register definitions.

An instruction between the conversions can reference the initial
destination and still allow the later inverse to be selected. A
reference after that inverse cleared the selection in the tested
cases. For a YMM destination, a later ZMM operand covered the
destination, while its XMM alias did not.

After removing a pair, Intel advances the index in the shortened
instruction vector. An immediately following second pair survived
that scan. The original cleanup matched 288 blocks with terminal
branches and removed 408 conversion instructions.
[Inverse conversion audit receipt](../evidence/intel-1.0.10072.1125/revector-mask-pairs.json)

## Reconstruction 168 · Complete serial re-vectorization pass

The original `AngelFireReVectorizer` pass visited functions in
source address order on its default serial path. In each function
it clears the list of completed loops, visits each root before its
children, and records a loop only after a successful rewrite.
Repeated roots can still trigger visits to children. Previously
completed loops skip their own rewrite attempt, and rejected loops
are tried again.

Across 72 pass runs, the scheduler visited 156 functions and called
the native loop worker 732 times. The reference matched 84 successful
loop and function edits, the resulting instructions, both counters,
and the diagnostic summaries. Runs with preloaded counters added to
those totals. The replay supplies the discovered loop tree, dominance,
and instruction liveness, and runs the native scheduling, mutations,
and accounting.
[Serial re-vectorization pass receipt](../evidence/intel-1.0.10072.1125/revector-pass.json)

## Reconstruction 169 · De-vectorization candidate collection

The original function worker clears its loop and dominator vectors,
then scans the function's owned-block order. It queries loop membership
for blocks with instructions. A successful loop is added once, and
another block in a rejected loop can trigger a new attempt.

Intel records one common dominator for each selected loop, in that
same order. Multiple loops can record the same block. The worker also
accepts a candidate block as the common dominator when it dominates
the other candidate.

Across 108 function fixtures, the worker made 378 selection attempts
and collected 198 loops with their dominators. Eighteen fixtures
produced no candidates. The replay supplies loop membership and the
dominator tree, then stops at the gate for the later analysis and
lowering.
[De-vectorization candidate receipt](../evidence/intel-1.0.10072.1125/devector-candidates.json)

## Reconstruction 170 · One-sided conditional branch gate

After candidate collection, the de-vectorization worker checks for
a conditional branch whose block meets `de-vector-bb-ec-threshold`.
The default is 10,000 samples, inclusive. This gate reads the Count
word on each of the first two successor edges and accepts exactly one
nonzero value. The all-ones unknown count passes the block threshold
and counts as nonzero on an edge. Miss counts have no effect here.

The native descriptor check recognized 18 of the 19,817 opcodes.
The gate matched all 5,832 cases, including 1,296 admissions.
The function uses the same gate before zero-definition motion and
before considering a dominator branch with a zero-count successor.
[Branch gate audit receipt](../evidence/intel-1.0.10072.1125/devector-branch-gate.json)

## Reconstruction 171 · Moving zero definitions onto both paths

The original worker recognizes two zero-immediate MOV forms and
19 XOR forms with equal inputs. It scans later explicit register
operands for aliases of the register returned by the classifier.
That classifier records the MOV destination and the common XOR
source. A constructed `VXORPSYrr` into YMM0 with both inputs in
YMM2 moved even with a later YMM0 read. A later XMM2 operand kept
the zero definition in place.

For blocks that pass the branch gate, Intel removes the selected
instructions from the source, prepends them one at a time to the
counted successor, and places a copy in a new zero-count block on
the other edge. The repeated prepends reverse their order on the
counted path. The new block retains source order and jumps to the
old successor. Intel repairs the branches and reciprocal edges.

The replay matched 390 CFG cases, including 60 new blocks and 72
moved definitions, and checked 470 emitted branch fixups. The
opcode classifier matched all 39,634 calls across both operand
variants. The replay uses decoded blocks and supplied layout offsets.
[Zero-definition motion receipt](../evidence/intel-1.0.10072.1125/devector-zero-motion.json)

## Reconstruction 172 · Cutting cold dominator edges

Intel scans each recorded common dominator after moving the zero
definitions. It removes the first edge whose destination block has
Count zero when the source passes the one-sided branch gate. The
destination's Count is a separate check from the edge's Count. Six
fixtures removed a nonzero-count edge to a zero-count destination.
A newly inserted zero-definition block can also satisfy the
destination check.

After any removal, the worker increments its function counter once,
repairs branches, and marks reachable blocks. It walks successors
from function entries and protected blocks. It moves unmarked blocks
to the retired list and compacts the owned and layout arrays. The
replay checks the surviving Count and Miss values, both directions
of each edge, and the native encoded sizes reported for retired code.

Across 160 function fixtures, Intel selected 80 loop pairs, moved 28
definitions, cut 48 edges, and retired 97 blocks totaling 546 encoded
bytes. The check matched 809 final branch fixups. It supplies loop
membership and dominators, defers the abstract-analysis constructors,
and stops before block merging on the changed path.
[Dominator edge pruning receipt](../evidence/intel-1.0.10072.1125/devector-pruning.json)

## Reconstruction 173 · Merging linear blocks

After pruning, Intel scans the owned-block order. It selects a block
with one predecessor and one successor whose predecessor has only
that outgoing edge. The two blocks must have equal exception states
at offset `+0xb4`. The fragment ID is stored at `+0xbc`. The replay
verified merges across fragment boundaries when the states matched.

Intel appends the selected block's decoded instructions to its
predecessor and forwards the edge using the predecessor's original
Count and Miss. It marks reachability again, retires the unreachable
blocks, and restarts the scan. A protected block can stay live
after its instructions are copied. At this stage, some explicit
jumps still name retired blocks.

The replay matched 584 merges and 488 block retirements across
512 CFG fixtures, including 136 cross-fragment merges. Four additional
function runs started at original candidate collection and produced
two merges. The check stops at Intel's call to the next cleanup worker.
[Linear block merging receipt](../evidence/intel-1.0.10072.1125/devector-merging.json)

## Reconstruction 174 · Removing dead instructions after merging

The next worker scans owned blocks at or above the same 10,000-sample
threshold. It checks pairs of zero definitions for the same recorded
register. An intervening explicit register alias blocks removal
unless the scan first finds a definition that overwrites that
register or an alias. Intel selects the earlier instruction when
it has a MOV mnemonic and the later instruction for the XOR forms.

The worker also selects a compare or test immediately followed by
an instruction that defines EFLAGS, and a nonterminal branch whose
label is absent from the successor list. It sorts removal indices
in descending order and scans the block again after removing them.
Repeated indices survive the sort. Three identical zero MOVs
produced removal indices `1, 0, 0` and all three were erased in
that fixture.

Across 800 block fixtures, the replay matched 396 removals and all
diagnostic rows. Three runs through the preceding merge preserved a
jump to a retired label at 9,999 samples and removed it at 10,000
and at the all-ones unknown count. The replay stops before fresh
loop discovery and analysis.
[Dead instruction cleanup receipt](../evidence/intel-1.0.10072.1125/devector-cleanup.json)

## Reconstruction 175 · Removing spills before a subtract

In a selected loop block with nonzero Count, Intel looks for a load
immediately followed by a store of its destination register. It
looks ahead to the first `SUB32rm` or `SUB64rm` with the same
immediate displacement as the store. The matching code compares
the displacement and accepts different base and index registers.

Intel unions the live-in masks from immediately after the store
through the subtract, inclusive. It selects the first available
register of the store's width in register-ID order, excluding
EFLAGS. It retargets the load, erases the store, rewrites the
subtract with a register operand, and calls both liveness refresh
methods. If the candidate list is empty, it advances to the next
loop and skips remaining blocks in the current one.

Across 1,100 block fixtures, the replay matched 224 spill removals
and checked 448 emitted instructions. All 59,451 opcode classifier
calls matched. With empty supplied masks in the 32-bit cases, the
direction-flag register ID was first and both instructions encoded
EAX. The replay supplies the selected loops, cached live-in masks,
and liveness refresh callbacks.
[Spill removal receipt](../evidence/intel-1.0.10072.1125/devector-spills.json)

## Reconstruction 176 · Optional reload and spill hoisting

The `de-vector-do-hoist` option defaults to off. When enabled, Intel
collects outside predecessor occurrences across the selected loops.
Both the predecessor and the loop block must have nonzero Count.
It proceeds only with one occurrence. Two edges from the same
outside predecessor can therefore prevent the hoist.

Intel moves adjacent load and store pairs when the store uses the
register loaded by the first instruction. It inserts each pair
before the first branch in the predecessor, or at index zero when
there is no branch. The load stays before its store. Later pairs
go before earlier pairs at the fixed insertion index. The source
cursor advances after deleting a pair, which can skip another pair
that immediately followed it.

The replay checked 840 functions, including 420 with the option
enabled. It matched 160 accepted predecessor lists and 248 moved
pairs. The check used supplied loop membership and verified the
instruction vectors, block counts, and successor profiles.
[Optional hoist receipt](../evidence/intel-1.0.10072.1125/devector-hoist.json)

## Reconstruction 177 · Complete de-vectorization function replay

The original function worker ran from candidate collection to its
return. After pruning and cleanup, it clears the old loop list,
requests loop discovery, and refreshes register liveness. It scans
owned blocks with instructions and collects each fresh loop once
when a recorded dominator belongs to that loop. A surviving
dominator without fresh loop membership leaves the new list empty
even when other blocks belong to a loop.

Across 192 function runs, 128 selected an initial loop pair and 64
cut an edge. The changed functions retired 160 blocks. The refreshed
membership fixtures produced 32 selected loops, 16 spill removals,
and 24 hoisted pairs. The replay checked the final CFGs, counter,
diagnostics, and 11,816 bytes emitted with supplied layout offsets.

The replay supplies the initial and refreshed loop-analysis results
and the register liveness masks. Intel's own function worker runs
the mutations, scheduling, and return path on those inputs.
[Complete de-vectorization function receipt](../evidence/intel-1.0.10072.1125/devector-function.json)

## Reconstruction 178 · Original serial de-vectorization pass

The pass calls the shared function scheduler and visits functions
in source-address order in the serial path. Its callback skips a
function with a nonzero byte at `+0xf9`. The remaining calls run the
original function worker, reusing the pass's loop and dominator list
storage. The summary reports the counter at `+0x10` as an unsigned
32-bit value, including its initial value and wraparound.

Across 84 pass runs, the scheduler visited 156 functions, skipped
36, and ran the original worker 120 times. Sixty workers changed
their CFG. The replay matched the final graphs and exact summary
text. It supplies loop and liveness analysis inputs and uses the
serial scheduling path.
[Serial de-vectorization pass receipt](../evidence/intel-1.0.10072.1125/devector-pass.json)

## Reconstruction 179 · Native dominators and natural loops

Intel starts from the first block in the function layout, builds
the dominator tree, and discovers natural loops from the CFG.
The replay matched the immediate dominators, the nested loop
order, and the map from each block to its innermost loop. It
covered functions with sibling loops, three nesting levels,
multiple backedges and exits, and unreachable and irreducible
cycles.

The profile fields hold the sum of backedge Counts, the header
Count minus that sum, and the sum of exit Counts. Intel calculates
them with unsigned 64-bit arithmetic when the function Count is
known and its binary32 profile quality equals 1.0. Otherwise it
fills all three with the all-ones sentinel. Raw unknown edge Counts
participate in the arithmetic when the function passes that gate.

The reference matched 832 native discoveries, including 416
refreshes that replaced the loop analysis and reused the existing
dominator tree. The replay starts with the decoded CFG and profile
words. Intel builds both analysis structures in the first call.
[Native loop analysis receipt](../evidence/intel-1.0.10072.1125/loop-analysis.json)

## Reconstruction 180 · De-vectorization with native loop discovery

The original de-vectorization worker now builds its dominators and
first loop analysis from each supplied CFG. After pruning, the
worker rebuilds loop membership on the surviving graph and reuses
the existing dominator tree. The loop structures and counters matched
the reference before and after the edits.

Across 128 function replays, Intel selected 96 initial loop pairs
and performed 32 rediscoveries after changing the CFG. It retired
80 blocks, removed 16 spills, and admitted 16 hoists. These runs
matched the final graphs, register selection, counter, and logs
from the earlier replay with supplied loop maps. The instruction
liveness masks and abstract-analysis inputs are still fixtures.
[De-vectorization with native loop analysis receipt](../evidence/intel-1.0.10072.1125/devector-native-loops.json)

## Reconstruction 181 · Register liveness refinement

After the liveness solver runs, Intel refines the stored masks at
block exits and before each instruction. It clears a marked member
of its full-width GPR class when none of that register's subregisters
are marked. It then expands the aliases of the surviving registers.
The class excludes RSP. An isolated RAX mark disappears, an EAX mark
restores the RAX alias group, and an XMM0 mark expands to XMM0, YMM0,
and ZMM0.

The reference matched 776 single-register cases across the two
position types and 80 whole-function replays. Sixteen of the
whole-function runs refine masks produced by Intel's solver. The
others use supplied masks to exercise the removal and expansion
rules. This replay uses decoded CFGs and emulated memory services.
[Liveness refinement receipt](../evidence/intel-1.0.10072.1125/liveness-refinement.json)

## Reconstruction 182 · Native liveness in de-vectorization

The original worker now creates register liveness from the CFG it
just pruned. The first access constructs the analysis and solves it.
The worker then solves again and refines the block and instruction
masks. Spill selection reads those stored masks. After a spill
rewrite, the worker solves and refines the same analysis again, then
its destructor removes the liveness tags and releases the analysis.

The replay matched 128 function results and checked 240 block masks
and 768 instruction masks against an independent solver. The 32
functions that pruned a path all reached spill selection. In 16
cases the original reused EAX or RAX and removed the store. An
added read after the subtract kept the register live in the other
16 cases, so the original retained the spill. The replay starts
with decoded graphs and profiles and supplies the other abstract
analyses, annotation allocation, and runtime services.
[De-vectorization with native liveness receipt](../evidence/intel-1.0.10072.1125/devector-native-liveness.json)

## Reconstruction 183 · Forward vectorizer opcode signature

The forward vectorizer's x86 admission method looks for thirteen
opcode groups in the accumulated histogram. Each group accepts two
adjacent opcode IDs. These include scalar floating-point arithmetic,
moves, a call, a conversion, and an eight-bit store. The
`VMOVAPSrr` ID can satisfy two groups. The method checks key
presence and allows extra opcodes. Its caller first checks for one
distinct callee and three call occurrences.

The native method matched 8,277 histograms covering all combinations
of the two forms, missing groups, nearby opcode IDs, and extra
entries. The adjacent x86 builder method matched 39,738 classifier
calls. It returns zero for ten opcode IDs, one for `VMOVPQI2QImr`
with an argument of exactly eight, and all ones otherwise.
`Settings::DoVect` defaults to off in this Intel build.
[Forward vectorizer signature receipt](../evidence/intel-1.0.10072.1125/vectorizer-signature.json)
[Pass settings receipt](../evidence/intel-1.0.10072.1125/pass-gates.json)

## Reconstruction 184 · Forward vectorizer candidate collection

The collector adds one entry for every self-predecessor occurrence
in owned block order. It resolves direct calls and accumulates the
opcode histogram, distinct callees, and call count across those
entries. Contributions gathered before a rejection remain available
to later entries. If two blocks split the opcode groups and three
calls, their order determines which block first completes the
signature. An empty self-loop can also inherit a completed signature.

A second scan rechecks the calls in the retained entries. Success
replaces the caller's output vector. Rejection preserves an existing
output vector. The replay matched 2,688 cases, including 296 returned
block entries and 736 signature checks. Intel's symbol resolution
and opcode check run on decoded CFGs. The upstream abstract analysis
and callee eligibility decisions are supplied.
[Forward vectorizer candidate receipt](../evidence/intel-1.0.10072.1125/vectorizer-candidates.json)

## Reconstruction 185 · Forward vectorizer callee gate

Intel rejects a callee containing a call or tail call before clearing
its shared address list. After that screening, each supplied
abstract block group must contain one block with no self predecessor.
The next scan rejects stores and loads without an instruction-pointer
base. Each exit block must contain a return.

The scan appends resolved data addresses plus their signed addends
in instruction order. Duplicate addresses remain in the list. The
callee qualifies when the list contains exactly sixteen entries
and the other gates pass. A rejection during the scan can leave
the addresses already collected in the list.

The native replay matched 220 cases, including 36 admissions,
and checked named data lookup, displacements, and vector growth.
It supplies decoded CFGs and the abstract block groups that the
earlier analysis would produce.
[Forward vectorizer callee receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee.json)

## Reconstruction 186 · Native vectorizer candidate and callee handoff

The original candidate collector now invokes the original callee
worker in both scans. In the three-call fixture, Intel rebuilds
the address list three times during screening and three more times
during recheck. Failure at the first call prevents the rest of that
block's instructions from contributing to the signature.

Across 672 combined replays, the original returned 104 block entries.
The reference matched the candidate order, histogram, and contents
of the shared address vector after each of 1,360 callee scans.
Fixtures still supply the decoded CFGs, abstract block groups, and
indexes for functions and named data.
[Native vectorizer admission receipt](../evidence/intel-1.0.10072.1125/vectorizer-native-admission.json)

## Reconstruction 187 · Native vectorizer block grouping

Intel seeds its forward walk with blocks that have no predecessors,
the first owned block, and registered alternate entries. It uses a
stack, skips successors that are already queued or finished, and
records each block when it finishes. The second walk starts seeds
in reverse finish order and follows predecessor edges to fill each
group. It appends the groups to the output vector.

In a two-block graph with a single edge from block 1 to block 0,
owned order `[0, 1]` produced one group. Order `[1, 0]` produced
two. An unreachable self-loop stayed outside the result until it
was registered as an alternate entry.

The independent reference matched 8,272 native replays and 13,348
produced groups. The cases include all three-block directed graphs,
varying edge order, alternate entry maps, and prepopulated output
vectors. The original grouping routine builds all of its indexes
from the supplied adjacency.
[Native vectorizer block-grouping receipt](../evidence/intel-1.0.10072.1125/vectorizer-abstract-groups.json)

## Reconstruction 188 · Vectorizer admission from native CFG grouping

The caller and callee workers now build their own block groups in
the same replay. The recovered rules matched all 1,500 group builds
and 1,092 callee scans across 480 inputs. The original returned
120 candidate block entries.

A reachable self-loop or a two-block cycle in the callee prevented
admission. The disconnected self-loop in the paired fixture never
entered a group and the callee qualified. The original also rejected
the two-block group formed by an incoming edge to the first owned
block. The remaining inputs to this replay are decoded CFGs, profile
words, function and data indexes, and runtime services.
[Vectorizer admission with native grouping receipt](../evidence/intel-1.0.10072.1125/vectorizer-native-groups.json)

## Reconstruction 189 · Forward vectorizer pass through loop discovery

The pass driver visits functions in source-address order and skips
those with the byte at `+0xf9` set. Before each admission attempt it
clears the temporary callee address list. When a function qualifies,
the driver replaces the context address list with the collected
addresses, records the function, and builds native dominators and
loop membership for it.

The original driver matched 300 replays covering 490 visits and
220 skips. Ninety functions qualified, producing 120 candidate
block entries and 1,440 copied address words. The replays start
with the pass frame initialized and stop at the first accepted
function's loop-analysis handoff or at the end of the scan.
[Forward vectorizer driver receipt](../evidence/intel-1.0.10072.1125/vectorizer-driver-prefix.json)

## Reconstruction 190 · Vectorizer callee register inputs

Intel collects marked abstract register operands from the alias
sets of fifteen GPRs and XMM0 through XMM15. It adds each selected
register ID once. Register values attached to an integer XOR with
equal source registers are skipped. The XMM-family aliases can
include YMM and ZMM IDs. A separate scan marks a callee when a
lifted memory instruction uses RSP or RBP as its base.

The replay matched 3,104 register cases and 48 instruction cases.
It covered inline and separately stored operands, unmarked values,
duplicate uses, and the integer XOR and vector XOR forms. The
abstract nodes are supplied. The register alias tables and the
two passes over the nodes run in the original binary.
[Vectorizer callee register receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-registers.json)

## Reconstruction 191 · Vectorizer callee outputs and address list

Intel collects eligible register definitions that have no attached
consumer counted by the use walk. The walk follows flagged forwarding
values and tracks them to terminate cycles. An unattached use or an
ignored terminal use leaves the definition eligible. A counted use
reached through forwarding prevents its selection. The output is a
set of register IDs.

The companion address collector appends the address node of each
marked memory instruction in block and instruction order, including
duplicate and null values. The replay matched 3,128 register cases
and 144 use-graph cases on supplied abstract values and links.
Intel runs both the recursive use walk and the output collection.
[Vectorizer callee output receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-outputs.json)

## Reconstruction 192 · Vectorizer callee summary cache

The original collector scans the selected loops for direct calls
and resolves each call to a function. The first encounter with a
callee builds its input register set, output register set, ordered
memory address list, and stack/frame-base flag. Later calls reuse
the entry keyed by the resolved function, including calls from
another selected loop.

Across 48 invocations, the replay matched 140 call resolutions,
36 constructed summaries, and 104 cache hits. The original runs
all four analyses. Fixtures supply the decoded caller, selected
loop membership, and lifted callee nodes.
[Vectorizer callee cache receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-cache.json)

## Reconstruction 193 · Block order at the start of lifting

Intel starts with the first owned block and registered alternate
entries. It stably sorts these roots by the unsigned field at
`+0x80`, then walks the graph with a stack and emits each block
once. In the replayed path, it pushes exception targets before
ordinary successors. Ordinary successors are therefore visited
first, in reverse stored order.

The replay matched 24,696 traversals, including 12,348 calls
through the opening of the original lifting routine. That
routine copies the block order, associates the function and module,
and initializes the register mask to empty. The fixtures use empty
instruction vectors, so the separate conditional-branch ordering
path and the actual lifting of machine instructions remain open.
[Vectorizer block order receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-order.json)

## Reconstruction 194 · Conditional branch order during lifting

For a decoded conditional with two successors, Intel compares its
condition code with the representative of that condition pair.
When the code matches the representative, successor one is visited
before successor zero. When the code differs, successor zero is
visited first. With the same successor vector, the replayed JE
and JNE forms therefore produce opposite visit orders.

The native replay matched 1,536 cases covering all sixteen x86
conditions, a conditional followed by a jump, and fallback cases.
The conditional rule was reached 256 times and changed the order
128 times. In 768 runs, the original lifting routine copied the
resulting order into the abstract function.
[Vectorizer conditional lift-order receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-branches.json)

## Reconstruction 195 · Register values at function entries

Intel attaches each abstract block to its decoded block and
initializes two empty register masks. The primary entry and
registered alternate entries receive one initial value per register
ID. Each value carries the native register name, the version suffix
`_0`, and the type selected by the x86 register classes. The
function reuses the same value objects across its entries. Both the
initial and current register vectors start with those objects.

The replay matched 56 cases and 168 block attachments, with 7,280
values constructed and 3,640 reused. It exercised the original
block constructor, register type selector, and value construction.
Fixtures supply decoded block records and compiler context storage.
[Vectorizer entry values receipt](../evidence/intel-1.0.10072.1125/vectorizer-entry-values.json)

## Reconstruction 196 · Register state during the first lift sweep

The original lift allocates an abstract block for each visited
decoded block and records its traversal ordinal. For a block with
one predecessor, it copies that predecessor's current register
state into both the initial and current vectors. A block with
several predecessors starts with the last eligible state in
predecessor order. A self edge or a predecessor that has yet to
lift sets the block's bit in the deferred-state mask. When those
states are already available, Intel checks the join immediately.

The original constructor and lifting loop matched 2,056 graphs,
including 5,160 visited blocks, 1,320 deferred-state marks, and
100 immediate join checks. The decoded instruction vectors are
empty, so the join checks encounter no distinct definitions.
The replay stops at the end of the first sweep.
[Vectorizer first-sweep receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-state.json)

## Reconstruction 197 · Decoded register instructions lifted to values

Intel links each lifted instruction to the current values of its
explicit source registers and any implicit sources from its x86
descriptor. Reads and writes use the widest applicable alias.
The instruction retains the original destination register ID and
uses it to select its result type. For example, a move into EAX
produces a 32-bit value in the RAX state. An instruction that reads
its own destination consumes the previous value before writing
the new one.

The replay matched 196 generated values across 65 cases, with
325 operand links, 326 register writes, and 33 skipped NOPs. It
covered 8-, 16-, 32-, and 64-bit register forms, implicit EFLAGS
writes, both implicit destinations of CQO, and a definition
carried to a later block. It also verified the per-block inputs
read before a write and their union on the function. The cases
start from decoded records and finish at the end of the first lift
sweep.
[Vectorizer instruction lift receipt](../evidence/intel-1.0.10072.1125/vectorizer-instruction-lift.json)

## Reconstruction 198 · Register merges at fully visited joins

Intel creates a merge value after seeing two distinct non-entry
definitions of a register. Entry seeds and null values do not
count toward that threshold. Once the threshold is met, the
merge takes one input per eligible predecessor in stored order,
including an entry seed or a repeated predecessor. The result
uses the previous initial value's type in the replayed cases.
Reversing predecessor order can switch the result between
32- and 64-bit types for the same two definitions.

The original constructor and first lift sweep matched 256 cases.
Intel produced 216 merge values at 144 joins, with 594 input
links. The replay verified their insertion order, the links from
later instructions to the merge, and the pending bit set when
the merge changes the current register state. These cases use
ordinary x86 register IDs and predecessors already lifted when
the join is visited.
[Vectorizer register joins receipt](../evidence/intel-1.0.10072.1125/vectorizer-register-joins.json)

## Reconstruction 199 · Deferred joins and register use repair

After the first lift sweep, Intel revisits deferred joins and
scans the other non-entry blocks for changed inputs. A new merge
redirects existing register uses in its block. If the block
passes that register through, the new value also reaches
downstream consumers. When the block writes the register itself,
its local definition continues to reach the successors. Intel
repeats the scan while the pending mask has any bits set.

The replay matched 72 diamond and self-edge cases through the
original recovery call. It verified 39 new merges, 39 join
relinks, 18 downstream relinks, and 90 recovery sweeps. It also
checked that redirected uses leave the old value's use list.
For a self edge, a definition in the entry block and a later
definition on the loop edge supplied the two distinct inputs
required to create a merge. The entry-seed case produced no
merge during this recovery.
[Vectorizer deferred joins receipt](../evidence/intel-1.0.10072.1125/vectorizer-deferred-joins.json)

## Reconstruction 200 · Function outputs from the full native lift

Intel collects current register values from blocks with no
successors, in lift order. A single exit supplies its whole
register vector. With multiple exits, Intel creates a function
output merge for every register whose incoming values differ.
These merges can include an entry seed and a single instruction
definition. When no exit exists, Intel copies the vector from
the last visited block.

The export mask selects changed values for RAX, RCX, RDX,
ZMM0, and ZMM1. Other registers still appear in the output
vector and can receive exit merges. Across 241 full native lift
calls, the replay matched 192 exit merges, 480 input links,
and 190 register exports. It covered decoded integer and vector
register moves, including writes through the XMM, YMM, and ZMM
aliases. The fixtures supply the decoded control-flow edges and
use no memory instructions.
[Vectorizer function outputs receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-exits.json)

## Reconstruction 201 · Memory operands and shared address nodes

The x86 lift retains the decoded base, index, scale,
displacement, segment, and optional symbol expression. It links
the base and index to their current lifted values. The final
address pass compares those value identities, the scale and
displacement, the symbol expression pointer, and the pointer
type. Changing the base or index definition can therefore
produce a different address node for identical decoded operands.

The original completed 96 lift cases with 192 loads and stores.
It reused an address in 48 pairs and made separate nodes in 48.
Loads and stores can share an address node while retaining
separate access records. In the replayed cases, register aliases,
access width, and segment affected the decoded operands without
splitting the shared address. A distinct RIP-relative expression
object split the address even when it held the same symbol and
addend. Fixtures initialize the compiler's integer and pointer
type caches.
[Vectorizer memory lift receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-memory.json)

## Reconstruction 202 · Call snapshots and callee outputs

Before lifting a call, Intel records all current register values
in a snapshot keyed by the lifted call node. For a resolved
callee in the lifted-function registry, it takes the actual
values selected by that callee's export mask. When the callee
has no registry entry, Intel creates a new definition for each
of the five return registers. This fallback covers unresolved
symbols and indirect calls in the replay.

The original lifted both the caller and the callee in 128
cases. It matched 256 call snapshots with 99,328 value links,
144 imports from registered callees, and 960 fallback
definitions. The replay checked that a later caller instruction
reads the resulting value and that a second call snapshots the
updated state. Fixtures supply decoded instructions and the
module's symbol and function indexes.
[Vectorizer call lift receipt](../evidence/intel-1.0.10072.1125/vectorizer-lift-calls.json)

## Reconstruction 203 · Loop admission checks memory base definitions

Intel checks the base value of each lifted load and store in the
selected loop. For a merged value, it follows the merge inputs
to their defining values. Entry seeds and instruction-pointer
bases pass this check. Other definitions must come from blocks
outside the loop. A merge with one definition inside the loop
causes rejection. A loop-defined index passed this specific
base check in the replay.

The original built the natural loops, lifted the decoded
instructions, and ran the memory-base gate in 96 cases. It
checked 144 addresses and admitted 60 cases. The replay used
one-, two-, and nine-block loops and exercised both the inline
and hashed loop membership tables.
[Vectorizer loop address receipt](../evidence/intel-1.0.10072.1125/vectorizer-loop-addresses.json)

## Reconstruction 204 · Callee addresses checked in the caller

The original summary collects address nodes for both loads and
stores, preserving repeated nodes in instruction order. Its
stack/frame flag follows memory addresses based on RSP or RBP.
This full-lift replay establishes the meaning of the fields
exercised with supplied values in reconstructions 190–192.

Intel checks each callee address against the caller's saved
pre-call state. For a base or index other than the instruction
pointer, it requires an entry register value in the callee and
looks up the corresponding value in the call snapshot. The
definition of that caller value must be outside the loop.

Across 144 cases, the native code built the summaries, collected
216 address entries, and checked 352 caller definitions. Eighty
cases passed the gate. A second call reused the summary in 72
cases. The fixtures exercise this gate directly with decoded
callers and callees, including store cases for the address
metadata check.
[Vectorizer callee address receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-addresses.json)

## Reconstruction 205 · Loop-header induction recognition

Intel requires a merge at the loop header with two defining
values. The outside definition must be an integer XOR with
equal sources. The inside definition must consume the merge
and be an increment or an ADD with an integer constant operand.
The replayed ADDs included negative, zero, and positive
immediates. Memory-source ADDs also passed this classifier
because their address operands include integer constants.

The native classifier matched 192 full-lift cases and selected
30 updates. These include six memory-source ADDs. The audit
also ran the native ADD and increment opcode tests across
19,817 opcodes. It found 156 accepted ADD opcodes and 44 names
with the INC prefix.
[Vectorizer induction receipt](../evidence/intel-1.0.10072.1125/vectorizer-induction.json)

## Reconstruction 206 · Counter uses and exit comparisons

After finding an induction update, Intel checks the merged
counter's consumers. The replay accepted the update itself
and memory instructions that use the counter exactly once as
the address index. It rejected copies, store data, the address
base, and memory instructions that use the counter twice.
Several memory instructions can each use the counter as an
index.

When the backwards exit scan encounters a branch and then a
CMP, the lifted CMP must refer to a selected update. An
unrelated comparison rejected the loop. The original matched
180 cases, including 32 comparisons and 64 cases that
published both the selected counter and its update.
[Vectorizer induction uses receipt](../evidence/intel-1.0.10072.1125/vectorizer-induction-uses.json)

## Reconstruction 207 · Uses of loop results and call outputs

The next loop check examines uses of register values written
inside the loop. Ordinary definitions can be used by other
loop instructions. An outside consumer rejects the loop.
Updates in the set published by the induction check are exempt.

For a call, Intel checks the callee's output definitions and
counts distinct return registers with attached consumers. It
allows at most two. It also rejects an attached use of a
non-return register output and a return value used outside the
loop in the calling function. A use inside the callee can
contribute to the two-register limit.

The original matched 30 call cases and 12 ordinary-definition
cases. Twelve calls reached the count check, with 25 counted
registers across them. The replay used complete native lifts
and the original induction classifier's output set.
[Vectorizer loop outputs receipt](../evidence/intel-1.0.10072.1125/vectorizer-loop-outputs.json)

## Reconstruction 208 · Integrated loop filtering

The vectorizer checks memory bases, counter uses, loop outputs, and
remaining loop-carried values in that order. Each failure skips the
subsequent checks and removes the candidate. Intel shifts the remaining
loop heads in place and preserves their order for lowering.

The final check skips phis already accepted as counters and phis whose
inputs are all identical. For other phis it looks for both a definition
and a consumer inside the loop. The replay rejected a second recurrence
whose phi fed its own update and accepted a phi with a loop-local
definition and no consumer.

The original filter processed 50 candidates across 41 fixtures. It
kept 16, rejected 34, and examined 16 additional phis. The fixtures
also verified empty selections, suffix compaction, and the branch
into lowering with the surviving heads. They supplied the initial
selection and used Intel's original lift and natural-loop discovery.
[Vectorizer loop filter receipt](../evidence/intel-1.0.10072.1125/vectorizer-loop-filter.json)

## Reconstruction 209 · Recurrences prepared for lowering

The lowering backend builds a separate recurrence record from the lifted
phi. With two resolved definitions, it records the outside initializer,
the signed step expression, and the loop-local update under the phi's
identity. The replay recovered records for INC and ADD with nonzero
constant steps. It verified XOR, immediate MOV, and register MOV
initializers when entering this backend phase directly.

With the driver's default flag, an unrecognized phi rejects the loop
when it has both a definition and a consumer inside the loop. Zero-step
ADD, SUB, and a plain overwrite whose phi fed a load index reached that
fallback. A plain overwrite with no consumer passed. The alternate flag
skips the fallback check. It still builds records for recognized phis.

Intel produced 48 records and accepted 72 of 90 fixtures. The replay used
Intel's lifted CFGs and native expression-builder initialization. It
stopped before exit-count analysis and code generation.
[Vectorizer lowering recurrence receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-recurrences.json)

## Reconstruction 210 · Zero-crossing arithmetic

The exit-analysis arithmetic helper accepts a two-term recurrence tied
to the supplied loop. With 64-bit constant terms it factors out the
step's trailing zero bits, inverts the remaining odd part modulo the
reduced width, multiplies by the negated initializer with 64-bit
wraparound, and shifts the result right by the factored bit count.
The first and third expressions in the output carry that result.
The middle expression carries the all-ones value.

All 196 recurrence cases matched the recovered arithmetic. A different
loop yielded three unknown expressions in each case. A constant supplied
directly yielded three zero expressions for zero and three unknown
expressions otherwise. Of the computed recurrence counts, 132 brought
the value to zero and 64 left a residue. For example, the worker
returned `0x7ffffffffffffffe` for `3 + 2n`, which cannot reach zero
at this width. The replay exercised the arithmetic helper directly.
[Vectorizer lowering count receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-counts.json)

## Reconstruction 211 · Exit conditions and cached lowering plans

The backend prepares recurrences before looking up a plan by loop identity.
Plan construction checks for child loops and counts the in-loop
predecessors of the header. A plan with two latches stopped before count
analysis. The control with two outside predecessors and one latch reached
the count analysis.

The exit analysis finds the lifted flag producer of the conditional
branch. It complements the predicate when the branch targets the exit.
For the identical-operand comparison, JNE back to the header and JE to
the exit both gave a known zero backedge count and passed the lowering
gate. The literal and invariant-load operands exercised unknown count
results. A rejected recurrence skipped plan construction entirely.

The original built and reused 76 plans across 77 fixtures. It calculated
a count for 75 plans and admitted nine. Each repeated eligibility call
used fresh loop expression state and the same native plan cache.
[Vectorizer lowering plan receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-plan.json)

## Reconstruction 212 · Initial CFG rewrite and width guard

The replay ran Intel's module constructor and parsed its embedded Windows
data layout before calling the original lowering worker. Eight controls
with a known zero backedge count reached the first value materialization.
Another eight returned from the worker with the original graph intact.

The staged cases appended three blocks to the owned and layout vectors.
The original preheader gained a 64-bit compare against the selected
width of eight and an unsigned below-or-equal branch to the scalar
continuation. The other edge entered the new setup path. The preheader
edges initially carried zero counts. The edges among the added blocks
and into the original header carried the prior preheader count.

The original loop instructions and exit edges remained at the captured
boundary. The inserted compare still had a register placeholder. The
next native call received the 64-bit constant one, derived from the zero
backedge count. The replay stopped at that call before emitting further
instructions.
[Vectorizer lowering scaffold receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-scaffold.json)

## Reconstruction 213 · Vector-width rounding and induction adjustment

At the first materialization call, the replay replaced the constant count
from the scaffold control with a register definition lifted from the
preheader. The original materializer at `0x33ac90` emitted 11 instructions
into the setup block on this path. It saved `RAX` and `RDX`, formed the
unsigned remainder of the count divided by eight, and restored both
registers. It then copied the count and subtracted that remainder. The
relifter attached the resulting subtraction node to the setup block.

The induction adjustment added an immediate multiply by the signed loop
step in the setup block and a move into the induction register in the
next block. The second request for the rounded count returned the cached
subtraction node. The original kept the existing CFG edges and profile
counts through this stage.

The replay checked 416 inserted instructions across 32 register-input
fixtures with two loop shapes, both branch polarities, and four signed
steps. It stopped after the cached result returned, before lowering the
loop body.
[Vectorizer lowering rounding receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-rounding.json)

## Reconstruction 214 · Scalar-to-packed opcode tables

The replay ran three original startup initializers and the x86 builder's
opcode-table constructor. The constructor built a lowering membership
set, three opcode maps, two width records, and separate lists of scalar
and vector register classes. It used the original embedded opcode and
register catalogues. The replay supplied the builder's base fields.

The lowering membership method accepted 31 of the 19,817 opcode IDs.
The regular 32-bit to 256-bit map contains 29 entries. The alternate map
contains seven and can change the operand form. For example, `VMOVSSrm`
maps to `VMOVDQUYrm` through the regular table and `VMOVDQUYrr` through
the alternate table. The 8-bit to 64-bit map has a single entry,
`MOV8mr` to `VMOVPQI2QImr`, for either alternate-map setting. That
opcode is outside the 31-entry membership set.

All 296 selected lookup cases matched the initialized tables, including
zero returns for the tested unsupported widths and absent entries.
[Vectorizer opcode tables receipt](../evidence/intel-1.0.10072.1125/vectorizer-opcode-tables.json)

## Reconstruction 215 · Packed load and vector loop body

The replay initialized primitive types with the original compiler code.
This gave the 32-bit scalar load its floating-point type and allowed the
native builder to select the packed forms. In all eight `VMOVSSrm` cases
it emitted `VBROADCASTSSYrm` followed by `VMOVDQUYrr`. The eight
`MOV64rm` controls left an opcode-zero record, displayed as `PHI`, at
the captured boundary.

The worker connected a new loop body between setup and the block that
checks the scalar remainder. The body added eight to its iteration
counter, advanced the 64-bit index by eight times the signed scalar
step, and compared the counter against the rounded count. The remainder
check added an edge to the original exit. The receipt preserves branch
conditions, operands, successor order, and profile counts.

All 16 fixtures reached the scaffold return using the supplied register
count from checkpoint 213. This capture precedes register assignment
and final branch repair.
[Vectorizer body lowering receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-body.json)

## Reconstruction 216 · Register assignment and spill edges

The original per-loop lowering driver returned success in all 16 supplied
register-count fixtures. Its late register pass replaced 104 virtual
registers with physical registers and aliases. The integer-load cases
saved `RCX`, `RDI`, and `RSI`. The floating-point load cases also saved
`RDX`. Each restore sequence popped the saved registers in reverse order.

Each run added a save block on the preheader bypass edge and a restore
block on the edge from the remainder check to the original exit. The
setup and scalar join received matching saves and restores. Both new
blocks used the unknown block-count sentinel and zero edge counts.

At the driver return, the preheader and remainder branches still named
their earlier targets. The initial width compare retained its register
placeholder. These observations come from the decoded graph before the
separate branch-repair and image-emission stages.
[Vectorizer register assignment receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-registers.json)

## Reconstruction 217 · Branch repair on the lowered CFG

The original branch worker repaired the preheader, remainder check, and
generated backedge according to the successor order and block layout.
The remainder check inverted its condition, swapped its successor profile
pairs, and let the restore-to-exit block follow by fallthrough. The scalar
latch did the same inversion when its original taken edge led to the exit.
The worker added five unconditional jumps per fixture.

Across eight fixtures it redirected 28 conditional branches, including
12 inversions. The original x86 encoder produced 36 branches for the
four packed-load graphs. Their decoded destinations matched their CFG
targets using the supplied block alignment.

The width compare encoded as `cmp rax, 8`. The fixture zeroes `RAX`
before that compare, so its guard takes the scalar bypass if executed.
The replay supplied the register count after the guard was built. The
receipt covers the repaired CFG and isolated instruction encoding.
[Vectorizer branch repair receipt](../evidence/intel-1.0.10072.1125/vectorizer-lowering-branches.json)

## Reconstruction 218 · Register count binding and guard execution

The replay supplied a lifted register in the plan's direct-value recipe
before guard construction. The original resolver returned that value to
the lowering worker. The guard compared the same register against eight,
and the following count materialization received that register value.

All 12 guards bound the expected register across `RBX`, `R8`, and `R15`,
two loop shapes, and both branch polarities. The native encoder produced
a 64-bit compare followed by `jbe`. Running those two instructions in
isolation took the scalar bypass for counts of zero through eight among
the tested samples. Counts of nine and both high-bit samples entered the
setup path. All 84 count samples matched unsigned comparison.

The plan input came from the replay fixture. Recovering that register
count directly from the original exit analysis is a separate open step.
[Vectorizer count binding receipt](../evidence/intel-1.0.10072.1125/vectorizer-count-binding.json)

## Reconstruction 219 · Symbolic exit counts with Intel's defaults

The option initializers set the arithmetic depth to 32, the large
expression threshold to 4096, and the recurrence coefficient limit to
eight. Reconstruction 480 recovered a further default of 500 for
flattening nested additions. The planner results below also reproduced
with that default.

With the initialized settings, the original planner admitted all 16
zero-start loops with an independent `RCX` bound. It calculated the
backedge count as `RCX - 1` for a step of one and `-RCX - 1` for a step
of minus one, using 64-bit arithmetic. Both an outside load and an
outside register move supplied the bound. The planner retained the
symbolic count for both latch polarities and both tested loop shapes.

Setting the large expression threshold to zero kept the comparison
difference in an additive expression and produced an unknown count in
all 16 controls. Setting the arithmetic depth to zero alone still
admitted the additional positive control. Its count retained two
explicit negations of the bound. The replay ends at plan admission.
[Vectorizer symbolic count receipt](../evidence/intel-1.0.10072.1125/vectorizer-symbolic-counts.json)

## Reconstruction 220 · Native trip count and indexed packed load

For a header-tested loop that increments by one, the original planner
derived its backedge count from the outside bound register. The lowering
worker copied that bound into a virtual register, added one, and used
the result for the width guard and count rounding. The remainder check
compared the original trip count with the rounded count.

The original worker lowered the indexed `VMOVSSrm` to `VMOVDQUYrm`.
It retained the base and scale and used the new induction register as
the index. The generated loop advanced that index by eight. All four
fixtures reached the scaffold return with this recipe, using `R10` or
`R8` as the bound and both header branch polarities.

The replay entered the per-loop lowering worker with a decoded loop and
used the original expressions and emitted count throughout. Its capture
ends before register assignment and branch repair for this loop shape.
[Vectorizer native count lowering receipt](../evidence/intel-1.0.10072.1125/vectorizer-native-count-lowering.json)

## Reconstruction 221 · Placement of the induction test

The original admission filter rejects the header-tested fixtures from
checkpoint 220. Their CMP consumes the loop-header merged counter, and
Intel's counter-use check rejects that non-memory consumer. The earlier
worker replay establishes the available lowering recipe for that input.

Moving the CMP and conditional exit after the latch increment made the
comparison consume the selected update. The original exit scan checked
that relationship, and the loop passed all four gates. The final gate also
examined its loop-carried EFLAGS value.

All eight header cases rejected and all eight paired latch cases survived.
The cases varied the bound register, branch polarity, and presence of a
return instruction in the exit block. Both sets used the native lift and
loop discovery with a supplied candidate selection.
[Vectorizer test placement receipt](../evidence/intel-1.0.10072.1125/vectorizer-test-placement.json)

## Reconstruction 222 · Types for the latch count builder

For the admitted latch-tested loops, Intel derives `bound - 1`
backedges. The count builder emits a subtraction by one and then an
addition by one. The second instruction uses the first instruction's
virtual destination as its source.

With addition flattening disabled, the original caller supplies a null type
argument to both immediate builder calls. In all four such replays, the native register-class
lookup returned the original i64 type for the physical bound register
and returned null for the virtual source. Those replays stop at the
lookup return. Reconstruction 479 later checked the caller's register
table and every 16-bit source ID accepted by that lookup.

Four paired controls supplied the original i64 type to the second
call. The native scaffold then used the resulting trip count for the
width comparison, rounding, and the scalar remainder test. It emitted
the indexed packed load. The type injection is limited to these controls.
[Vectorizer latch count type receipt](../evidence/intel-1.0.10072.1125/vectorizer-latch-count-types.json)

## Reconstruction 223 · Preheader saves and emitted loop paths

The spill planner checks the incoming edges of the preheader's save
interval. With no predecessor, the replay skipped the saves and emitted
restores on both exits from the generated region. A separate entry block
feeding the preheader enabled one set of five pushes. The direct exit
and scalar continuation each restored the same registers in reverse
order. All four fixtures with that entry block balanced the stack along
every CFG path after native branch repair.

The original emitter encoded the four balanced graphs. Thirty-six
execution checks covered the width guard, exact multiples of eight, and
scalar remainders. Every run returned the expected counter and loaded
the expected byte ranges. The emulator supplied the semantics of the
single packed-load instruction. A separate x86 host check ran one
scalar and packed pair at seven bounds, with the input ending at a
guard page. All fourteen executions returned the expected counter.

The generated graphs use checkpoint 222's explicit type control and
the per-loop lowering entry.
[Vectorizer preheader saves receipt](../evidence/intel-1.0.10072.1125/vectorizer-preheader-saves.json)

## Reconstruction 224 · Native compiler context at the pass entry

The original driver constructs a compiler context, binds an
`AbstractModule` to the binary context, and creates a function named
`main` before visiting the binary function tree. The function type has
an i32 result, an i32 first argument, and an opaque pointer second
argument. The compiler constructor also creates the float and four
integer primitive types used by the lifter and lowering workers.

Two entry replays produced independent compiler states, modules, and
function values with the original Windows x86-64 data layout. Both
stopped before visiting the function tree. They supply the initialized
binary context and runtime services.
[Vectorizer driver context receipt](../evidence/intel-1.0.10072.1125/vectorizer-driver-context.json)

## Reconstruction 225 · Native caller and plan invalidation

The original forward driver runs the four loop checks, builds the
lowering backend and plan cache, and invokes the per-loop worker. The
replay supplied one selected loop and used the native compiler context,
`main` value, primitive types, and constants. The caller bound the
module, binary context, dominator state, and lifted function to the new
backend.

Four unsigned relational controls passed the loop checks, reached an
unknown backedge count, and returned zero without changing the graph.
Four equality-based controls with addition flattening disabled reached
the same unresolved virtual type as checkpoint 222, using the native
caller and compiler context.

With the explicit i64 type control, all four paired lowerings succeeded.
The caller removed the cached plan after each success. Native branch
repair produced the same graphs as the independently replayed worker in
checkpoint 223.
[Vectorizer driver lowering receipt](../evidence/intel-1.0.10072.1125/vectorizer-driver-lowering.json)

## Reconstruction 226 · Driver entry, discovery, and empty return

The original driver ran from its entry through function visitation on
64 fixtures from the earlier discovery audit. It matched the staged
replay's visit order, skip rules, selected blocks, and published constant
addresses. Sixteen cases reached loop discovery with 20 selected block
entries. Their capture ends as the original driver begins lifting the
selected callees and function.

The remaining 48 cases ran through the original return. The driver
wrote zero to its result and released its module and compiler state.
Four allocations remained in the replay's tracking after each empty
return, including the allocation containing the `main` value.
[Vectorizer driver discovery receipt](../evidence/intel-1.0.10072.1125/vectorizer-driver-discovery.json)

## Reconstruction 227 · Complete signature and live loop admission

The original pass constructor creates separate trees for callee
summaries and generated callees. The replay used that constructor and
ran the driver on a self-loop with the required scalar arithmetic,
indexed loads, byte store, and three calls to one helper. Each
accepted input published 16 RIP-relative load addresses and built one
summary. The driver lifted the helper before lifting the caller.

Both branch polarities passed the four checks on the complete loop.
Removing the divide or one of the three calls prevented selection.
Adding a copy of the loop counter passed the signature check and was
rejected by the counter-use check. These eight fixtures stop at the
corresponding selection or admission boundary.
[Vectorizer signature driver receipt](../evidence/intel-1.0.10072.1125/vectorizer-signature-driver.json)

## Reconstruction 228 · Working helper clone and counted loop

After admitting the caller, the original lowering worker scans its
calls and looks up the resolved source helper in the generated-function
tree. On a miss, it creates `VectorFUNCat0x<address>` under the source
address plus one. The original code registers the new function by
address and symbol before cloning its body.

In eight replays, the clone retains all 16 RIP-relative loads from the
source helper. Intel adds an entry that zeroes a virtual 32-bit counter,
a latch that increments it and compares it with a second virtual
register, and an exit that returns. The new body retains the supplied
profile count of 9,600. An unknown source count becomes zero in the
cloned block. These results match for both caller branch polarities and
both helper addresses.

The driver discovers the generated loop, lifts the clone, builds its
lowering context, and invokes the same lowering worker in mode 1. The
capture ends at that call, with the caller's three source references
still in place and the generated-function cache empty.
[Vectorizer callee clone receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-clone.json)

## Reconstruction 229 · Generated helper recurrence and count

The nested lowering call returned zero for both original fixtures.
The lift created a merge for the generated counter from the entry's
zero and the latch's increment. The increment still consumed the entry
definition. The recurrence check at `0x8338e3` found no operand that
referred back to the merge.

A paired control called Intel's operand relinker on the latch to
redirect that use. The original analyzer then recognized the recurrence
and derived the backedge count as the extended bound minus one. The
first immediate builder tried to infer a type for virtual bound 404.
Its physical-register lookup returned null.

Two further controls supplied the native i64 type to both immediate
builder calls. The original worker materialized the trip count, reused
it from its cache, and built the eight-block scaffold with a width-eight
guard. These controls stop before the nested body emitter.
[Vectorizer callee recurrence receipt](../evidence/intel-1.0.10072.1125/vectorizer-callee-recurrence.json)

The two type controls above used an addition-flattening limit of zero.
Reconstruction 481 followed the same relinked counter with Intel's
default limit and observed a 32-bit guard on register 404.

## Reconstruction 230 · Final helper and call lookup

With the latch and type controls from checkpoint 229, the original
nested emitter returns the selected body block to its caller. The
caller registers `FinalVectorFUNCat0x602` at the source helper's
address plus two, copies the body into a single block, drops its
loop compare and branch, and appends a return. It removes the working
clone at `0x601` from the function address tree.

The floating-point helper produces 16 RIP-relative `VBROADCASTSSYrm`
instructions and 16 `VMOVDQUYrr` instructions. The matched integer
helper produces 16 opcode-zero placeholder rows. Both cases create
one generated helper and reuse it at the other two calls. Four replays
verify the same behavior across both caller branch polarities.
[Vectorizer final helper receipt](../evidence/intel-1.0.10072.1125/vectorizer-final-helper.json)

## Reconstruction 231 · Packed calls and scalar fallback

The original caller's emitter retained three calls to the source
helper in the scalar block. In the packed block, all three call sites
kept their original offsets and use the final helper's symbol. This
matched four cases with the helper and count controls from checkpoints
229 and 230. The packed caller still contains two opcode-zero rows in
each case.

Intel saved six registers at the preheader and restored them in reverse
order on both exits from the packed path. Its branch repair worker
produced the same nine-block graph from both source branch polarities.
The driver cleared the active plan cache installed during helper
lowering. The earlier caller cache still held one entry at the captured
boundary.
[Vectorizer caller emission receipt](../evidence/intel-1.0.10072.1125/vectorizer-caller-emission.json)

## Reconstruction 232 · Packed FMA and byte-store decisions

The caller's indexed `VFMADD231SSm_Int` passes opcode admission.
The regular 32-to-256-bit lookup returns zero, and the emitter leaves
an opcode-zero row carrying eight operands. Removing only the loop
index from that FMA switches the emitter to the alternate lookup. It
emits `VBROADCASTSSYrm` and feeds the broadcast register into
`VFMADD231PSYr`.

`MOV8mr` fails admission and reaches the fallback path without a packed
opcode lookup. It leaves an opcode-zero row with no operands. Calling
the original 8-to-64-bit lookup directly returns `VMOVPQI2QImr` for the
same input opcode. The four cases verify both distinctions across both
caller branch polarities.
[Vectorizer caller opcode receipt](../evidence/intel-1.0.10072.1125/vectorizer-caller-opcodes.json)

## Reconstruction 233 · Original driver return after a rewrite

The original driver continues through its function tree after changing
the caller. It visits the newly registered final helper and leaves it
unselected. All four replays return the caller-supplied result pointer
after storing zero at that address. They release the native module and
compiler context.

The binary context still owns the nine-block caller and the one-block
generated helper. Their decoded instructions, edges, and scalar and
packed call references match the graphs captured before cleanup. The
return word is zero in both the earlier empty runs and these changed
cases.
[Vectorizer driver return receipt](../evidence/intel-1.0.10072.1125/vectorizer-driver-return.json)

## Reconstruction 234 · Emitted bytes and conversion semantics

Intel's fragment measurement emitter produces the same bytes with the
opcode-zero rows present or removed. This holds for both FMA addresses
and both branch polarities. The scalar fragment contains its one-byte
store. The packed fragment has zero memory writes. The captures cover
the linear rows between the leading calls and the final branch.

The native encoder emits `vcvttss2si` for the original conversion and
`vcvtps2dq` for the packed conversion. The first truncates and the
second uses the MXCSR rounding mode. Running the captured instructions
on eight finite inputs on the workspace CPU confirmed the expected
outputs in all four rounding modes. For 1.75, the nearest-even mode
produced 1 in the scalar instruction and 2 in the packed instruction.
[Vectorizer caller bytes receipt](../evidence/intel-1.0.10072.1125/vectorizer-caller-bytes.json)

## Reconstruction 235 · Call and RIP-relative fixups

The returned scalar and packed call rows carry distinct symbols for
the source helper and final helper. All 16 loads in the source helper
and all 16 broadcasts in the final helper refer to the same literal
symbol. The encoder produces a four-byte PC-relative branch fixup for
each call and a four-byte RIP-relative fixup for each memory operand.

Four placement fixtures apply all 152 fixups with the original writer.
Decoding the resulting bytes recovers every supplied call target and
literal address with both positive and negative displacements. The
receipt includes both complete helper bodies and the two call slices.
[Vectorizer relocated calls receipt](../evidence/intel-1.0.10072.1125/vectorizer-relocated-calls.json)

## Reconstruction 236 · Repaired caller encoding

The complete repaired caller keeps its nine-block order through
encoding. Using two supplied placements, the original encoder and
fixup writer produce a 279-byte compact body and a 589-byte body with
64-byte block alignment. The original relaxation check widens one
branch in the compact placement and five in the aligned placement.

Across both source branch polarities, the decoded displacements match
all 32 local branches and 24 calls. The fallthroughs and bound branch
targets match the repaired graph. The native branch repair and encoding
replays preserve the distinction between the scalar and packed call
targets.
[Vectorizer caller layout receipt](../evidence/intel-1.0.10072.1125/vectorizer-caller-layout.json)

## Reconstruction 237 · Native writer placement and branch records

The original writer takes the repaired caller's encoded non-branch
sizes and its actual `je`, `jne`, `jbe`, and `jmp` conditions. Its block
placement converges on a 286-byte unaligned body with three long
branches and a 589-byte aligned body with six. Starting every branch
short or starting every branch long produces the same final layout
for each alignment and source branch polarity.

The native branch writer resolves 64 branch references across the
eight replays and records each relocation. Decoding the fixed bytes
recovers every original condition and the expected destination block.
The fixture supplies same-fragment label binding and block sizes.
[Vectorizer writer layout receipt](../evidence/intel-1.0.10072.1125/vectorizer-writer-layout.json)

## Reconstruction 238 · Call and literal relocation records

The original writer resolves all six call edges and 32 RIP-relative
literal loads from the returned vectorizer graph. The fixed instruction
bytes match across four symbol map arrangements, both branch polarities,
and placements with positive and negative displacements.

A definition found in either writer symbol map puts the relocation in the
new-image vector and expresses the target relative to the new image base.
A definition outside both goes in the original-image vector and uses the
original image base for its target. Both vectors express the instruction
and field offsets relative to the new image base. The mixed arrangement
produces six new-image call records and 32 original-image load records.
The fixtures supply same-fragment definitions and separate image bases.
[Vectorizer writer symbol receipt](../evidence/intel-1.0.10072.1125/vectorizer-writer-symbols.json)

## Reconstruction 239 · Vectorized code and finalized relocation metadata

The writer carries the branch, call, and literal fixups from the same
caller and helper layout into Intel's finished FlatBuffers root. In each
replay the new-image vector contains eight local branches and six calls.
The original-image vector contains 32 RIP-relative literal loads. Both
Intel's row decoder and the offline reader recover all 368 records across
eight buffers. Each record's field, width, and target agree with the
corresponding encoded instruction.

The fixture uses the recovered nine-block caller, both helper bodies,
the native block offsets, and supplied helper and literal placements.
Both source branch polarities produce identical metadata for a given
placement. The caller encodings are 286 bytes without block alignment
and 589 bytes at 64-byte alignment. The replay ends at the finished
metadata root with empty earlier table slots and no callsite vector.
[Vectorizer translation metadata receipt](../evidence/intel-1.0.10072.1125/vectorizer-translation-metadata.json)

## Reconstruction 240 · Static-translation fence replacement

`Settings::StaticBT` admits `AngelFireSerialize`. The pass visits the
function tree in source-address order and collects functions containing
`MFENCE`. It sorts by unsigned function execution count and selects up
to five functions with the lowest counts. The all-ones unknown count
sorts after known counts. The tested small arrays keep address order
among equal counts.

The pass replaces the first `MFENCE` in each selected function's block
order with a fresh `SERIALIZE` and increments its 32-bit summary count.
Later fences in the function retain their original instruction records.
Both instructions encode to three bytes. The native pass matched 48
replays covering 820 functions, 164 replacements, and the large-array
sort. The replay supplies the decoded functions and execution counts.
[Static fence replacement receipt](../evidence/intel-1.0.10072.1125/serialize-pass.json)

## Reconstruction 241 · Locked compare-exchange candidates

`Settings::DoPeekCmpxchg` starts at zero. When admitted, the worker
collects 32- and 64-bit memory `CMPXCHG` instructions immediately
following a `LOCK_PREFIX` in the same block. A non-prefix instruction
consumes the prefix state. A block boundary resets it. The original
x86 predicate recognizes four memory widths, and the caller's width
check admits the EAX and RAX forms.

Each 72-byte candidate records the block, instruction, decoded memory
address, implicit accumulator, and explicit source. Indexed and
segmented addresses preserve their components. Symbolic displacements
retain the expression pointer. The native scan matched 71 candidates
across 76 functions, including 55 empty results and three runs that
grew the candidate buffer. The replay stops at candidate collection
for functions that can proceed to loop and dataflow analysis.
[Compare-exchange candidate receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-candidates.json)

## Reconstruction 242 · Compare-exchange loop selection

Intel discovers natural loops from the supplied CFG and builds a set
of blocks unreachable from the function entry. It considers candidates
in reachable leaf loops. A first candidate enters a loop's group when
its block has two successors, one inside the loop and one exiting it.

A later candidate in that loop removes the group's entry and excludes
the loop from further consideration. This duplicate check precedes the
successor check. Reversing the block visitation order in the two-site
fixture changes whether the valid site is selected or later excluded.

The native candidate and loop workers matched 732 replays, with 1,204
candidate sites, 110 selected loops, and 70 duplicate exclusions. The
replay compares the dominators, loop membership, unreachable set, and
selected instruction records before the dataflow analyses begin.
[Compare-exchange loop selection receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-loops.json)

## Reconstruction 243 · Backedge threshold and analysis iteration limit

`ibt-peek-cmpxchg-min-exec-count` defaults to zero, which disables the
site's backedge-count check. With a positive threshold, the site needs
a known unsigned 64-bit backedge count at or above that threshold.
The original initializer and gate matched 72 checks with counts from
native loop discovery, including unknown counts and counts above 32 bits.

The profiled dataflow initializer sets its worklist limit to 16,777,216
iterations. The worker tests the unsigned iteration count before taking
the next pending position. An empty queue marks the analysis complete.
Reaching the limit with work pending marks it incomplete and leaves that
position queued. The 180 native boundary replays verify the status,
counter, cursor, and position using supplied worklist states.
[Compare-exchange profile gate receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-profile-gate.json)

## Reconstruction 244 · Register dataflow on selected compare-exchange loops

After selecting a loop, Intel creates the function's register analysis
and seeds reachable block and instruction positions. The solver joins
predecessor states and runs its x86 transfer worker at instruction
positions. Each tested position carries 16 general-purpose roots and
16 vector roots.

The native solver processed four positions in the basic fixture and six
with an extra entry move and exit instruction. An unknown source stays
unknown through the move. The exit's `XOR32rr EAX,EAX` establishes zero
for the full RAX root after that position is processed. Lower budgets
consume a prefix of the same worklist and report incomplete. All 32
replays matched across the two compare-exchange widths and eight budgets.
The fixtures supply the CFG and decoded instruction rows.
[Compare-exchange dataflow receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-dataflow.json)

## Reconstruction 245 · Branch and register checks before the loop rewrite

The original pass admits `JE` and `JNE` as the candidate conditional
branch. It checks the latest flags definition. When a later instruction
sets flags, the pass also checks whether the original compare-exchange
still defines the accumulator up to that point. An intervening overwrite
of EAX or RAX excludes the tested site.

A second conditional branch excludes the loop, including a second branch
after the candidate terminator. A trailing unconditional jump passes
and remains outside the instruction range recorded for the rewrite. The
native pass records the selected flags definition, branch condition, and
inside successor for both edge orders. It reaches the rewrite worker in
24 of 112 replays. This checkpoint ends at that call boundary.
[Compare-exchange branch receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-branch.json)

## Reconstruction 246 · Native compare-exchange peek and retry blocks

An accumulator initialized by `XOR EAX,EAX` gives the original analysis
the constant the rewrite needs. Intel adds two blocks. The first copies
the instruction before `LOCK`, compares memory with the known value, and
repeats on a mismatch. A match reaches the second block, which retains
`LOCK CMPXCHG`. Failure there returns to the peek, and success exits.

Intel redirects the function entry to the peek and retains the old
loop block in the function's layout. The new blocks have unknown count
words. The writer copies the original two edge profiles and swaps them
with their edges when branch repair reverses the condition. All four
native rewrites matched across both instruction widths and exit forms.

Four controls omit the accumulator initialization. They reach Intel's
internal assertion before it redirects the entry. The replay supplies
the decoded loop, Windows target metadata, and temporary symbols.
[Compare-exchange rewrite receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-rewrite.json)

## Reconstruction 247 · Rewrite after a separate accumulator comparison

When a later comparison supplies the branch flags, Intel checks that it
compares the accumulator's full register with an immediate. It looks up
the accumulator at that instruction and checks that its known value
matches the immediate. The branch must also assign the equality outcome
to the loop exit.

Both 64-bit fixtures with `CMP RAX,0` reached the rewrite worker, which
preserved that comparison in the locked retry block. The replays matched
the rejection paths for an unknown value, an unequal immediate, the
opposite exit condition, and a different register. The 32-bit forms
using EAX stop at the full-register check because RAX is its wider
alias. All 20 cases use facts produced by Intel's own analysis.
[Alternate compare-exchange rewrite receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-alternate.json)

## Reconstruction 248 · Encoded peek-and-retry paths

The original encoder and fixup writer produce six layouts from the
verified direct and alternate rewrites. Every branch displacement
resolves to its CFG target. The decoder identifies the ordinary memory
comparison in the peek block and `LOCK CMPXCHG` in the retry block.

Across 54 instruction replays, the loops return and store the same
value for the tested memory schedules. With seven busy observations,
the original runs eight locked instructions. The rewrite runs eight
ordinary comparisons and one locked instruction. A value change
between the peek and the locked operation makes the locked attempt
fail and return to the peek before the next successful attempt.
The fixtures supply eight-byte block alignment, an exit return, and
the memory value before each observed access.
[Compare-exchange encoding receipt](../evidence/intel-1.0.10072.1125/peek-cmpxchg-encoding.json)

## Reconstruction 249 · Memory-access records for read-only data

`AngelFireMAPAdder` walks decoded operands looking for a direct symbol
reference whose name begins with `DATAat`. It resolves that name in the
binary's data index and checks for the exact section name `.rdata`. The
hexadecimal address parser starts after eight bytes of the symbol name.
It consumes the whole suffix and accepts values through `UINT64_MAX`.

The worker adds a 24-byte memory-access record containing the object,
parsed address, and low 32 bits of the block's execution count. It stores
zero for the all-ones unknown count. The first recorded access marks the
function as profiled and the pass counts the function once. The native
replay matched 160 cases, 84 records, and 12 vector growth cases. It
supplies the symbol index and an existing typed profile annotation.
[Memory-access record receipt](../evidence/intel-1.0.10072.1125/map-adder-records.json)

## Reconstruction 250 · Native memory-access annotation ownership

Intel allocates a separate 128-byte `MemoryAccessProfile` owner for each
matching instruction without the typed annotation. Its aligned arena
allocator constructs the owner, records it in a cleanup set, and appends
the annotation to the instruction's operand vector. Subsequent visits
reuse that owner. Each qualifying visit appends another access record.

The annotation is attached before symbol resolution and address parsing.
References to another section, missing symbols, and malformed addresses
can produce empty annotations. The function's profile flag stays clear
for those cases. All 90 replays matched, with 120 owners, 90 records,
and ten profile vectors that grew beyond their four inline slots. The
fixtures supply the arena, empty cleanup table, symbol index, and name ID.
[Memory-access ownership receipt](../evidence/intel-1.0.10072.1125/map-adder-annotations.json)

## Reconstruction 251 · Data access counts by object and section

`ReorderData` visits only functions with the memory-profile flag and
reads the typed annotation through Intel's name index. It accumulates
64-bit counts against each object's atomic root. An ordinary nested
object contributes to its enclosing root. A top-level jump table keeps
its own count, including accesses to its children. The recorded address
does not enter the aggregation.

The same walk produces separate totals by section name and attributes
null-object records to `Heap/stack`. The diagnostics also keep a
jump-table subtotal per section. All 144 replays matched, including
unflagged functions, absent and empty annotations, repeated records, and
a total above `UINT32_MAX`. The fixtures feed native MAPAdder records
alongside supplied jump-table and heap or stack records.
[Data access count receipt](../evidence/intel-1.0.10072.1125/reorder-data-counts.json)

## Reconstruction 252 · LEA filtering in memory profiles

The `skip-lea` option starts enabled. When `AngelFireMAPAdder` runs,
it skips `LEA16r`, `LEA32r`, `LEA64_32r`, and `LEA64r` before
examining their operands. When this option is disabled, all four
can record a `DATAat` reference to `.rdata`. They leave the object's
memory-access width and alignment unchanged in the tested cases.

All 288 native replays matched. Both MOV controls record their usual
widths in either mode. Enabling the option after a LEA has been profiled
leaves its existing annotation in place and adds no new record.
[LEA filtering receipt](../evidence/intel-1.0.10072.1125/map-adder-lea.json)

## Reconstruction 253 · Count-based data ranking

The default `reorder-data-algo` is `count`. Intel enumerates atomic
objects and top-level jump tables through the original section iterator.
The section filter compares descriptor fields as well as the name.
Separate descriptors with identical fields match. Changing an examined
flag field is enough to exclude a same-name descriptor.

Intel ranks positive counts by descending binary64 count per byte,
then ascending object size and source address. Objects with a zero or
missing count have their recorded size set to eight and follow the
hot prefix. A positive count on a zero-byte descriptor ranks first
in the tested cases. The original worker matched all 1,648 rows in
72 replays, including 16 orders long enough to exercise partitioning.
This checkpoint ends at the ranked list and its hot prefix boundary.
[Count-based data ranking receipt](../evidence/intel-1.0.10072.1125/reorder-data-rank.json)

## Reconstruction 254 · Function-based data ranking

The `funcs` strategy accepts functions with a known execution count and
profile quality exactly `1.0`. It reads the annotations in hot blocks
and collects distinct referenced objects. It excludes objects that
resolve to a function symbol. Each retained object credits its atomic
root with the function's execution count. Repeated references to the
same object count once per function. Distinct children of the same root
can each credit that root.

Intel sorts by descending function weight, descending access count per
byte, then ascending source address. The hot prefix ends at the first
zero function weight. A referenced object can enter that prefix with
zero memory-access count. All 392 replays matched across 3,136 ranked
rows, with zero and unknown execution counts, cold blocks, exact quality
checks, and wide weights. The fixtures supply typed profile records.
[Function-based data ranking receipt](../evidence/intel-1.0.10072.1125/reorder-data-functions.json)

## Reconstruction 255 · Data selection and output offsets

The placement worker takes the ranked hot prefix and admits movable,
non-jump-table atomic objects. It checks all aliases against exact
allowlist and denylist entries. A denylist match takes precedence.
The symbol and byte limits both default to `UINT32_MAX`. Intel aligns
each accepted object to its recorded alignment with a minimum of one
byte. Exceeding either limit ends selection at that object.

The native worker handed 220 objects and their verified offsets to the
writer boundary across 360 replays. The tests cover exact budget fits,
alignment padding, aliases, fixed and absolute objects, and the writer's
in-place flag. The original subobject query returns an empty range for
the tested movable root even with contained objects in the source index.
[Data placement receipt](../evidence/intel-1.0.10072.1125/reorder-data-placement.json)

## Reconstruction 256 · Packed data bytes and relocation offsets

Intel's section writer copies each selected object's source bytes to
the assigned output offset and fills alignment gaps with zeroes. It
resolves each source relocation to its atomic owner, adjusts the offset
by that owner's movement, and copies the rest of the relocation record.
Relocations inside an ordinary child follow the moved root. The native
filter drops jump-table relocations. Split-mode relocation output keeps
only moved objects, and the in-place flag also admits stationary objects.

All 72 native writer replays matched, covering 1,896 section bytes and
480 relocation records. Tests include repeated relocation offsets and
both modes. They begin at the count-ranking and placement workers and
use supplied section bytes and at least one retained relocation record.
[Data section writer receipt](../evidence/intel-1.0.10072.1125/reorder-data-writer.json)

## Reconstruction 257 · Empty relocation fallback

When the retained relocation tree is empty, Intel places a synthesized
relocation at the end of the packed contents and appends eight zero
bytes. The record uses the absolute symbol `Zero`, addend `0xDEADBEEF`,
and an architecture-dependent relocation type. The tested selector values
produce types `1`, `257`, and `2`.

The native replay creates the symbol and its address-zero object through
Intel's own registration routines. It also verifies reuse when the
symbol already exists. All 128 cases matched, including empty input,
discarded jump-table relocations, and layouts with no selected objects.
The fixtures supply a COFF MC context and its address-zero section.
[Empty relocation receipt](../evidence/intel-1.0.10072.1125/reorder-data-zero-relocation.json)

## Reconstruction 258 · Movement restrictions before ranking

For ordinary symbols, an object's end must fall strictly inside the
next object's extent for the scan to mark both immovable. The replay
distinguishes that crossing from adjacent objects and full containment.
Neighbor selection uses the filtered section iterator. The pass also
reports immovable objects whose flags were set before the scan.

Names beginning with `PG.` enter a separate prefix comparison. In the
zeroed-frame fixtures, the first comparison string contains the supplied
assembler prefix. Later comparisons can append that prefix again to the
temporary string. The receipt records each comparison and the resulting
flags. All 104 replays matched, clearing 80 movement flags.
[Data movement restriction receipt](../evidence/intel-1.0.10072.1125/reorder-data-movement.json)

## Reconstruction 259 · Driver section selection

The driver appends `.rdata` to the requested section list on each call,
even when `.rdata` is already present. It then checks jump-table mode.
Modes through `2` reach section selection. Modes `3` and `4` return
after logging the basic-support warning.

The `default` group queues uniquely named `.rodata`, `.data`, and `.bss`
sections in that order. Explicit names use the internal ELF section type
and flags. Checkpoint 699 verifies the format tag used by this check.
Missing or ambiguous names produce a warning. An explicit
unsupported section returns a fatal error object before placement.
All 480 native replays matched, with an empty function map and both
preallocated and growing option lists.
[Data section selection receipt](../evidence/intel-1.0.10072.1125/reorder-data-sections.json)

## Reconstruction 260 · Driver handoff to data placement

The driver runs the movement scan before selecting `count` or `funcs`
ranking. The split path registers `.rdata.hot`, gives it the output name
`.rdata`, and assigns `.bolt.org.rdata` as the original section's output
name. It passes the hot prefix to placement. The native constructor
copies the original source location and section attributes.

An in-place request with an immovable object takes the split path. When
every object is movable, Intel logs its in-place warning and still hands
the original section and the entire ranked list to placement, including
the zero-weight suffix. All 96 replays matched. This checkpoint ends at
the placement call with real ranked rows, names, and section descriptors.
[Data placement handoff receipt](../evidence/intel-1.0.10072.1125/reorder-data-handoff.json)

## Reconstruction 261 · Full data-ordering driver replay

The original driver now runs through section selection, both ranking
strategies, placement, byte emission, relocation updates, and a successful
return in one replay. The split cases preserve the original section
contents and relocation records while writing the packed output to the
registered section. An in-place request that takes the split path still
passes the in-place flag to the relocation writer.

All 128 replays matched the expected offsets, 3,204 section bytes,
208 relocation rows, and 76 synthesized `Zero` records. The fixtures
seed memory counts and typed function profiles. The native placement
statistics report the packed data length before the `Zero` bytes.
[Full data-ordering driver receipt](../evidence/intel-1.0.10072.1125/reorder-data-driver.json)

## Reconstruction 262 · Scheduled MAPAdder pass

`AngelFireMAPAdder` enters the shared function scheduler with mode `2`.
With the original serial default, the scheduler visits functions in
source-address order. The pass creates annotations through the native
arena and increments its modified-function count once per function
with a recorded access. Empty functions and empty profiles contribute
zero to that count.

All 100 replays matched, with 160 function visits and 48 access records.
They cover an empty scheduler, unknown counts, exact section matching,
and counter wraparound. The fixtures supply decoded functions and the
symbol index. Timing scope and diagnostic formatting use runtime shims.
[Scheduled MAPAdder receipt](../evidence/intel-1.0.10072.1125/map-adder-pass.json)

## Reconstruction 263 · MAPAdder through reordered section bytes

On the same native context, Intel's scheduled MAPAdder resolves decoded
RIP-relative references and creates typed access records, then
ReorderData consumes those records and writes packed bytes and moved
relocations. The two ranking strategies differ on cold blocks. A
cold-only object can carry a positive memory count and move under
`count`, while the same object stays out of the hot split under `funcs`.

For the tested ordinary MOVs, an object with zero alignment takes the
first observed access width. Intel's alignment query returns one for
these opcodes, so a subsequent wider access preserves that choice.
Starting with alignment one keeps the objects byte-packed. The initial
alignment and the original visit order both affect the emitted bytes.

All 128 cases matched, covering 1,152 native access records, 4,360
packed bytes, and 332 relocation records. The replay starts with decoded
functions, a name index, and source section bytes. It also checks the
original section totals, including counts that accumulate past 32 bits.
[Data pass pipeline receipt](../evidence/intel-1.0.10072.1125/reorder-data-pipeline.json)

## Reconstruction 264 · Full dispatcher sequence and cleanup

Intel's native dispatcher runs 13 sites with constructor defaults, 23
with all gates enabled, and only branch fixup with all gates disabled.
It consumes a returned error and continues to later passes. SplitFunctions,
ReorderFunctions, and AlignerPass also issue their own generic failure
messages. A MAPAdder error still reaches ReorderData. The dispatcher
destroys the MAPAdder object after the reordering object and retains
the branch fixup object through final cleanup.

When indirect call promotion runs, the dispatcher copies the low byte
of `Settings::StaticBT` into the relativizer setting before invoking
the pass. The same setting byte controls the later Serialize gate.
The native callback registered for the relativizer returns immediately.

All 78 cases matched, covering 1,629 pass calls and destructor runs,
615 consumed errors, and 144 failure messages. The replay uses the
original constructors and empty-state destructors. It supplies pass
results, an empty startup profile list, and allocation and logging
callbacks.
[Dispatcher sequence receipt](../evidence/intel-1.0.10072.1125/pass-sequence.json)

## Reconstruction 265 · Reordered data in the image writer

Both dispatch sites in the original translation routine lead to the
same image writer. With data ordering enabled, the writer looks up the
internal section name `.rdata.hot`. It sets the hot-data base to the
initial address and rounds the code start after the section bytes up to
the system page size. A later writer stage appends the actual packed
bytes to the image buffer and zero-fills to a page boundary.

The native replay uses sections produced by the two original data
passes, including an in-place request that falls back to a split.
It also covers the in-place case with no hot section, the data gate,
existing output bytes, and buffer growth. All 96 cases matched,
including 1,080 bytes of reordered data and 221,924 final buffer bytes
with prefixes and padding. The writer stages use the default
`ReduceBTMemorySize` setting and supplied system page sizes.
[Data image writer receipt](../evidence/intel-1.0.10072.1125/reorder-data-image-writer.json)

## Reconstruction 266 · Retargeting references to moved data

The original writer resolves the operand symbol through the source
name index and requires the source output name `.bolt.org.rdata`
and destination internal name `.rdata.hot`. For an eligible MOV,
it adds the object's packed offset to the hot-data base, interns a
`NewDataAddressAt0x` symbol with that address, and replaces the
instruction's symbolic operand. Repeated uses share the symbol.
The writer also registers the target address and source object
for later fixup handling. LEA takes a separate exit.

Across 24 replays, Intel examined 288 operands, rewrote 108, and
created 36 symbols. The data placements and decoded operands come
from the original data passes. The replay checks both visit orders
and addresses above 4 GiB, with a supplied emitted-section descriptor.
[Moved data symbol receipt](../evidence/intel-1.0.10072.1125/reorder-data-image-symbols.json)

## Reconstruction 267 · RIP-relative fixups for reordered data

Intel's encoder consumes the retargeted MOV operands and produces
four-byte fixups with addend `-4`. The writer binds each fixup to
the instruction field after the page-aligned code start. It writes the
displacement to the packed data address and uses the moved-symbol
map to emit a relocation relative to the new image base.

The replay matched 216 native instructions and 216 relocation rows
across 36 layouts, including addresses above 4 GiB. Disassembly
confirmed the operand widths and addresses. Executing each emitted
load returned the expected packed bytes. The fixtures supply initial
code offsets and the same-fragment assembler callback.
[Moved data fixup receipt](../evidence/intel-1.0.10072.1125/reorder-data-image-fixups.json)

## Reconstruction 268 · Original section extent with memory reduction disabled

With `ReduceBTMemorySize` disabled, the native writer consults the
original image twice when a hot section exists. It uses the exact
`.rdata` match to reserve the code start and to extend the output
buffer with zeros through the original section's page-rounded
extent. A missing match leaves sizing based on the packed hot data.

All 80 cases matched, including 40 section queries and 344,164
output buffer bytes. They cover exact and partial pages, missing
sections, both memory-setting values, and an in-place layout. The
fixtures supply parsed section records at the file-open boundary.
Section lookup, size arithmetic, buffer growth, and reader cleanup
execute the original instructions.
[Original section extent receipt](../evidence/intel-1.0.10072.1125/reorder-data-full-image-extent.json)

## Reconstruction 269 · Compiled application presets

The pinned DLL constructs 57 application keys. Twenty-two entries
carry callbacks, spanning 15 distinct routines. Initialization
publishes the options object before invoking a selected callback,
which lets it change the constructor settings used by the dispatcher.

The native constructor produced the expected names and pointers for
all 57 rows. The native lookup helpers lower ASCII case for hashing
and equality, and compare the full key. All 285 hashes and 285
equality comparisons matched. The replay uses the compiled keys and
supplies allocation, byte movement, and ASCII lowercase services.
[Application preset receipt](../evidence/intel-1.0.10072.1125/application-presets.json)

## Reconstruction 270 · Settings written by application callbacks

All 15 compiled callbacks ran against independently prepared options
using Intel's 103-name index. Their assignments cover module lists,
executable exclusion, profile and function filters, thread placement,
parallel execution, and explicit function exclusions. The shared
Cyberpunk preset disables hot-thread pinning. The Naraka preset
replaces the module list and enables executable exclusion and
speculative filtering. The dedicated test callback also writes its
test options and persistent-storage setting.

All 60 replays matched, with 112 value changes across constructor
defaults and preconfigured states. The receipt records the exact
assigned values, including assignments equal to a constructor value.
The fixtures supply the option objects and name index. Intel's
callbacks perform the string and vector updates.
[Application override receipt](../evidence/intel-1.0.10072.1125/application-overrides.json)

## Reconstruction 271 · Numeric configuration exports

The native constructor creates two numeric registrations.
`0xfffffd89` selects `PinnedThreadAffinity` and `0xfffffd8a` selects
`TargetImageList`. `SetIbtConfig` looks up the numeric entry, resolves
its qualified name through the settings index, then calls its typed
setter. All 103 compiled switch entries select the option slot recorded
in that index. `SetIbtConfigProxy` reads a four-byte ID followed by
the same NUL-terminated text.

The native constructor and both exports matched in 49 cases. The
native affinity setter rejects empty input and preserves the stored
mask. The native module setter accepts empty input and clears the
list. Nonempty dispatch cases record the selected setter and text
with a fixture at the setter boundary. The receipt records returns
for success, unavailable settings, a null proxy argument, an unknown
ID, and setter rejection.
[Numeric configuration receipt](../evidence/intel-1.0.10072.1125/config-exports.json)

## Reconstruction 272 · Profiles shipped with the Intel package

The installer supplies 32 `BTF0` profiles. The MSI File table connects
each installed GUID filename to its cabinet member. Every profile has
version word 1 and names one exact module. Thirty carry a GUID and a
64-bit age field. The other two carry a 64-byte identity with
two one-byte fields.

The packaged trace agent's native verifier accepted all 32 profiles.
The independent reader and the native verifier agreed on every
module table, identity table, and record vector offset. The two
vectors contain 3,271,049 records of 32 bytes and 3,689,417 records of
40 bytes. The extra word in the 40-byte records is bounded by the
preceding count in every shipped row. The agent uses the same verifier
when preparing a GetTrace response. The receipt preserves exact
file hashes, module identities, and representative row values.
[Package profile receipt](../evidence/intel-1.0.10072.1125/package-btf0.json)

## Reconstruction 273 · Trace-agent response and translator client

The shipped trace agent rebuilds the verified profile as a nested
table in a `GTR0` GetTrace response. The translator's native SDK client
checks the response type and identifier, verifies the nested profile,
and returns the response table to its caller.

The agent wrote and the client accepted responses for all 32 shipped
profiles. Each response preserved the version, module name and identity,
and both record vectors. The comparison checked all 6,960,466 records
byte for byte, including the extra word in the 40-byte records. The
receipts include the original profile and generated response hashes.
The replay supplies the request identifier and in-memory message
objects at the transport boundary.
[Trace response receipt](../evidence/intel-1.0.10072.1125/package-trace-response.json)

## Reconstruction 274 · Module name and image identity matching

The translator resolves a profile module by case-insensitive basename.
It then checks the identity of the loaded image. One path reads the AMD64
PE debug directory, requires an RSDS record, and matches the GUID and age.
The PE age is read as 32 bits and compared against the full 64-bit profile
field. The other path requires descriptor bytes 2 and 3, a length of 64,
and an exact byte comparison against the image fingerprint.

All 160 name lookups and 222 identity decisions matched on the shipped
module tables. The replay supplies loaded-module lookup and file mapping
for synthetic PE files. It supplies the digest result to the fingerprint
path. It exercises the native comparison, including rejection for an
unavailable module or mismatched GUID, age, fingerprint, or descriptor.
[Profile identity receipt](../evidence/intel-1.0.10072.1125/package-profile-identity.json)

## Reconstruction 275 · Branch and range record attachment

Both record formats start with two 32-bit module indices and two 64-bit
image-relative addresses. The 40-byte branch record then carries Count
and Miss. The 32-byte range record carries Count. The native readers add
the base for each endpoint and admit a record when either index matches
the current module and either address falls within the selected section.

The branch reader builds outgoing and incoming maps. Duplicate edges
add Count in both maps. In the outgoing map, a known Miss replaces an
unknown value and later unknown values are ignored. The incoming map
adds the raw Miss words. Range records are appended in their input
order, including duplicates.

The model matched 69 cases against the native readers and tree
insertion routines. Those cases include 4,096 distinct rows sampled
from the 32 shipped profiles, each checked against two section extents.
Constructed rows exercised cross-module addresses, section boundaries,
out-of-range module indices, duplicate edges, and unknown Miss values.
[Profile record model](../reference/profile_records.py) · [Native attachment receipt](../evidence/intel-1.0.10072.1125/package-profile-records.json)

## Reconstruction 276 · Translation handoff and per-module frequency

The original caller starts with `TargetExeFuncFreq`, whose constructor
default is 20. It searches `TargetImageList` and `TargetImageFuncFreq`
in parallel. The first case-insensitive name match with a frequency
entry supplies the override. The default frequency vector is empty.

The caller passes the attached profile and the selected 32-bit frequency
through the native `Translator` vtable. The translator increments the
profile owner's reference count and stores the profile and frequency in
the translation input. All 160 handoffs matched, using records from all
32 shipped profiles. The fixtures supply settings and a prepared
translator object. The branch maps and range records come from Intel's
native attachment routines.
[Translation handoff receipt](../evidence/intel-1.0.10072.1125/package-translation-handoff.json)

## Reconstruction 277 · Function discovery and exact edge counts

With an attached profile, the translator lazily indexes the incoming
branch destinations. A candidate reaches decoding when that index has
an address within its closed address interval. An empty profile skips
the candidate. With no profile, this gate admits it. The index uses the
destination keys, so an edge with a stored Count of zero still contributes
its destination.

The outgoing edge query requires exact source and target matches and
returns the stored 64-bit Count. A missing edge returns zero. Its
translator caller uses the count when populating a successor record.
The original discovery gate and query matched 296 candidate decisions
and 4,136 edge lookups, including shipped branch records, zero and
unknown counts, and both candidate boundaries.
[Profile discovery and count receipt](../evidence/intel-1.0.10072.1125/package-profile-queries.json)

## Reconstruction 278 · Count writes during graph construction

The native builder reads an exact outgoing Count for marked decoded
instructions when a profile is attached. It stores the full word and
raises the associated maximum when the Count is greater. With no
profile, the native continuation writes zero. The successor path
searches a pointer-keyed group and writes Count to the first
record whose destination object matches. Distinct destination objects
with the same address keep their own records.

All 360 instruction checks and 144 successor checks matched. They
covered the native edge maps from the shipped profiles, zero and
unknown Counts, Counts above 32 bits, and missing edges. Empty
successor groups and groups without the destination object reached the
original diagnostic entry. The fixtures supply decoded instruction and
successor objects. Intel's native reader supplies their edge Counts.
[Graph count receipt](../evidence/intel-1.0.10072.1125/package-graph-counts.json)

## Reconstruction 279 · Incoming Count sums and block maxima

Before decoding an instruction, Intel looks up its address in the
incoming branch map. It adds the Count words for that destination and
raises the block maximum when the sum is larger. The vectorized path
processes eight counts at a time and handles the remaining counts in
the scalar tail. The sum wraps at 64 bits. The same maximum can be
raised by an exact outgoing Count during instruction construction.

All 6,915 replays matched, covering records from the 32 shipped
profiles, every tested vector tail, empty lookups, duplicate edges,
and sums that wrap. The extended instruction replay also verifies the
zero write on the no-profile path, including the continuation after
the branch recorded in checkpoint 278.
[Block count receipt](../evidence/intel-1.0.10072.1125/package-block-counts.json)

## Reconstruction 280 · Branch-site marking before optimization

One translator call enters the native dispatcher with a zero mode
byte. The dispatcher finds each sampled source address's containing
function, scans the blocks for their last non-pseudo instructions,
and sets a function flag when an original instruction offset matches
the sample exactly. A missing offset uses zero. The alternate
translator call attaches hardware data first and enters the
dispatcher with mode byte 1, skipping the marking scan.

All 64 cases matched. The replay used trees from the original branch
record reader and Intel's native tail-instruction and offset helpers.
The fixtures supply function extents, decoded instructions, and the
pseudo classification. The checks establish the exact function start
and end boundaries and retention of existing flags.
[Dispatch profile mark receipt](../evidence/intel-1.0.10072.1125/dispatch-profile-marks.json)

## Reconstruction 281 · Count and Miss on BOLT successors

`UseRawProfilingDataForLLVM` defaults to 1 and selects the native
raw-profile path. For each successor, that path uses the last
non-pseudo instruction's original address as the source and the
destination block's original address as the target. It adds the
outgoing Count and writes the outgoing Miss. A missing edge adds
zero and writes zero. Repeated successor pointers resolve to the
first matching slot.

All 134 cases matched across 270 successor slots. They include raw
data from the 32 shipped profiles, repeated destinations, missing
edges and offsets, and the unknown Miss word. The fixtures supply the
decoded blocks and their initial counters. Intel's record reader
builds the profile maps used by the native edge writer.
[Successor profile receipt](../evidence/intel-1.0.10072.1125/package-successor-profiles.json)

## Reconstruction 282 · Profile counts for paired branch tails

The original raw-profile writer checks the penultimate instruction
when a block contains at least two decoded instructions. If the
instruction is a branch without a tail-call annotation, Intel resolves
its symbol through the function's block map and adds the earlier
edge's Count to the first matching successor. The ordinary final
instruction then adds its Count and determines the successor's final
Miss. A missing final edge writes zero Miss. With the raw option set
to zero, Intel transfers control to the alternate profile route.

All 240 replays matched across 720 successor slots, including a
colliding symbol, absent symbols, missing original offsets, tail
calls and single-instruction blocks. The fixtures supplied the
decoded instructions, branch classification and symbol results.
[Paired branch profile receipt](../evidence/intel-1.0.10072.1125/raw-branch-pairs.json)

## Reconstruction 283 · Alternate profile counts on CFG edges

With raw profiling disabled, Intel's alternate edge writer reads the
matching decoded edge and clamps a signed Count of zero or less to
zero. It maps the original addresses to blocks by checking both
half-open extents. Different addresses within a single block are
skipped. An edge from an address to itself can contribute to a
self-loop. If the destination is a CFG successor, Intel adds Count to
the first matching slot using 64-bit arithmetic. The slot's Miss
value is preserved.

The native edge writer and block lookup matched 841 replays, including
5,400 successor slots. The fixtures provide the alternate edge
records and the decoded CFG. They cover gaps, missing successors,
duplicate successors, signed count boundaries and both scalar and
SIMD successor scans.
[Alternate edge profile receipt](../evidence/intel-1.0.10072.1125/alternate-profile-edges.json)

## Reconstruction 284 · Function and entry-block execution counts

Intel looks up incoming branches at the function's exact start
address. The entry block receives the sum of all their Counts.
The function receives a separate sum from sources outside its
half-open original address range. Both sums use 64-bit arithmetic.
Without an exact incoming record, Intel clears an unknown function
Count to zero and preserves a known Count and the entry block's
prior Count. A matching record with zero Count still writes both
fields.

The original profile reader supplied the incoming trees for 1,290
native replays across 32 shipped profiles and constructed cases.
The fixtures provided function extents, the entry block and prior
counts. Cases included internal and external edges, missing start
addresses, duplicates, wraparound and the unrolled Count loop.
[Entry profile Count receipt](../evidence/intel-1.0.10072.1125/package-entry-profile-counts.json)

## Reconstruction 285 · Shipped profiles through call target selection

The outgoing trees produced by Intel's BTF0 reader feed the original
instruction matcher directly. Indirect transfers receive `CallProfile`
rows with the merged Count and zero Miss. Direct calls and unconditional
tails receive a summed Count. Conditional tails receive the summed
taken Count and zero mispredictions. The original promotion collector
then consumes the attached indirect call rows. `icp-for-original-call`
controls whether that collector includes nonzero unresolved addresses.

All 1,592 instructions matched across inputs from the 32 shipped
profiles and constructed controls. This included 531 indirect profile
rows and 330 handoffs to the original promotion collector. The replay
maps the native tree bytes at their original fixture addresses. The
fixtures provide decoded instructions, symbol maps and the annotation
arena.
[Transfer profile and target selection receipt](../evidence/intel-1.0.10072.1125/package-transfer-profiles.json)

## Reconstruction 286 · Transfer targets and dispatcher marks

The decoder checks the outgoing profile at the exact address of the
transfer. If all recorded targets lie outside the half-open function
extent, it skips adding the source to the dispatcher's address set.
An internal target or a missing source profile takes the path that
records the source, unless the decoder already knows that address.
A separate set records the following instruction address if it is
below the function end.

The dispatcher consumed the address set created by the original
decoder and marked a function when a recorded source matched a block
tail. Its alternate entry skipped the mark scan. All 120 source
classifications and 240 dispatcher handoffs matched. The fixtures
provided decoded transfers, function extents and the known-address
registry. Intel's profile reader built the outgoing vectors.
[Transfer boundaries and dispatcher marks receipt](../evidence/intel-1.0.10072.1125/raw-target-boundaries.json)

## Reconstruction 287 · Hardware profile passes over decoded functions

Intel's hardware profile worker visits the ordered function tree three
times. It attaches branch profiles to instructions in eligible functions
on the first pass. The function exclusion byte skips this pass alone.
The second pass computes entry-block and function counts for every
function. The third pass calls the downstream finalizer in the same
tree order, including functions skipped by the first pass. An empty
tree returns immediately.

The full worker replay matched 270 instruction checks, 90 function
counts and 90 finalizer calls across 30 multi-function cases. Tests
used native profile trees with exact, adjacent and absent source
records, and varied which functions were excluded. Fixtures provided
the decoded CFG and recorded finalizer calls at the worker boundary.
[Function profile walk receipt](../evidence/intel-1.0.10072.1125/profile-function-walk.json)

## Reconstruction 288 · CFG count initialization before flow repair

The native count preparation requires a known function Count and
profile quality of exactly `1.0`. An invalid profile clears block
counts and both successor words. With valid quality and the branch
profile bit set, Intel initializes the primary and additional entry
blocks and the specially flagged blocks from their known counts. It
zeros the other seeds and adds known incoming edge counts to every
destination except the primary entry. The sum uses 64-bit arithmetic.
The `fix-func-counts` option can raise a zero function Count to one.

All 864 native replays matched across 4,320 block counts and 6,048
successor slots. Cases cover missing profile counts, NaN quality,
duplicate edges, additional-entry lookup collisions and Count
wraparound. This replay ends before the next flow repair stage.
[CFG count initialization receipt](../evidence/intel-1.0.10072.1125/profile-count-initialization.json)

## Reconstruction 289 · Repairing a zero edge Count from a NOP annotation

After count initialization, Intel checks blocks with one decoded
instruction, one successor and a known nonzero block Count. The
instruction must carry the registered `NOP` annotation. A qualifying
edge with zero Count receives the block Count, and Intel adds the same
amount to the destination block with 64-bit arithmetic. The edge's
Miss value is preserved. An unknown edge Count does not take this
repair path.

All 2,160 cases matched, including 16 repairs. An annotated MOV
and an annotated x86 NOP both qualify in the single-instruction
case. A bare x86 NOP and a two-slot block with a trailing pseudo
keep the original edge Count. The native replay starts at count
initialization and uses Intel's annotation lookup and x86 descriptors.
[NOP annotation flow receipt](../evidence/intel-1.0.10072.1125/profile-nop-flow.json)

## Reconstruction 290 · Default block Count repair

Intel enables `fix-block-counts` by default. It raises the source and
destination block Counts to at least the Count of each known nonzero
edge. It also raises a block Count to the maximum registered `Count`
annotation on a call or a conditional or unconditional tail call.
Edge Counts treat all ones as unknown. The call annotation path
compares all 64 bits as an unsigned value. The constructor defaults
for `fix-func-counts` and `infer-fall-throughs` are both disabled.

All 1,080 native replays matched across 3,240 block counts and 3,240
successor slots. They exercised the native call classifier, Count
annotation lookup, missing names, edge sum wraparound and the
option-off path. This repair preserves both successor words.
[Block Count repair and option receipt](../evidence/intel-1.0.10072.1125/profile-block-count-repair.json)

## Reconstruction 291 · Optional fall-through count inference

With `infer-fall-throughs` enabled, Intel subtracts the accounted
flow from the block Count and floors the result at zero. Accounted
flow is the 64-bit sum of known successor Counts, landing-pad
Counts and the conditional tail's `CTCTakenCount`, when present.
For a block with one or two successors, it writes the residual to a
zero-count final successor, sets its Miss to unknown, and adds the
residual to the destination block. Plain unconditional jumps and
indirect jumps skip the write. A marked direct tail remains eligible.

The original worker matched 1,368 cases and 2,280 successor slots.
It wrote 540 edges, including zero residuals. Two native graph
walks also verified that inferred counts propagate in CFG storage
order. The option defaults to disabled in this DLL.
[Fall-through inference receipt](../evidence/intel-1.0.10072.1125/profile-fall-through.json)

## Reconstruction 292 · Original offsets after profile finalization

The finalizer dispatches three work units in order for an eligible
function with blocks. It then clears a temporary vector and removes
the original-offset annotation from every instruction except the
last non-pseudo instruction in each block. A block containing only
pseudos retains no original offsets. The scan preserves all offsets
when `enable-bat`, `keep-offset`, `instrument` or either of two
per-function preservation bytes is set. The three options default
to disabled.

The original scan matched 672 cases across 1,848 instructions. It
removed 104 offsets, retained 904, and released 504 temporary
allocations. The fixtures recorded the three internal calls at
their entries and supplied decoded blocks and allocation services.
[Original-offset finalizer receipt](../evidence/intel-1.0.10072.1125/profile-offset-cleanup.json)

## Reconstruction 293 · Outlining conditional tail calls

Intel creates a `TC` block for a conditional tail call and retargets
the original conditional branch to it. The new block contains a
direct tail jump to the original callee and receives the original
instruction's offset when available. Intel clears the conditional
tail marker and that offset from the source instruction. It places
the new edge first when the branch has an existing fall-through.

With a known function Count and profile quality of `1.0`, the new
block and edge take `CTCTakenCount` and the edge takes
`CTCMispredCount`. An absent annotation contributes zero. Without
valid profile quality or a known function Count, the new profile
words are unknown. All 720 replays matched, including 360 outlined
tails. The native builders produced the instructions and edges.
This replay ends with the original pending block vector populated.
[Conditional tail outline receipt](../evidence/intel-1.0.10072.1125/profile-conditional-tail.json)

## Reconstruction 294 · Placing outlined tail blocks in the layout

Intel appends the outlined blocks to the function's owned block list
in the order it discovered them. In the layout, it inserts them just
after the original last owned block. The two lists can have different
orders. Intel refreshes the ownership and layout ordinals and the
fragment membership before releasing the temporary block list.

All 63 native runs matched, including 99 adopted blocks. The replay
executes the outliner and adoption together on single-fragment graphs
with reordered layouts, multiple tails and independent storage growth
in each list.
[Conditional tail layout receipt](../evidence/intel-1.0.10072.1125/profile-conditional-tail-layout.json)

## Reconstruction 295 · Branch and return cleanup after profiling

The finalizer removes the last non-pseudo instruction when it is a
conditional branch and the block has one CFG successor. It preserves
the successor profile and any trailing pseudos. A reachable block
with no successors and no exception-related markers can receive an
explicit `RET64` when its last real instruction is neither a
terminator, a call or tail call, nor `INT3`.

All 1,056 replays matched, including 32 removed branches, eight
inserted returns and four cases requiring instruction-vector growth.
The original x86 descriptors distinguish conditional branches from
jumps and identify terminators. The fixture supplies decoded CFGs
and uses the ordinary terminator option path.
[Branch and return cleanup receipt](../evidence/intel-1.0.10072.1125/profile-branch-cleanup.json)

## Reconstruction 296 · Connected profile finalizer

All three original finalizer workers now execute together in the
replay. The tail outliner changes the CFG and transfers profile
weights. The count worker processes that resulting graph. The cleanup
worker removes redundant conditionals and inserts a return before
the final offset scan chooses which offsets to retain.

All 96 graphs matched after 288 original phase calls. Cases include
outlining with and without a fall-through, invalid profile quality,
missing and zero tail counts, and both values of `keep-offset`. The
fixtures supply the decoded graph, attached tail profile and assembler
services. Native instructions perform all graph and profile changes
on this path.
[Connected profile finalizer receipt](../evidence/intel-1.0.10072.1125/profile-finalizer-pipeline.json)

## Reconstruction 297 · Jump-table weights from finalized CFG edges

Intel resolves the table from the last non-pseudo instruction's
table-address annotation. A table's total adds every outgoing Count
using 64-bit arithmetic. When `indirect-call-promotion` is at least
2 or `jump-tables` is at least 4, Intel also walks the selected
subtable. It resolves each label to a CFG block and adds the first
matching edge's Miss and Count to that entry's two words. Duplicate
labels keep separate entry slots. The `all` promotion default enables
entry-level collection with the default `basic` jump-table setting.

All 2,016 replays matched across 3,840 entry slots, plus two
extended-coverage controls. The replay covers interior annotations,
subtable limits, missing labels, duplicate CFG edges and unknown
profile words. The fixtures supply the decoded branch and table
registry.
[Jump-table Count receipt](../evidence/intel-1.0.10072.1125/profile-jump-table-counts.json)

## Reconstruction 298 · Default treatment of terminal traps

Intel enables `terminal-trap` by default. The terminator classifier
then accepts the seven x86 descriptors marked as traps, including
`TRAP` and all six `UD1` forms. Those instructions end a leaf block
without an inserted return. `INT3` has its own explicit check.

The replay checked all seven descriptors and four control opcodes
in 88 cases with both option values. The connected finalizer replay
now seeds the verified default and produces the same 96 output
graphs in its existing cases.
[Terminal trap option receipt](../evidence/intel-1.0.10072.1125/profile-terminal-trap.json)

## Reconstruction 299 · Function admission with shipped range data

The native translator frame now carries shipped range rows and the
selected module frequency directly into function discovery. At this
gate Intel admits a candidate when the incoming branch tree contains
a destination inside its closed address interval. A zero Count still
supplies that destination. The range-only inputs skip the candidate,
and the same candidate decisions hold for all four tested frequency
values from zero to the maximum 32-bit value.

All 2,560 discovery decisions matched across 640 native handoffs
using range rows from the 32 shipped profiles. The replay supplies
candidate extents and constructed branch controls and ends at the
function-decoding admission decision.
[Function admission receipt](../evidence/intel-1.0.10072.1125/package-function-admission.json)

## Reconstruction 300 · Range records become outgoing CFG counts

The translator reads the attached range vector after building its index of
decoded functions. It resolves both addresses to blocks in the same function
using half-open extents. It walks from the first block to the last in decoded
block order and looks for each adjacent block in the current block's successor
group. One missing successor discards all pending edges for the record.

For a complete path, the original edge writer adds the range Count to each
outgoing edge. Each pair uses the branch origin of the source block and the
start address of the destination block. Existing Miss values survive, and new
edges get the all-ones unknown Miss. The incoming tree stays unchanged. The
native replays covered a zero Count, count overflow, address gaps, and both
scalar and vectorized successor searches.

The audit feeds one range row from each of the 32 shipped profiles into the
original record reader and native translator handoff, using constructed
decoded functions and successor groups. All 98 runs matched, with 109 range
visits and 133 edge writes. The temporary edge lists were freed in complete
and rejected paths.
[Range expansion receipt](../evidence/intel-1.0.10072.1125/package-ranges-to-edges.json)

## Reconstruction 301 · Range-derived counts reach decoded blocks

The translator reads the expanded profile and puts the Count for each
source and destination pair into its decoded successor record. Missing
pairs produce zero. It raises each source block's Count to the unsigned
maximum of its existing Count and the sum of its outgoing edge Counts,
then uses each edge Count to raise both endpoint blocks. The sum wraps at
64 bits. An all-ones Count participates in the sum and acts as the largest
unsigned value in the per-edge comparison.

One native replay runs from the attached range vector through both block
updates with constructed CFGs. The 99 runs cover 265 successor records
and 302 block counts, with data from all 32 shipped profiles. In the
branching control, range expansion raised two edge Counts to 8 and 12.
The first block reached 48 by summing its two outgoing edges. A later
block's sum wrapped to zero, then its all-ones edge raised both endpoints.
[Decoded graph counts receipt](../evidence/intel-1.0.10072.1125/package-range-counts.json)

## Reconstruction 302 · Frequency threshold after decoded graph repair

The later function filter reads the global `TargetExeFuncFreq`, whose
default is 20. A function needs at least one decoded block Count strictly
above the threshold. Native code sign-extends the 32-bit setting and
compares it with unsigned 64-bit Counts. A nonempty `FuncsToBeOptimized`
address list also requires an exact function start match. Excluded starts
enter a removal queue. With `DebugFunctionDiscovery` enabled, the filter
passes the excluded function extent and reason 11 to the debug worker.

The original handoff carried four different `TargetImageFuncFreq` values
into the translator frame. The queued functions were identical for all
four values when the global setting and address list matched. In all 32
shipped range witnesses, the complete path qualified one below its Count
and was excluded at equality. The incomplete path stayed below the gate.

The audit covered 2,688 decisions in 384 native runs. It supplies the
parsed address list and stops at the completed removal queue.
[Decoded function filter receipt](../evidence/intel-1.0.10072.1125/package-decoded-function-filter.json)

## Reconstruction 303 · Parse and rebase allowed function addresses

Intel splits `FuncsToBeOptimized` on ASCII spaces and parses an unsigned
hexadecimal prefix from each token. The address vector preserves token
order and duplicates. Intel adds the loaded code address from the
translator context and subtracts `0x140001000` with 64-bit arithmetic.
The result is compared with the exact decoded function start. An empty
vector leaves selection to the Count threshold.

The native replay runs the tokenizer, integer parser, rebasing loop and
function filter for two loaded code addresses. It matches 34 parsed
addresses and 112 function decisions across 28 input strings. Four
additional runs reach the original error routes for a token with no
hexadecimal digits or a value above the 64-bit maximum. The replay
supplies the loaded code address, decoded CFGs and C runtime state.
[Function address list receipt](../evidence/intel-1.0.10072.1125/function-address-list.json)

## Reconstruction 304 · Remove excluded functions from the native index

The translator consumes the exclusion queue in order. It destroys each
excluded decoded function, its CFG and its owned instructions, then
erases the function start from the ordered index. It releases the copied
address-list string and both temporary address vectors before the next
walk over the surviving index.

The native destructor and tree erase ran in 29 cases. They removed 76
functions, retained 37 and released 2,346 allocations as expected. The
surviving functions kept their original graph objects, and the index
preserved its red-black tree invariants. The audit supplies decoded
objects and records each allocation and release.
[Filtered function removal receipt](../evidence/intel-1.0.10072.1125/filtered-function-removal.json)

## Reconstruction 305 · Reconcile decoded extents against exception data

`UseEHDataForDiscovery` defaults to on. The translator records the
resulting exception-derived starts and ends in a separate index. Its
later reconciliation clears an existing exclusion flag when the decoded
start and end match that index exactly. With two or more records, functions
without an exact start can acquire the flag from an overlapping range or
the decoded descriptor's `+0x9a` byte.

For an unflagged exact start, a one-byte shortfall leaves the size alone.
On the remaining size discrepancies, `DoSpecFilter` can set the flag.
With the size guard clear, Intel checks the bytes at the exception-derived
end for `RET`, a short or near `JMP`, or a near `CALL` followed by `NOP`
or `INT3`. A matching terminal pattern adopts that extent, including
shrinking an overlong decoded extent in the control.

The audit supplies the decoded descriptors, exception index and terminal
bytes. In 1,706 native cases it verified 66 size changes and 190 new
flags. `DoSpecFilter` defaults to off. `DoFilterUnSafe` defaults to on and
consumes the flag in the next stage.
[Function boundary reconciliation receipt](../evidence/intel-1.0.10072.1125/function-boundary-reconciliation.json)

## Reconstruction 306 · Remove functions flagged by boundary reconciliation

After the Count filter and boundary reconciliation, the default-on
`DoFilterUnSafe` pass queues every decoded function with a nonzero
exclusion flag. It destroys each queued graph and removes its start from
the surviving index. `DebugFunctionDiscovery` passes reason 13 and the
reconciled extent to the debug worker for each queued function.

The original pipeline matched 144 decisions in 24 runs and removed 26
functions during this pass. A decoded function restored to an exact
exception extent survived when `DoSpecFilter` was off. Enabling that
option flagged the same size discrepancy and removed that function
with `DoFilterUnSafe` on. The replay supplies the exception-derived
index and starts the debug worker with an empty address index.
[Unsafe function filter receipt](../evidence/intel-1.0.10072.1125/unsafe-function-filter.json)

## Reconstruction 307 · Module-specific speculative filter signatures

When `DoSpecFilter` is enabled, Intel calls a worker that constructs
seven function signatures. The exact names `GameAssembly.dll` and
`GameAssembly_Super.dll` select the same six signatures. `FC_m64d3d12.dll`
selects the seventh. Case changes, a path prefix, and unlisted names
selected none in the native replay.

Each signature records an exact function length and a maximum rebased
start of `0x141000000`. The 74-byte function rule contains 69 bytes of
pattern data. The catalog receipt gives each rule's segment count and
digest. All 20 cases returned through the original worker and released
its temporary catalog allocations.
[Speculative filter catalog receipt](../evidence/intel-1.0.10072.1125/speculative-filter-catalog.json)

## Reconstruction 308 · Speculative signature matching and removal

The original worker checks the rebased start against the inclusive
address limit and requires the exact function length. It compares the
signature segments in order, advancing over each segment whose pattern
starts with the near `CALL` opcode. The replay changed every byte of
those segments, including the candidate opcode, and kept the match. The
five trailing bytes outside the first rule's pattern also stayed unchecked.

For each rule Intel removes the first matching function in address order.
The later byte-identical candidate survived each duplicate control. The
native worker evaluated 80 candidates in 21 runs, with 32 removals and
4,353 recorded comparisons. The audit supplies function bytes in emulator
memory and verifies the surviving function index and allocation ownership.
[Speculative signature match receipt](../evidence/intel-1.0.10072.1125/speculative-filter-matches.json)

## Reconstruction 309 · Nearby addresses suppress the writer's thunk bit

The thunk overlap filter looks up the first indexed address strictly
above a function start. An address within the next four bytes marks the
function no-thunk. An address at the start or exactly five bytes away
leaves the existing mark alone. The original count reports candidates
that meet the interval test, including candidates with an existing mark.

The image writer reads that mark from the same decoded function index.
A marked function or a writer size below five clears the eligibility bit,
including with `AlwaysThunk` enabled. With both thunk options at their
default zero values, the writer's own marker or a count of at least two
at `+0x418` can pass the remaining check.

The replay supplies the original address set and writer descriptors. It
verifies nine marking runs and 1,152 writer decisions up to the eligibility
bit passed to the output routine.
[Thunk overlap receipt](../evidence/intel-1.0.10072.1125/thunk-overlap.json)

## Reconstruction 310 · Original decoder supplies the thunk overlap targets

The translator's code scanner stores the loaded section start and
populates the same ordered set later read by the thunk overlap filter.
Its native decoder supplied targets for the tested direct `JMP`, `Jcc`,
`CALL` and `JRCXZ` instructions. The set deduplicated repeated targets
and accepted a direct target beyond the scanned section. The `RET` control
left the set empty.

The replay feeds synthetic instruction bytes to Intel's original decoder
and runs the native target insertion, overlap and writer eligibility code.
All 51 decoded instructions, 35 indexed target entries and 42 writer
decisions matched across seven runs.
[Thunk target discovery receipt](../evidence/intel-1.0.10072.1125/thunk-target-discovery.json)

## Reconstruction 311 · Write the thunk decision into function metadata

The image writer subtracts its original code base from the function
start and uses the resulting offset as the key for a
`TranslationFunctionInformation` record. The 104-byte record stores the
offset at `+8` and the thunk eligibility byte at `+0x30`. A repeated
offset returns its existing record with the first decision intact.

The native replay starts with decoder-derived overlap marks and runs
through record creation and vector growth. It verified 48 writer calls,
32 distinct records and 13 storage allocations or moves across four
initial capacities. The index retained its record ordinals after growth.
[Thunk function record receipt](../evidence/intel-1.0.10072.1125/thunk-function-records.json)

## Reconstruction 312 · Serialize the original function metadata table

The native `TranslationFunctionInformation` serializer writes the
original offset, name, thunk byte, kind and twelve 32-bit words. The
thunk byte occupies vtable slot 8. The default builder omits zero values,
and the native reader restores a missing thunk byte as false. It reads a
present nonzero thunk byte as true and accepts kind values from 0 to 8.

All 32 records from the native writer round-tripped through Intel's
serializer and reader. The replay also checked 198 constructed records,
including short and heap-backed names, scalar defaults and 36 expected
kind rejections. An independent FlatBuffers reader agreed on every
serialized field.
[Thunk function serialization receipt](../evidence/intel-1.0.10072.1125/thunk-function-serialization.json)

## Reconstruction 313 · Function records in the finalized image metadata

The native image metadata callback reads the writer's 104-byte function
records in vector order. It writes their FlatBuffers references into
slot 6 of a nested table, which the finalized image metadata root also
references at slot 6. The three neighboring 64-bit arrays retain their
contents and order.

The replay fed native writer output into the original callback and
finalizer. Both readers recovered 144 function entries across 48
finished buffers, including explicit empty vectors and builder growth.
The original offsets and thunk bytes stayed in writer order. The
neighboring arrays and relocation vectors used supplied values.
[Thunk metadata vector receipt](../evidence/intel-1.0.10072.1125/thunk-metadata-vector.json)

## Reconstruction 314 · Function metadata through the AGLF container

The native translation-file writer frames the populated image metadata in
its AGLF v4 container. The native header reader recovered both identity
formats and the length fields. The decompression wrapper returned the
metadata byte for byte. Both function readers recovered each original
offset and thunk byte from that returned payload.

The replay covered 32 files, 128 function entries and 32 full buffered
writes. It uses the original framing, metadata readers and byte handling
with deterministic Cabinet and file I/O services supplied by the harness.
[Thunk metadata file receipt](../evidence/intel-1.0.10072.1125/thunk-metadata-file.json)

## Reconstruction 315 · Native loader rebuilds the function vector

The native image metadata loader clears its previous function records,
follows both slot-6 references, and reconstructs the function vector in
the serialized order. It calls the native record reader through each
record's virtual table and keeps the original offset and thunk byte.

The replay starts from the decompressed output of the AGLF harness and
supplies the loader's root wrapper. It verified 72 loaded function
entries across 24 files, including an empty vector, eight growth cases
and destruction of 30 old records with heap-backed names.
[Thunk metadata loader receipt](../evidence/intel-1.0.10072.1125/thunk-metadata-loader.json)

## Reconstruction 316 · Mapped-image bound on translation reuse

On the rewrite path, Intel reads `SizeOfImage` from `K32GetModuleInformation`
and tests each recovered function's original RVA against it. The comparison
is unsigned and strictly below the bound. The loader stops at the first
failure and requests removal of the incompatible AGLF file after clearing
its read-only attribute. An empty function vector passes the check.

The replay followed the decompressed function records through 52 cases.
Intel made 140 comparisons and took 18 calls to its image writer in mode
zero, carrying the original records and thunk bytes intact. The harness
supplied the Windows module and file services in memory and observed
each accepted call at the writer entry.
[Thunk rewrite gate receipt](../evidence/intel-1.0.10072.1125/thunk-rewrite-gate.json)

## Reconstruction 317 · Native entry thunk emission

The image writer calls the native worker at `0xDAD40`. Its function loop
reads the recovered thunk byte and looks up the original address in an
ordered registry. It requires an exact key with a populated entry. The
worker reads the translated offset at record `+0x38` and adds it to the
translated base. It checks that the absolute distance from the original
address is strictly below `0x7FFFFFFB`. Inside that bound it encodes a
five-byte near jump and saves the original five bytes. A failed submission
clears the registered addresses and active byte count.

Across 24 recovered AGLF files, the replay verified 192 record decisions,
44 jumps, 12 distance rejections and six simulated write failures. Both
distance boundaries and the exact-key check were exercised. The harness
supplied the translated offsets, bases and registry, and wrote into an
emulated image buffer.
[Thunk emission receipt](../evidence/intel-1.0.10072.1125/thunk-emission.json)

## Reconstruction 318 · Native registry construction and reuse

The thunk worker creates a named module record with an ordered function
registry. It inserts each original address as the image base plus the
stored RVA, including entries with a clear thunk flag. An exact duplicate
keeps the existing node and value. Intel reports the duplicate, destroys
the temporary value and retains the tree's ordering.

The replay built 62 native registry entries across 12 recovered files. It
verified six duplicates within input vectors and 68 matches when rerunning
registration on a populated tree. The native emitter consumed those trees
and produced 20 jumps on unique inputs. The stream and translated offsets
came from the harness.
[Thunk registry receipt](../evidence/intel-1.0.10072.1125/thunk-registry.json)

## Reconstruction 319 · Layout offsets reach the entry jump

After laying out functions, Intel finds each existing metadata record by
its original RVA. It writes translated start and end offsets into three
pairs at `+0x38`, `+0x40` and `+0x50`. For each nonempty region the start
is the layout base plus its region offset minus the translated base, and
the end adds the region length. Both fields use 32-bit arithmetic. Empty
regions leave the existing pair intact.

The replay supplied the laid-out regions and ran Intel's final offset
assignment, AGLF writer and reader, registry and jump emitter. It verified
92 offset pair writes across 38 layout rows and traced 12 jumps to targets
computed by that native assignment. The cases included out-of-order
function RVAs, repeated writes, zero lengths and 32-bit truncation.
[Thunk layout offset receipt](../evidence/intel-1.0.10072.1125/thunk-layout-offsets.json)

## Reconstruction 320 · Native routing of translated regions

Intel's layout helper looks for an exact object key in two writer indexes.
The first index assigns the first function region. The second assigns the
second region and takes precedence on a key shared by both indexes. The
helper skips a key absent from both. It stores the start as supplied and
computes the length by subtracting it from the end. A separate writer
branch stores the third region on the first function layout row.

The replay checked 120 calls, including 44 routed regions and four calls
to the special branch. It checked the layout immediately after each call
and followed the resulting offset pairs through native serialization and
recovery. The harness supplied the two indexes and region boundaries.
[Thunk section extent receipt](../evidence/intel-1.0.10072.1125/thunk-section-extents.json)

## Reconstruction 321 · Optional vectorization test emitter

`Settings::VectorizationTest` defaults to zero. A nonzero value admits
the native worker at `0x143360`, which aligns the placement cursor to 16
bytes and builds a 1,317-byte extent from compiled fragments. It uses
two fixed preferred-image addresses for its metadata keys. The first new
record requests a thunk and contains the auxiliary extent. The second
new record has a clear thunk flag. Preexisting records keep their thunk
flags while the worker fills their translated extents.

All 16 replays used the native gate, worker and metadata codec. The 12
enabled cases produced two function records each and the four zero-mode
cases kept the code buffer and counters intact. The harness supplied the
image bases, cursor and memory services. It recorded the emitted extent
hashes and left the generated code in the emulator.
[Vectorization test emission receipt](../evidence/intel-1.0.10072.1125/vectorization-test-emission.json)

## Reconstruction 322 · Optional incomplete-function selection

`Settings::DoFilterIncompleteFunc` defaults to zero. When enabled, Intel
walks each function's blocks and queues the function at the first
incomplete leaf. That leaf has predecessors, zero successors, zero
handlers and a clear landing-pad flag. Its owner is in state 1 through 4.
Intel finds the last non-pseudo instruction and accepts a return, call
or marked tail call at that position. A block with only pseudo
instructions leaves the queue unchanged.

The native replay checked 76 block visits and 28 selections across 12
runs. The queue kept preexisting addresses and deduplicated a selected
address already present. The cases exercised a jump without a successor,
a conditional branch, a trap, and trailing pseudo instructions.
[Incomplete-function filter receipt](../evidence/intel-1.0.10072.1125/incomplete-function-filter.json)

## Reconstruction 323 · Debug bounds on function ordinals

Intel applies `DebugNoOptimizeFuncBefore` and `DebugNoOptimizeFuncAfter`
to the surviving function index in ascending original-address order.
The ordinals start at zero. Both configured bounds are inclusive and
`0xFFFFFFFF` disables the corresponding bound. Comparisons use unsigned
32-bit values. Intel destroys the original decoded records and erases
their index entries when the ordinal falls outside the interval.

The replay ran the original frequency filter first. The ordinal filter
then considered 120 retained functions across 30 runs, removed 65 and
freed 1,950 owned allocations. Checks included a single-ordinal interval,
reversed bounds, sparse input and the empty index.
[Debug function range receipt](../evidence/intel-1.0.10072.1125/debug-function-range.json)

## Reconstruction 324 · Decoded graph removal after incomplete selection

The native removal loop consumes the queued original addresses in order.
For each address it frees the decoded function's instructions, blocks,
auxiliary indexes and descriptor, then erases the address from the decoded
function index. It next looks for a matching translated function.

The replay used decisions from the original incomplete-function scan.
Across seven cases the removal loop erased 17 functions and freed 510
owned allocations. Four cases followed the no-match branch through the
whole queue. Three followed a matching translated address to the native
lookup return. Every case checked the surviving decoded index and the
attached profile edges.
[Incomplete decoded removal receipt](../evidence/intel-1.0.10072.1125/incomplete-decoded-removal.json)

## Reconstruction 325 · Removing the matching translated function

For a matching translated function, Intel removes the first symbol from
the context's hash index and from the engine's ordered symbol index when
present. It erases the function's address from the translated index,
calls its destructor and frees the 0x480-byte tree node. Both indexes
retain their original survivors.

The replay continued the original incomplete-function removal in ten
cases. It checked 30 translated removals and 960 releases across the
decoded and translated stages. The translated destructor was observed at
its entry with a simulated return. The original index changes and node
releases ran in the emulator.
[Incomplete translated removal receipt](../evidence/intel-1.0.10072.1125/incomplete-translated-removal.json)

## Reconstruction 326 · Runtime relocation application

The normal image writer applies layout fixups before trampoline fixups,
then calls the thunk worker. Layout kinds 1 and 3 write signed 32-bit
and 8-bit displacements from translated offsets. Kinds 4 and 5 add the
translated-to-original base difference before writing a signed 32-bit
value. Kind 6 subtracts the stored addend. The trampoline vector writes
either an original-image absolute address or a signed 32-bit displacement
from the translated image to the original one.

The reference model matched the original routine's return value and entire
buffer across 44 replays with 109 relocation rows. The cases exercise
signed limits, unsigned address wraparound and overlapping writes. On a
later unsupported kind or overflow, Intel returns failure after keeping
the writes already completed in the buffer.
[Runtime relocation model](../reference/translation_metadata.py) · [Runtime relocation receipt](../evidence/intel-1.0.10072.1125/runtime-relocations.json)

## Reconstruction 327 · Entry jumps enter the native replacement queue

The thunk worker submits the encoded jump to the replacement queue.
The queue locks its state, waits and rechecks while busy, then copies
the payload into an ordered entry keyed by the original address. An
exact duplicate keeps the first entry and releases the new copy. The
queue producer leaves the original image bytes intact.

The original layout, serializer, loader and thunk worker supplied 48
submissions across 16 replays. The native queue accepted 32 and declined
16 exact duplicates. The harness exercised the busy path with 16
simulated waits and checked the queued payloads, flags, and allocations.
[Thunk replacement queue receipt](../evidence/intel-1.0.10072.1125/thunk-replacement-queue.json)

## Reconstruction 328 · Static trampoline fixups

With `StaticBT` enabled, Intel matches an absolute trampoline relocation
to the first layout kind-1 row that targets the trampoline's write
offset. The writer uses image-relative addresses. A match becomes a
five-byte direct jump followed by a NOP. When the match is absent, the
trampoline slot retains its bytes. A displacement outside signed 32-bit
range reaches Intel's assertion before the jump bytes are written.

The reference model matched the entire buffer in all 39 replays,
including 26 static runs and four native assertion routes. The fixtures
exercise first-match order, exact signed boundaries and repeated
trampoline entries. The exception-table phase was disabled for these
replays.
[Static trampoline receipt](../evidence/intel-1.0.10072.1125/static-trampoline-relocations.json)

## Reconstruction 329 · Static exception data rebasing

When both `StaticBT` and `EnableBTExceptionHandling` are enabled, Intel
adds the translated section RVA to each listed 32-bit word. It checks
the final values, then checks the first runtime-function triple in each
of two exception ranges per function. When the unwind header fits the
section, its flags select handler or chained-record fields to check.
The range diagnostic accepts equality with the section end. A diagnostic
leaves the relocation routine running.

Across 16 replays, the reference model matched the complete buffer,
the order of 40 checks and all 14 native diagnostics. The cases covered
the unrolled rebasing loop, repeated offsets, short unwind trailers and
32-bit section-end wraparound.
[Static exception data receipt](../evidence/intel-1.0.10072.1125/static-exception-words.json)

## Reconstruction 330 · Replacement queue page preflight

The original queue consumer claims the busy state and visits entries in
address order. For each entry, it checks the pages at the start address
and at the address immediately after the payload. It saves the prior
protection once per available page. When an endpoint fails, Intel drops
that entry, frees its payload and records batch failure. Any page saved
before the failure remains in the page table for cleanup.

Nine native replays covered 42 page-service calls. The consumer kept 30
entries and removed 18. Tests used synthetic image bytes and simulated
page services, with execution ending at the native preflight boundary.
[Queue preflight receipt](../evidence/intel-1.0.10072.1125/thunk-queue-preflight.json)

## Reconstruction 331 · Translation image metadata loading

Intel serializes the emitted bytes alongside a function address index,
the function records, three 64-bit arrays, three relocation vectors and
the 32-bit exception word offsets. The loader copies the byte vector,
rebuilds the index, then replaces the other vectors in that order. It
releases the previous index nodes and function names as it loads new rows.

The native serializer, AGLF framing and loader agreed on all contents in
18 replays with 54 function records and 84 relocation rows. The original
relocator then used the loaded vectors directly. Its resulting buffers
matched the offline model byte for byte. The replays used synthetic image
bytes and simulated Cabinet services.
[Translation image loading receipt](../evidence/intel-1.0.10072.1125/translation-image-loader.json)

## Reconstruction 332 · Static translation section emission

Intel's writer bounds the total function bytes and the complete
translation buffer at 2 GiB each. The function total uses each record's
unsigned 32-bit extent length and a 64-bit sum. Equality passes both
checks. The size audit exercised 21 cases around those boundaries.

With room in the PE section table, the static writer reserves an
executable `.static` section at the aligned image and raw extents. It
uses the new section RVA for exception rebasing and relocation, then
copies the fixed-up bytes into the reserved section. The writer moves
trailing file data after the new raw section and preserves its bytes.

The native writer and the offline model matched entire private PE
buffers across 35 replays. These include 32 successful writes, two
section-creation rejections and one relocation failure. In the last
case, the reserved section stayed empty and the native copy was skipped.
[Static image emission receipt](../evidence/intel-1.0.10072.1125/static-image-emission.json)

## Reconstruction 333 · Static PE header growth

When a new header crosses the first raw section, Intel grows the header
area and sorts existing section indices by descending raw end before
copying their data. The writer shifts the raw pointers by the aligned
span from the smallest raw pointer to the largest raw end. A zero raw
pointer participates in that minimum, so a rawless section can increase
the shift.

The writer copies trailing file bytes to the shifted raw end. The new
section starts there and clearing its raw allocation overwrites the
overlapping part of that copy. Thirty replays matched entire buffers
before and after the translated bytes were copied. The fixtures included
41-section inputs and trailing data longer than the new section.
[Static header growth receipt](../evidence/intel-1.0.10072.1125/static-image-header-growth.json)

## Reconstruction 334 · Static PE exception directory

With exception handling enabled, Intel reads the complete 12-byte rows
from the original directory and takes the first row from each translated
exception range at least 12 bytes long. It sorts the combined rows by
unsigned start RVA, renames the old directory's section `.pdata0`, and
emits a read-only `.pdata` section. The PE directory entry points at the
new section and records the exact table byte count before file padding.

The native writer emitted eight directories with 219 runtime-function
rows across 18 replays. The checks covered ignored partial rows, equal
start RVAs in the small sort, large tables, and the disabled option. The
full private PE buffers matched the expected fields and row contents.
[Static exception directory receipt](../evidence/intel-1.0.10072.1125/static-exception-directory.json)

## Reconstruction 335 · Callsite relocation consumption

The original writer reads the third relocation vector after loading the
AGLF payload. For each callsite it computes the new displacement, saves
the old four-byte operand, and submits a four-byte replacement. An exact
duplicate keeps the first queued payload while the saved-word vector
still records the later submission. When the signed displacement is out
of range, this consumer records a diagnostic and submits the low 32 bits.

Seventeen replays used native producer rows and signed-boundary controls.
They checked 76 submissions, 18 duplicate entries, two range diagnostics,
the saved operands and the queue's allocations in the emulator.
[Callsite queue receipt](../evidence/intel-1.0.10072.1125/callsite-relocation-queue.json)

## Reconstruction 336 · Final branch edits in static images

The static writer copies the queued entries in address order and rebases
their locations to image RVAs. It appends the module's additional
image-relative edits and writes each payload at its corresponding raw
section offset. Later edits win where two payloads overlap. The working
copies are released and the native queue retains its original entries.

The native callsite and entry-jump paths fed 48 private PE replays. The
final buffers and the order of all 292 writes matched, including 24 entry
jumps and 44 additional image-relative edits.
[Static branch edit receipt](../evidence/intel-1.0.10072.1125/static-replacement-output.json)

## Reconstruction 337 · Cached translation metadata admission

The original loader checks the FlatBuffer root, nested function and index
records, scalar vectors and relocation tables before it constructs the
image reader. A truncated payload fails before reader allocation. An
accepted reader points directly into the decompressed buffer and supplies
the root for the native image loading and fixups.

The native verifier accepted 36 complete payloads with 108 function
records and rejected all 72 shorter views of those payloads. The accepted
readers supplied the expected metadata and relocation results. Their
native destructor released each reader wrapper.
[Metadata admission receipt](../evidence/intel-1.0.10072.1125/translation-metadata-admission.json)

## Reconstruction 338 · Cache identity and reuse

The original cache reader compares the identity kind, the complete
identity bytes, the second header string and compression value 3 before
reading the payload. The 20-byte form compares its first 16 bytes and
its last word separately. The other form checks length before comparing
bytes. Short reads and a short decompressor result prevent reuse.

Among 61 controls, 18 passed the header comparison. Six also returned
the complete payload and reached the native verifier, image loader and
relocator. The audit used Intel's header and compressor code with file
and Cabinet services simulated in the emulator.
[Cache reuse receipt](../evidence/intel-1.0.10072.1125/translation-cache-reuse.json)

## Reconstruction 339 · Module file fingerprint

Intel's file fingerprint reader consumes the byte stream in 32 KiB
requests. It hashes every byte returned, finalizes after a short read,
and stores a 64-byte SHA-512 digest. The audit ran the original scalar
hash initialization, update, compression, padding and finalization.

All 12 native digests matched SHA-512 over the supplied bytes. The cases
covered an empty file, hash padding boundaries, and reads ending on or
between 32 KiB boundaries. The file stream was simulated in memory.
[File fingerprint receipt](../evidence/intel-1.0.10072.1125/module-file-fingerprint.json)

## Reconstruction 340 · Module identity selection

Intel returns an identity already stored on the module before consulting
file services. For an uncached module it first reads the PE's RSDS GUID
and age. If that lookup fails, it resolves the loaded module's path and
uses the file SHA-512 result. A failed lookup leaves the kind clear, so
the next call repeats the search.

Thirty-two replays covered both identity kinds, the cached path and the
failure cases. Twenty selected identities were fed through the native
cache writer and reuse checks. The digest inputs came from the original
scalar hash replay on the same synthetic PE bytes.
[Module identity receipt](../evidence/intel-1.0.10072.1125/module-identity.json)

## Reconstruction 341 · Dispatcher coverage review

The dispatch and sequence receipts agree on all 23 call sites and on the
13 calls made with constructor defaults. The dispatcher replay supplies
the pass return values and verifies their ordering and cleanup.
[Default gates](../evidence/intel-1.0.10072.1125/pass-gates.json) · [Native sequence](../evidence/intel-1.0.10072.1125/pass-sequence.json)

| Site | Pass | Default | Native evidence |
| --- | --- | --- | --- |
| `0x17632b` | Debug dump | Off | Dispatcher and object lifetime. [Sequence](../evidence/intel-1.0.10072.1125/pass-sequence.json) |
| `0x1763a4` | NOP removal | On | Opcode classification and erasure before normalization and inlining. [Early CFG and inlining](../evidence/intel-1.0.10072.1125/inline-early-cfg.json) |
| `0x17641e` | Prefetch removal | Off | Serial scheduling, hint recognition, indexed policy and rewrites. [Prefetch](../evidence/intel-1.0.10072.1125/prefetch.json) |
| `0x1764b5` | Non-temporal stores | Off | Loop eligibility, cloning, aligned guard and emitted replacements. [Pass](../evidence/intel-1.0.10072.1125/ntstore.json) · [Loop and emission](../evidence/intel-1.0.10072.1125/ntstore-loop.json) |
| `0x17659a` | Vectorization | Off | A later loop inherited its sibling's signature and executed eight-wide loads. Byte, integer and float fills in that position skipped every complete group of eight writes. A generated two-return helper passed the native count check with its original virtual counter. A separate caller reached serialization after one helper-counter relink. [Packed loads](../evidence/intel-1.0.10072.1125/host-vectorizer-sibling-selection.json) · [Fills](../evidence/intel-1.0.10072.1125/host-vectorizer-sibling-fills.json) · [Original helper counter](../evidence/intel-1.0.10072.1125/vectorizer-helper-topology.json) · [Serialized caller](../evidence/intel-1.0.10072.1125/vectorizer-default-pipeline.json) |
| `0x176611` | Early CFG normalization | On | Empty-block forwarding and successor repair before the inliner. [Early CFG](../evidence/intel-1.0.10072.1125/inline-early-cfg.json) |
| `0x176683` | Compare-exchange peeking | Off | Locked candidate scan, profile and flag gates, worker and encoded paths. [Candidates](../evidence/intel-1.0.10072.1125/peek-cmpxchg-candidates.json) · [Encoding](../evidence/intel-1.0.10072.1125/peek-cmpxchg-encoding.json) |
| `0x176868` | Indirect call promotion | On | Profile attachment, guard selection, call and jump-table CFG rewriting and fixups. [Call CFG](../evidence/intel-1.0.10072.1125/icp-call-cfg.json) · [Jump-table CFG](../evidence/intel-1.0.10072.1125/icp-jump-cfg.json) |
| `0x1768d8` | Inlining | On | Scheduling, live counts, multiblock cloning, cascade and cleanup. [Pass](../evidence/intel-1.0.10072.1125/inline-pass.json) · [Multiblock pass](../evidence/intel-1.0.10072.1125/inline-pass-multiblock.json) |
| `0x17694a` | Misprediction optimization | On | Region checks through flag, stack and memory staging and CFG replacement. [Integrated worker](../evidence/intel-1.0.10072.1125/mispredict-integrated.json) |
| `0x1769bc` | Block reordering | On | Count and quality gates with precise TSP and ExtTSP placement. [Strategy gates](../evidence/intel-1.0.10072.1125/layout-modes.json) · [Precise TSP](../evidence/intel-1.0.10072.1125/precise-tsp.json) · [ExtTSP](../evidence/intel-1.0.10072.1125/ext-tsp-layout.json) |
| `0x176a2e` | False dependency removal | On | Native scalar and callee-aware dependency analysis and replacement. [Region pipeline](../evidence/intel-1.0.10072.1125/false-dep-pipeline.json) · [Callee pipeline](../evidence/intel-1.0.10072.1125/false-dep-callee-pipeline.json) |
| `0x176aab` | Function splitting | On | Split selection, layout measurement, exception bridges and rollback. [Split pipeline](../evidence/intel-1.0.10072.1125/split-pipeline.json) · [Exception rollback](../evidence/intel-1.0.10072.1125/split-exception-rollback.json) |
| `0x176da8` | Function reordering | On | Default HFSort graph and output positions through the image writer. [HFSort](../evidence/intel-1.0.10072.1125/hfsort-placement.json) · [Emission order](../evidence/intel-1.0.10072.1125/function-emission-order.json) |
| `0x176e19` | Branch fixup | Always | Native per-function repair and emitted destinations. [Branch repair](../evidence/intel-1.0.10072.1125/vectorizer-lowering-branches.json) |
| `0x176e83` | Late CFG normalization | On | Same native normalizer and profile-preserving edge repair. [CFG repair](../evidence/intel-1.0.10072.1125/cfg-repair.json) |
| `0x176f00` | Memory access profiles | Off | Scheduled record creation and consumption by data ordering. [MAPAdder](../evidence/intel-1.0.10072.1125/map-adder-pass.json) · [Data pipeline](../evidence/intel-1.0.10072.1125/reorder-data-pipeline.json) |
| `0x17705a` | Data reordering | Off | Section selection, packing and relocation updates. [Driver](../evidence/intel-1.0.10072.1125/reorder-data-driver.json) |
| `0x177117` | De-vectorization | Off | Scheduled pass through loop and graph edits on supplied analysis inputs. [Pass](../evidence/intel-1.0.10072.1125/devector-pass.json) |
| `0x177194` | Re-vectorization | Off | Scheduled changes and counters on supplied analysis inputs. [Pass](../evidence/intel-1.0.10072.1125/revector-pass.json) |
| `0x17720d` | TPAUSE | On | First-wait replacement in each block, instruction encoding and its effect on the following Aligner. [Pass](../evidence/intel-1.0.10072.1125/tpause.json) · [Wait and alignment](../evidence/intel-1.0.10072.1125/wait-alignment-pipeline.json) |
| `0x177286` | Static fence replacement | Off | Function selection by count and first-fence replacement. [Serialize](../evidence/intel-1.0.10072.1125/serialize-pass.json) |
| `0x17731e` | Aligner | On | Profile-driven alignment selection, placement and padding bytes. [Selection](../evidence/intel-1.0.10072.1125/block-alignment-selection.json) · [Writers](../evidence/intel-1.0.10072.1125/alignment-pipeline.json) · [Branch integration](../evidence/intel-1.0.10072.1125/aligned-branch-layout.json) · [After wait replacement](../evidence/intel-1.0.10072.1125/wait-alignment-pipeline.json) |

## Reconstruction 342 · Profile-driven block alignment

The Aligner's block worker at RVA `0x398450` traverses the final block
layout for a function with a known entry count, profile quality 1.0,
and an available CFG. At defaults the block count must strictly exceed
ten times `max(1, function_count)`. When the preceding layout block
contains instructions and has a nonzero edge count to the candidate,
the candidate must also have at least ten times that edge count.

The worker sets a 16-byte boundary and caps the padding budget at the
smaller of 15 bytes and the candidate's encoded size. It skips pseudo
instructions and uses the original lengths recorded on annotated NOPs.
It increments the pass counter once per function with a selected block.

All 640 native worker replays matched the reference rules. They covered
1,600 block visits and 306 selections, 82 with default options. The
original edge lookup, pseudo classifier, NOP reader and x86 encoder ran
on the supplied profiles and decoded instructions.
[Block alignment selection receipt](../evidence/intel-1.0.10072.1125/block-alignment-selection.json)

## Reconstruction 343 · Aligner callback through the block writers

The native Aligner callback enables block selection by default. With
`preserve-blocks-alignment` enabled, it retains the incoming alignment
requests. The optional `align-funcs` path sets a 64-byte function
boundary by default. Its compact mode sets separate hot and cold
padding budgets from each part's encoded size, capped at 32 bytes.
It retains the existing budget for a part with zero emitted bytes.
The noncompact mode writes the configured maximum to both budgets.

The callback's block results fed the original fragment emitter and
byte writer. Across 960 replays, the fragment emitter's 1,536 alignment
records and resulting label offsets matched. The byte writer produced
8,200 padding bytes including eight jump-over-padding instructions.
The function-alignment check covers the callback's metadata fields.

The scheduler's separate limit predicate skipped after the changed
function count exceeded a nonzero `aligner-func-max`. Its default of
zero disables the limit. The callback replay uses simulated target
context lifecycle services and the original instruction encoder.
[Alignment pipeline receipt](../evidence/intel-1.0.10072.1125/alignment-pipeline.json)

## Reconstruction 344 · Native inlining through late repair and encoding

The native multiblock inliner produces a cloned arm that can be empty
when its callee return becomes a continuation edge. The branch fixup
pass emits a jump from this arm when the continuation is out of line.
When the continuation is next in the layout, the arm stays empty and
late normalization can forward its incoming edge. The original branch
worker repairs the changed target again after normalization. The edge
counts and misprediction counts follow the forwarded edge.

Across 96 replays of the same caller from inlining through alignment
and emission, Intel forwarded 32 empty blocks and requested 64 block
alignments. The writer produced 112 padding bytes and all 240 decoded
branches reached the expected targets. The replays supply the final
block order and use local assembler state for symbol resolution.
[Late CFG and encoding receipt](../evidence/intel-1.0.10072.1125/inline-late-cfg.json)

## Reconstruction 345 · Inlined profiles drive the emitted layout

The default block reorder callback selected precise TSP for the
four-block inlined caller. It built the weight matrix from the cloned
edge profiles, installed the returned order on the same function, and
marked the function as reordered. The layout installation preserved its
owned blocks, instructions and profile edges.

In 54 replays, changing the callee's profiled edge counts selected two
different block orders. Those orders went through branch fixup, late
normalization, block alignment and emission. All 108 decoded branches
matched the resulting edges. When the favored arm changed in the
paired examples, the emitted condition changed between `JE` and `JNE`.
[Profile-driven layout receipt](../evidence/intel-1.0.10072.1125/inline-profile-layout.json)

## Reconstruction 346 · Execution after native PE writing

The original branch writer emitted relocation rows for the inlined and
reordered caller. The replay cleared those displacement fields and fed
the resulting bytes and original rows into Intel's PE writer. The
writer restored all 72 displacements and placed the code in `.static`
across 36 synthetic PE images. The source section and overlay retained
their original bytes.

The original caller and the optimized bytes extracted from `.static`
matched in 288 paired x86 executions. The replay exercised both branch
outcomes, two emulated image bases and two register inputs. Each pair
agreed on the register results, flags and return stack position.
[Optimized PE execution receipt](../evidence/intel-1.0.10072.1125/optimized-static-execution.json)

## Reconstruction 347 · Execution after native cache reuse

The original function writer and extent binder recorded the synthetic
caller's source RVA and compiled byte range. Intel's cache serializer
then packed that record, the generated code and its relocation rows.
The native SHA-512 fallback identified the source image for reuse.

All six matching caches passed admission and restored the 12 branch
displacements. The loaded bytes matched the original synthetic caller
in 48 paired executions. Changing one source overlay byte changed the
digest. In all six controls Intel declined reuse before reading the
cache payload. File reads and Cabinet compression services were
simulated in the replay.
[Optimized cache execution receipt](../evidence/intel-1.0.10072.1125/optimized-cache-execution.json)

## Reconstruction 348 · ExtTSP through native layout installation

The original ExtTSP wrapper sized decoded instructions, built the
count and edge vectors, and called the original solver on those same
vectors. The wrapper then resolved the returned ordinals to native
block pointers. The original layout installer consumed that vector
and assigned the final positions on the same function.

All 70 solver runs matched the reference order and merge sequence,
including 40 functions above the default ten-block crossover. Intel
changed 65 layouts and used 49 scored chain splits. Twenty fallback
cases returned the incoming order without invoking the solver. The
replays supplied decoded blocks and profile counts in one fragment.
[ExtTSP pipeline receipt](../evidence/intel-1.0.10072.1125/ext-tsp-pipeline.json)

## Reconstruction 349 · Default layout crossover through branch repair

The original reorder callback selected precise TSP for nine- and
ten-block functions and ExtTSP for eleven- and twelve-block functions.
Each solver installed its own result. The sixteen partial-profile
controls kept their incoming layout and still ran the later branch
fixup pass.

Across 32 replays, Intel changed 16 layouts and forwarded eight empty
blocks. All 168 final branch targets matched the resulting CFG. The
larger cases exposed overlapping tree storage in the replay harness.
The harness now allocates its trees by record count. The preceding
layout, relocation and execution receipts reproduced byte for byte.
[Default block ordering receipt](../evidence/intel-1.0.10072.1125/default-block-order.json)

## Reconstruction 350 · Preserving original block alignment

With `preserve-blocks-alignment` enabled, the original decoder derives
alignment at two block creation sites. The existing-label path checks
whether the previous decoded instruction terminates control flow. The
new-label path checks whether it is a NOP. Both use the lowest set bit
of the block's original offset, capped at 32 bytes. Offset zero stores
zero. The constructor starts the padding budget at zero.

The two creation paths matched in 1,040 replays. The Aligner retained
the resulting requests in 21 writer comparisons. The fragment emitter
and byte writer agreed on the padding gaps, totaling 123 bytes.
[Preserved block alignment receipt](../evidence/intel-1.0.10072.1125/preserved-block-alignment.json)

## Reconstruction 351 · Reverse ordering and cache+ compatibility

Intel registers eight block-order modes. The reverse worker keeps the
first layout block and reverses the rest. It ran with an unknown entry
count or a partial profile in twelve cases. Mode `none` preserved the
incoming order and still reached branch repair.

The original compatibility callback warned about `cache+` and replaced
it with `ext-tsp`. The normal precise-TSP crossover still applied to the
resulting mode. Across 54 native replays, reverse changed eighteen
layouts and `cache+` changed six. All 352 emitted branch targets matched
the resulting CFG.
[Block-order options receipt](../evidence/intel-1.0.10072.1125/block-order-options.json)

The restored vectorizer metadata replay exposed a stale symbol map
pointer introduced when the branch layout fixture began allocating its
own label tree at checkpoint 349. Both stages now register their own
trees with the writer. The recorded branch and vectorizer relocation
receipts reproduced byte for byte. The restored checkpoint reproduced
all 348 Intel receipts and eight historical chapter hashes.

## Reconstruction 352 · Normal block clustering

The original `normal` worker starts with one cluster per block. It tries
edges in descending unsigned count order, breaking ties by the original
source and destination indices in ascending order. Zero and unknown
counts retain their stored values. It skips self-edges and edges into
the entry block. A merge requires the source at the tail of one cluster
and the target at the head of another. The writer receives surviving
clusters in their original slot order.

Across 96 decoded-function replays, 24 used normal clustering and eight
used precise TSP. The 64 missing or partial-profile controls preserved
their incoming order. All 880 emitted branch targets matched. Sixteen
additional cyclic and disconnected graphs checked 192 candidate edges
and 82 merges, varying original indices and successor insertion order.
[Normal block ordering receipt](../evidence/intel-1.0.10072.1125/normal-block-order.json)

## Reconstruction 353 · Seeded cluster shuffling

The original `cluster-shuffle` mode builds the same clusters as
`normal`. It pins the entry cluster and shuffles the remaining clusters
as units, preserving each cluster's internal order. It initializes an
MT19937 generator from the shared seed for each function. The registered
default is 42. This mode bypasses precise TSP at the small-function
crossover and still checks profile availability and quality.

All 95 layout replays matched across five seeds, including 35 graphs
with disconnected clusters. The branch writer reproduced all 120
targets, and four profile controls preserved their original layouts.
The native generator also matched 7,505 draws across its state
regeneration boundaries.
[Cluster shuffle receipt](../evidence/intel-1.0.10072.1125/cluster-shuffle.json)

## Reconstruction 354 · Cache ordering and cold counts

The original `cache` worker measures each cluster's sum of execution
counts per encoded byte. It skips pseudo-only blocks in both sums and
pins the entry cluster before sorting the rest by descending density.
Both the insertion sort and the larger buffered sort retain the
original order of equal-density clusters.

The `cold-threshold` option defaults to zero. Intel multiplies the
original entry block count by the option and divides by 1,000 after
uint64 truncation. When that cutoff exceeds a cluster's density, the
worker clears each block's execution count. The edge counts stay
available to later passes. Blocks at the cutoff retain their counts.

The native replay checked 36 decoded functions, 40 disconnected graphs,
and two profile controls. It matched 837 cold block count writes, 83
cutoff ties, and all 72 emitted branch targets. The shared replay
fixture now initializes the encoder expression arena before the first
layout pass so a fresh instance can measure symbolic branches.
[Cache block ordering receipt](../evidence/intel-1.0.10072.1125/cache-block-order.json)

## Reconstruction 355 · Weighted branch-predictor ordering

The original `branch-predictor` worker extends normal clustering with
an accumulated transition table. It redirects incoming counts when a
cluster is absorbed. It discovers neighbors along positive transitions
and uses a heap to visit the heaviest children first. It reverses the
resulting postorder and appends unreached clusters in their slot order.

The final sort pins the entry cluster. Its comparator checks ancestors
starting at the grandparent and uses the measured execution density
when that check leaves the pair unconstrained. The replay uses the
original hash-table iteration order for equal-weight transitions.

The native checks matched 6,054 transition records across 24 weighted
graphs and all 64 branch targets from 32 decoded functions. Three
disconnected graphs exercised the sort around its 32-item crossover.
The restored checkpoint 354 also reproduced all 351 Intel receipts and
eight historical chapter hashes.
[Branch-predictor ordering receipt](../evidence/intel-1.0.10072.1125/predictor-block-order.json)

## Reconstruction 356 · Minimum-branch clustering scores

The `min-branch-clusters` option selects Intel's alternate clustering
context. It scores each edge by subtracting competing outgoing counts
at the source and competing incoming counts at the target. It tries
the highest signed score first, breaking ties by the original source
and target indices. A negative score can still win a merge.

After each merge the worker removes candidates that can no longer join
a cluster tail to a cluster head. It credits the removed edge's count
to its competitors before sorting the reduced queue. Across 36 cyclic
graphs, the replay matched 1,152 initial scores, 1,288 rescored
candidates and 40 negative-score merges. Fourteen final orders differed
from normal clustering. All 64 branch targets from the 32 decoded
function replays matched.
[Minimum-branch clusters receipt](../evidence/intel-1.0.10072.1125/min-branch-clusters.json)

## Reconstruction 357 · Minimum-branch cluster handoffs

The native `branch-predictor`, `cache`, and `cluster-shuffle` workers
all consumed the alternate clusters. In predictor mode, pruning an
edge credits its count to the transition between its current cluster
owners. The predictor then used that table for its weighted traversal.
Cache mode measured the alternate clusters before sorting and clearing
cold counts. Shuffle mode kept the alternate entry cluster first.

The replay matched 72 decoded layouts and all 144 emitted branch
targets. The 36 cyclic controls checked 1,024 predictor table entries.
Four default-mode controls reproduced the precise TSP and ExtTSP
orders with the alternate cluster option enabled.
[Minimum-branch layout modes receipt](../evidence/intel-1.0.10072.1125/min-branch-layout-modes.json)

## Reconstruction 358 · Function order registration and execution counts

The original registry exposes eight function-order modes. Its
compatibility callback warns about `hfsort+` and selects `cdsort`.
With an empty `pad-funcs` selection, `exec-count` stably sorts eligible
functions by descending execution count. Functions flagged for omission
keep address order at the end. The index loop assigns ranks only to
known counts, including zero. Mode `none` reaches the shared fallback
that assigns unindexed functions with exact profiles in address order.

The native replays covered 56 function maps, including eight buffered
sorts, and matched 891 emitted writer records. The restored checkpoint
356 reproduced all 353 Intel receipts and eight chapter hashes.
[Function-order options receipt](../evidence/intel-1.0.10072.1125/function-order-options.json)

## Reconstruction 359 · CDSort input and placement handoff

The native wrapper raises each node's count to the sum of its incoming
call counts when that sum is higher. It truncates each floating-point
arc weight separately and accumulates the result as uint64. It passes
the original function sizes and enumerates arcs in source and successor
order. The parallel offset array holds the truncated weighted average
callsite offset for each arc.

The replay checked 1,620 call records and 234 count increases across
48 call graphs. It supplied three permutations at the solver boundary.
Intel wrapped each as one cluster and assigned its function indices
and offsets. All 660 writer records matched. Half the replays entered
through the `hfsort+` compatibility callback.
[CDSort handoff receipt](../evidence/intel-1.0.10072.1125/cdsort-handoff.json)

## Reconstruction 360 · CDSort solver through native placement

Intel's original solver now runs on the vectors built by its own
wrapper. Its default configuration sets 16 cache entries, a 2,048-byte
cache size and a 128-function chain limit. The distance exponent and
frequency scale both default to 0.25. Each override requires a
nonzero option occurrence count.

All 70 solver orders matched LLVM 19.1.7 under the same inputs and
configuration. Intel made 391 merges and passed its actual orders to
the placement worker, which produced 889 matching writer records.
The emulator supplied allocation and `pow` as runtime services.
The restored checkpoint 358 reproduced 355 Intel receipts and eight
chapter hashes.
[CDSort layout receipt](../evidence/intel-1.0.10072.1125/cdsort-layout.json) · [LLVM comparison adapter](../tools/cdsort_llvm19_bridge.cpp)

## Reconstruction 361 · Seeded random function clustering

The original `random` worker starts with functions that have nonzero
sample counts and sorts their clusters by size. It scans the following
clusters until the combined size would exceed 1 MiB. It chooses a
partner from that prefix using the CRT random draw modulo the candidate
count, appends the partner's members and repeats at the same position.
The function-order dispatcher seeds the CRT from the shared option,
which defaults to 42.

Across 80 call graphs, the original CRT recurrence reproduced all 778
draws and merge choices. The replay checked 30 clusters at exactly the
size limit and all 1,460 writer records following native index
assignment. Call graph controls supplied the same function counts with
and without arcs.
[Random function ordering receipt](../evidence/intel-1.0.10072.1125/random-function-order.json)

## Reconstruction 362 · Pettis–Hansen function clustering

Intel starts with sampled functions and sums calls in both directions
between each pair of clusters. It selects the heaviest pair, keeping
the first hash-table entry on ties. A join may reverse either cluster
to bring the strongest original call between their ends together.
The surviving cluster inherits the absorbed cluster's edges. Remaining
clusters are sorted by density before native index assignment.

The replay checked 19,695 candidate edges, 450 joins and 298 size-limit
declines across 54 graphs. Four endpoint controls reproduced all four
orientations. The reference used observed native hash traversal for 309
equal-weight choices. All 1,129 writer records matched. The restored
checkpoint 360 reproduced 357 Intel receipts and eight chapter hashes.
[Pettis–Hansen receipt](../evidence/intel-1.0.10072.1125/pettis-hansen.json)

## Reconstruction 363 · Explicit function order

Intel's `user` mode first tries the exact name. If the lookup misses,
it tries consecutive `/1`, `/2`, and later aliases until the first gap,
then appends matches for the common LTO name. LTO matching checks
`.__uniq.`, `.lto_priv.`, `.constprop.`, and `.llvm.` in that order.
Name matches that already have an index preserve it. An unresolved
function symbol stops processing the current line.

The original worker matched 388 candidate addresses and 178 explicit
assignments across 24 runs. The shared fallback starts its own index
counter at zero. It can collide with an explicit or preexisting index,
and the native writer reproduced that behavior across 254 records.
Six simulated file-read errors returned before function order was
finalized. The replay supplied the reader result and ran native name
resolution and placement. Checkpoint 362 restored all 359 Intel
receipts and eight chapter hashes.
[Explicit function order receipt](../evidence/intel-1.0.10072.1125/user-function-order.json)

## Reconstruction 364 · Function-padding order

The `pad-funcs` worker splits each setting at the first colon and
parses an unsigned decimal amount. A later entry for the same pattern
replaces its value. Intel checks the cached patterns in lexical order,
using its POSIX regex engine with `^` and `$` added to each pattern.
The first match wins, including a zero amount, and both symbol names
and aliases can match.

Execution-count sorting moves a function with a nonzero match ahead
of ordinary functions. Within that group it still ranks by execution
count. The omission flag takes precedence. The original parser and
regex engine reproduced 264 function lookups and three malformed-value
branches. All 221 writer records matched across 20 layouts, including
four buffered sorts.
[Function-padding receipt](../evidence/intel-1.0.10072.1125/function-padding.json)

## Reconstruction 365 · Native function order reader

Intel's order reader passes each decoded byte through its C++ stream
reader. It strips the newline delimiter, retains empty lines and
accepts the last nonempty line at EOF even without a delimiter. A
failed read stops the loop. The open-error path returns the native
diagnostic before it assigns any indices.

The replay supplied three buffer sizes at the decoded stream boundary
and ran the original reader, symbol resolution, placement and writer.
Across 30 runs it matched 156 lines, including 21 empty lines and
24 long names. All 330 writer records and both open-error returns
matched.
[Function order reader receipt](../evidence/intel-1.0.10072.1125/function-order-file.json)

## Reconstruction 366 · Decoded profiles through default function order

The original reorder pass builds and normalizes its own call graph
before dispatching to HFSort. Its predicate requires a known function
count and CFG state. The graph skips calls in split-off blocks. By
default it weights calls by their captured counts, uses one for an
unknown edge count, and omits recursive calls. Controls changed each of
the last two options independently.

Across 288 decoded x86 fixtures the replay matched 384 graph nodes,
192 arcs and 144 final clusters. Native index assignment produced
the same offsets and fallbacks as the reference model. The original
writer matched all 864 records using the recorded indices. The
restored checkpoint 364 reproduced 361 Intel receipts and eight
historical chapter hashes.
[Function-order pipeline receipt](../evidence/intel-1.0.10072.1125/function-order-pipeline.json)

## Reconstruction 367 · Split-function sizes and callsite offsets

The hot-size calculation requires the function's eligibility flag and
two nonempty fragment descriptors. The default hot-size path measures
blocks with a known nonzero count, including split-off blocks. The
split-based option measures fragment zero regardless of block counts.
Disabling hot sizes measures all owned blocks.

Call traversal still excludes split-off blocks. A visited instruction
can contribute a call while making no progress in the measured offset.
The replay matched 384 normalized call offsets across 192 layouts.
Four functions reached clustering with size zero. The native index
assignment and all 576 writer records matched.
[Function hot-size receipt](../evidence/intel-1.0.10072.1125/function-order-hot-size.json)

## Reconstruction 368 · Saved calls from stale profiles

With `cg-from-perf-data` enabled, Intel uses saved call records for an
admitted function when its profile quality differs from 1.0 and its
record list is nonempty. It resolves each target symbol, applies the
same function admission and recursion checks, and caps the recorded
callsite offset at the source function's measured size.

The replay covered 576 graphs with known, zero, and missing source
counts. It matched 64 saved-profile selections, 224 accepted call
records and 112 offset clamps. The native HFSort, shared assignment
and writer reproduced all 1,728 output records. The restored
checkpoint 366 reproduced 363 Intel receipts and eight chapter hashes.
[Stale-profile calls receipt](../evidence/intel-1.0.10072.1125/function-order-stale-calls.json)

## Reconstruction 369 · Decoded graphs through alternate clustering

The reorder pass now runs through Pettis–Hansen and `random` from the
original decoded-function entry. Each worker consumes the graph Intel
built and normalized in the same replay. The reference uses the native
hash traversal for equal-weight Pettis–Hansen candidates and the CRT
recurrence to reproduce random draws.

Across 256 runs the comparisons matched 24 Pettis–Hansen joins,
96 seeded draws, and all 768 writer records. The fixture set exercised
both empty graphs and graphs with weighted calls from decoded blocks.
[Alternate clustering receipt](../evidence/intel-1.0.10072.1125/function-order-cluster-modes.json)

## Reconstruction 370 · Decoded graphs through CDSort

The native reorder pass feeds its decoded call graph directly into
CDSort. The wrapper raises 16 node counts to their incoming call totals
across the test graphs. It summarizes the solver's permutation as one
cluster, summing the raised counts and original sizes before assigning
function indices. All 128 solver orders matched LLVM 19.1.7, including
empty graphs and explicit cache controls. The original writer matched
all 384 records.

The CDSort replay exposed an unmapped graph-cleanup routine in the
shared function-order harness. The harness now maps that routine and
supplies both memset entry points. The default and alternate clustering,
hot-size, and stale-profile audits reproduced their saved result digests.
The restored checkpoint 368 reproduced 365 Intel receipts and eight
historical chapter hashes.
[CDSort pipeline receipt](../evidence/intel-1.0.10072.1125/function-order-cdsort.json)

## Reconstruction 371 · Function-order output lists

After assigning indices, Intel can emit a primary-name list and a
linker-section list. Both use stable ascending index order. Functions
with equal indices keep address order, and the lists skip PLT entries.
For linker sections, Intel sorts all names within each function,
removes a single slash suffix, and skips names with two or more slashes.

The native formatter reproduced 264 function lines and 1,320 section
lines across 48 runs, including 12 buffered sorts. Sixteen open failures
returned an error before either list received content. The replay used
simulated output streams with native sorting, formatting and cleanup.
[Function-order output receipt](../evidence/intel-1.0.10072.1125/function-order-outputs.json)

## Reconstruction 372 · Block and function order in one program

The original inliner, block-order pass and function-order pass now
operate on the same decoded caller and its companion functions. The
replay measures the caller from its instructions, compares the call
graph and HFSort decisions, and carries the assigned function indices
into the native writer. It then runs branch repair and block alignment
on that caller and checks the emitted x86 branch destinations.

The 48 runs matched all 144 writer records and 96 internal branch
destinations. The weighted inputs joined the two connected functions
in 24 runs. The block profile changed the caller's block order and
branch condition. The writer received a reconstructed context seeded
with the indices produced by HFSort.
[Combined layout receipt](../evidence/intel-1.0.10072.1125/module-layout.json)

## Reconstruction 373 · Calls between reordered functions

The native writer order now supplies three function bodies to one
synthetic PE section. The native x86 encoder and symbol resolver
generated both forward and backward direct calls. The PE writer
applied those call fixups and the relocated internal branch rows.
The source function records use the same addresses as the source PE.

All 96 images contained three reordered functions with 192 internal
branch fixups, 72 forward calls, and 24 backward calls across the set.
Execution matched the original registers, flags, and stack behavior
for 2,304 pairs covering both branch outcomes, all three entry points,
and two image bases. The test fixture uses 16-byte function starts.
The restored checkpoint 372 reproduced 369 Intel receipts and eight
historical chapter hashes.
[Multi-function execution receipt](../evidence/intel-1.0.10072.1125/module-static-execution.json)

## Reconstruction 374 · Global block placement in the writer

Intel's writer traverses the sorted function records once per enabled
fragment, preserving each function's block order within that fragment.
It stamps the first block of each function fragment and records its
function index in a separate tree. `Settings::ColdHotSplit` defaults
to one, which selects two fragment traversals. A zero selects the
primary fragment alone. The 72 traversal controls matched 216 blocks,
48 secondary blocks and 16 diagnostics for excess fragments.

The combined image replay copied that order into Intel's global
branch layout loop, read back its block offsets, and resolved calls
at those offsets. Among 288 function starts, 136 fell outside a
16-byte boundary. All 1,152 execution pairs matched across 96 PEs,
using 192 internal branch fixups and 96 call fixups.
[Global writer layout receipt](../evidence/intel-1.0.10072.1125/module-writer-layout.json)

## Reconstruction 375 · Native byte writing and function extents

The native writer uses one context to order function fragments, place
blocks, append bytes, bind labels, and write code extents. Each extent
ends at the next fragment entry after its alignment padding, or at the
end of the buffer for the final fragment. The existing metadata record
receives primary and secondary extents separately, adjusted for the
difference between the layout and translation bases.

Across 48 synthetic PE images the writer reproduced 240 blocks, 168
extents and 64 padding jumps. It used pre-encoded x86 instructions
without symbolic fixups for this checkpoint. All 336 executions from
the metadata entries matched the fixture behavior at both image bases.
[Native writer extent receipt](../evidence/intel-1.0.10072.1125/module-writer-extents.json)

## Reconstruction 376 · Symbolic fixups in the same writer

The native writer placed and appended blocks carrying symbolic calls
and conditional branches. Its byte loop bound each displacement field
and label, then the native resolver produced relocation rows from those
positions. The same writer published the function extents. The replay
supplied a local assembler callback for labels in the same section.

Across 32 images the placement pass kept 16 branches short and widened
16 branches. The resolver emitted 16 forward and 16 backward calls.
The PE writer applied every fixup. All 128 executions from the published
caller entries matched the expected effect for both branch outcomes.
The restored checkpoint 374 reproduced 371 Intel receipts and eight
historical chapter hashes.
[Native writer relocation receipt](../evidence/intel-1.0.10072.1125/module-writer-relocations.json)

## Reconstruction 377 · Optimized module through the native writer

The replay transferred the decoded output of Intel's inliner, block
order, branch repair and alignment passes into the native x86 encoder.
It carried HFSort's function indices into the writer and reconstructed
the original branch and call symbols there. The writer emitted the
resulting instructions, fixups and extents into the same output.

All 96 profiles changed block order, and 48 joined two functions.
The output had 288 fixups and 288 function extents. All 2,304 executions
from those extents matched the original program across both branch
outcomes, three entry points, and two image bases. The input profile
counts and decoded source functions were supplied by the fixture.
[Optimized module execution receipt](../evidence/intel-1.0.10072.1125/optimized-module-execution.json)

## Reconstruction 378 · Reloading the optimized module from cache

Intel's cache serializer received the code, relocation rows, address
index and function records produced by the native writer. The loader
recovered all three entries and applied their fixups. Image identity
used the original fingerprint routine on the source PE. File access
and Cabinet compression were simulated.

All 16 matching caches restored 48 function records and 48 relocation
fields. The loader rejected 16 changed image fingerprints and 16
changed cache labels before reading the payload. All 384 original and
reloaded execution pairs matched across three entries and two bases.
The restored checkpoint 376 reproduced 373 Intel receipts and eight
historical chapter hashes.
[Optimized module cache receipt](../evidence/intel-1.0.10072.1125/optimized-module-cache.json)

## Reconstruction 379 · Raw branch records drive the layout

The original profile reader attached 704 constructed rows at verified
addresses in the source image. Its native queries supplied function
entry counts, callee block counts, successor Count and Miss, and the
direct-call weight. Those fields drove inlining, block order, HFSort,
and the native byte writer.

Across 64 images the clone scaled the shared callee's profile in 32
runs and preserved 32 unknown Miss values. The writer resolved 192
fixups, and all 768 original and translated execution pairs matched.
The fixture supplied the decoded CFG and selected the call for inlining.
[Profile-driven module execution receipt](../evidence/intel-1.0.10072.1125/profiled-module-execution.json)

## Reconstruction 380 · Native inlining decision from profile records

Intel's complete inliner received a decoded caller and callee with
counts from the profile reader. It built the graph, summarized
candidates, scheduled both functions, and made the direct-call
decision. The accepted caller's instructions and profile were carried
into the following native layout and writer context.

All 64 sampled sites were inlined across the two schedule directions.
The eight zero-count controls retained their original call and graph.
The 64 emitted images matched 192 fixups, 192 function extents and
768 original and translated execution pairs. The restored checkpoint
378 reproduced 375 Intel receipts and eight historical chapter hashes.
[Native profile-guided inliner receipt](../evidence/intel-1.0.10072.1125/profiled-inliner-execution.json)

## Reconstruction 381 · Original x86 decoder and operands

The replay recovered Intel's decoder-table initialization and the full
XED decode and operand-conversion sequence used by its function scan.
With the original tables initialized, it read instruction lengths,
direct destinations, register operands and signed relative fields from
the decoded records.

All 39 instruction controls and all 512 register-to-register MOV forms
matched, including both encodings and every 64-bit general-purpose
register. The bounded decoder rejected four truncated inputs. The
restored checkpoint 380 reproduced 377 Intel receipts and eight
historical chapter hashes.
[Native x86 decoder receipt](../evidence/intel-1.0.10072.1125/x86-native-decode.json)

## Reconstruction 382 · PE instruction bytes reach native optimization

The native decoder read instructions from the source PE section. Their
lengths and destinations determined block boundaries and CFG edges.
The translation fixture converted its decoded registers and direct
operands into LLVM instructions, then supplied the graph and raw profile
to Intel's inliner, layout passes and writer.

Across 64 images the replay decoded 1,216 instructions into 512 blocks,
ran 64 native inline operations, and verified 192 fixups and 192
function extents. All 768 original and translated execution pairs
matched. The source function boundaries came from the fixture.
[Decoded module receipt](../evidence/intel-1.0.10072.1125/native-decoded-module.json)

## Reconstruction 383 · Source function discovery from PE exception records

Intel's `UseEHDataForDiscovery` path reads the PE runtime function table
and inserts code extents into a native address index. Sixteen controls
covered the disabled option, an empty table, zero rows, and rows outside
the executable section. Address normalization gave the same extents at
both load bases.

The native index supplied 256 function extents across 64 synthetic images.
Intel decoded and optimized the resulting functions, and all 768 source
and translated execution pairs matched. The replay supplied the mapped
PE sections and exception-directory location to Intel's discovery routine.
[Function discovery receipt](../evidence/intel-1.0.10072.1125/pe-function-discovery.json)

## Reconstruction 384 · Chained unwind records extend source extents

The native index folds a following `UNW_FLAG_CHAININFO` record into
the current function when the child's start equals the current end.
Repeated contiguous fragments advance the end to the last child's end.
The 36 controls distinguished plain adjacent functions, blank rows,
and gaps. Intel merged an adjacent child even when its embedded parent
pointed elsewhere, and skipped the first noncontiguous child in the
tested gap cases.

Across 64 synthetic images the resulting extents reached native decoding
and translation. Three chained records per image attached to their
primary extents at each of the two load bases. All 768 execution pairs
matched. The source records describe frameless synthetic functions.
[Chained discovery receipt](../evidence/intel-1.0.10072.1125/chained-function-discovery.json)

## Reconstruction 385 · Translated calls to excluded source functions

Decoded blocks and branch records drove Intel's profile filter and
function removal. At the default threshold of 20, the sample helper
was excluded at 20 and retained at 21. A function address list could
exclude it at either count. The native removal pass then released each
excluded graph and supplied the surviving index.

Intel's layout routine resolves source symbols through its name index.
The writer then uses symbol-map membership to select the original-base
or translated-base relocation. The harness now seeds the source name
index, which the first mixed-image replay lacked. Across 120 controls,
Intel emitted 80 images and 64 calls into the original PE section.
All 384 execution pairs matched at the two load bases. The replays
supplied function-order indices and the assembler symbol definitions.
[Admission and execution receipt](../evidence/intel-1.0.10072.1125/function-admission-execution.json)

## Reconstruction 386 · The inliner preserves calls to excluded functions

The surviving function index supplied the original inliner. Its direct
call lookup returned zero for the excluded helper's symbol and advanced
to the next instruction. This happened in both traversal orders with a
positive `Count` annotation on the call. All 64 sites kept their original
operands, and the native writer resolved them to the source section.

The native inliner and mixed-image writer produced the same bytes and
execution results as checkpoint 385. The replay copied the surviving
CFG and source symbol into a separate inliner context.
[Excluded callee receipt](../evidence/intel-1.0.10072.1125/inline-excluded-callee.json)

## Reconstruction 387 · Native indirect call and jump operands

The native decoder distinguishes near indirect calls and jumps by
instruction kind. For register targets it reports the architectural
register. For memory targets it supplies segment, base, index, scale,
signed displacement, and operand width. The register lane masks
distinguish 32-bit and 64-bit address registers.

Intel and Capstone agreed on 744 decoding cases across two address
ranges. The cases included every general-purpose register, signed byte
displacements, FS and GS overrides, scaled indexing, and RIP- and
EIP-relative operands. The comparison treats Capstone's EIZ and RIZ
as absent indices. Five truncated encodings were rejected.
[Indirect decoder receipt](../evidence/intel-1.0.10072.1125/x86-indirect-decode.json)

## Reconstruction 388 · Raw branch records select indirect call targets

Intel's decoder and encoder round-tripped 22 register and memory call
sites from synthetic PE sections. The native profile reader consumed 836
branch records, merged duplicate edges, and matched targets to the
decoded instruction address. The incoming edge supplied the block Count.
The raw tree retained Miss and the resulting `CallProfile` rows held zero
Miss in these cases.

The native threshold and frequency spans checked 352 decisions and
selected 264 targets. A Count of 100 reached the selector, and a target
at exactly 30 percent of the site's total qualified when it also met the
remaining-count test. Enabling original-call targets admitted 44 numeric
destinations across the cases. The replay supplied symbol identity maps
and ran the selection spans separately.
[Decoded call promotion receipt](../evidence/intel-1.0.10072.1125/decoded-call-promotion.json)

## Reconstruction 389 · Selected targets become guards and repaired CFGs

Intel's guard builder consumed the decoded operand and selected targets.
It used R10 for the comparison address, switched to R11 when the operand
used R10, and declined all 32 attempts whose operand used both registers.
The two address modes emitted `MOV64ri` or RIP-relative `LEA64r`.

The native rewrite installed 384 guard sequences with 480 direct and 96
numeric calls and preserved the original indirect call as each fallback.
The CFG worker scaled counts from the full candidate distribution,
transferred the fixture's continuation edge, and reproduced all 1,920
heap pops. The replay copied instruction vectors between native contexts
and supplied target symbols and the original continuation-edge profile.
[Promotion guard receipt](../evidence/intel-1.0.10072.1125/decoded-promotion-guards.json)

## Reconstruction 390 · Direct and fallback calls execute from the emitted image

The repaired guard CFG fed Intel's encoder and PE writer in RIP-relative
address mode. The first replay exposed missing native memory-operand
methods and operand descriptors in the harness. With those mappings,
the native writer placed the guarded blocks and wrote both the local
branches and the references into the source section.

Across 36 private images, all 216 execution pairs matched at two load
bases. The execution trace recorded 120 promoted direct calls and 96
indirect fallbacks. The fixture supplies the source locations for the
selected target symbols and helper bodies with defined register and flag
results.
[Promotion execution receipt](../evidence/intel-1.0.10072.1125/promotion-guard-execution.json)

## Reconstruction 391 · Default guards mark original-image addresses

The absolute guard builder calls Intel's Boolean annotation routine
and sets `NeedOriginalAddress` on the symbolic `MOV64ri`. The native
routine appends the typed annotation to the instruction and returns its
Boolean field. The writer looks up the same name when it processes an
eight-byte symbolic fixup.

The native builder produced 240 marked loads across the decoded
promotion cases. The calls also exercised 240 RIP-relative symbol
references and 96 numeric address operands. The replay supplies the
interned name ID and annotation storage. The native code creates the
operand and writes the Boolean value.
[Guard address annotation receipt](../evidence/intel-1.0.10072.1125/guard-address-annotation.json)

## Reconstruction 392 · Native relocation of the default guard address

Intel's encoder emitted an eight-byte symbolic fixup for `MOV64ri`.
The writer resolved the immediate and recorded the source RVA when it
found the registered `NeedOriginalAddress` tag. A present tag with a false
Boolean value produced the same record. The missing-tag and missing-name
controls hit the writer's diagnostic path with its relocation flag clear.

The 880 writer cases generated 440 original-image address records.
The native runtime relocator applied 1,760 address writes across
independent original and translated base combinations. Each write used
the original base plus the recorded RVA. The replay supplied the source
symbol and copied the annotation owner into the writer context.
[Absolute guard relocation receipt](../evidence/intel-1.0.10072.1125/guard-absolute-relocation.json)

## Reconstruction 393 · Default guards execute after runtime relocation

Intel's rewrite retained `NeedOriginalAddress` while adding the source
offset annotation. The harness now submits the absolute loads to the
final fixup queue. Its first combined replay had also sent those loads
to branch relaxation, which triggered Intel's diagnostic.

The native writer produced 60 absolute address relocations, 60 calls
into the source image, and 120 local branch fixups across 36 translations.
The runtime relocator applied all three on private buffers. The 216
execution pairs matched at both load bases, including 120 direct calls
and 96 indirect fallbacks. The fixture defines the source symbol RVAs
and the three helper bodies.
[Default guard execution receipt](../evidence/intel-1.0.10072.1125/default-guard-execution.json)

## Reconstruction 394 · Numeric targets match the sampled address

With `icp-for-original-call` enabled, the default guard encodes a
numeric destination as an immediate and calls through its scratch
register on a match. The native writer emitted 24 local branch fixups
across 12 translations. Runtime relocation preserved the sampled
address in the comparison.

All 72 execution pairs matched. The sampled address took the promoted
path 24 times. Moving the same helper and selecting a different helper
each exercised 24 indirect fallbacks. The replay supplies the loaded
code for those targets at the specified addresses.
[Numeric guard execution receipt](../evidence/intel-1.0.10072.1125/numeric-guard-execution.json)

## Reconstruction 395 · Inlining after indirect call promotion

The native inliner recognized the direct calls created by the promotion
pass. It copied the supplied leaf bodies into their guarded blocks,
omitted each callee return, and kept the shared indirect fallback and
the continuation. It charged each clone to its repaired block count
and deducted that count from the callee entry count with a floor of zero.

Across 144 runs, the pass inlined 240 calls and kept 144 indirect
fallbacks. Both traversal orders produced the same caller graphs for
the absolute and RIP-relative guards. The fixture copies the native
promotion instructions, annotations, and repaired edge counts into
the inliner context and supplies the callee bodies.
[Promoted call inlining receipt](../evidence/intel-1.0.10072.1125/promoted-call-inlining.json)

## Reconstruction 396 · Execution of promoted and inlined calls

Intel's encoder and writer consumed the inliner's actual caller blocks.
The writer emitted 240 original-image address fixups across 144
translations, evenly split between absolute loads and RIP-relative
computations. The native runtime relocator also applied 480 local
branch fixups across the translations at each load base.

All 864 execution pairs matched at the two bases. The 480 guard hits
entered the cloned code with zero calls. The 384 misses each reached
the original destination through the single indirect call. The
replay supplies three source leaf functions and compares register,
flag, and stack results from private execution.
[Promoted and inlined execution receipt](../evidence/intel-1.0.10072.1125/promoted-inline-execution.json)

## Reconstruction 397 · PIC jump-table discovery from decoded PE bytes

Intel's classifier recovered the table base and index from switches in
a PE text section. The native scanner then read the signed table entries
from the matching read-only section and checked them against the exact
instruction boundaries reported by Intel's decoder. An entry inside an
instruction stopped the scan. A preceding pair of valid entries could
still qualify the table.

The 588 switches produced 432 recognized PIC fetches and 324 valid
tables. The 108 other scans failed table validation. The harness now
uses each general-purpose register's lane mask to distinguish 32-bit
loads from 64-bit loads. It also stores the full instruction map apart
from the scanner's working data. Both corrections preserved the earlier
decoder and jump-table receipts.
[Decoded jump-table discovery receipt](../evidence/intel-1.0.10072.1125/decoded-jump-tables.json)

## Reconstruction 398 · Native jump-table registration and destination walk

Intel registered the 324 validated tables and declined the 108 failed
scans. Registration retained the decoded fetch annotations and attached
the table address and index register to the transfer. For the 216
nonzero load displacements it used the table-label-minus-base expression,
with 72 `MOV32rm` instructions widened to `MOVSX64rm32`.

The registry walk skipped each table while its owner was pending. It
rescanned once the owner was ready, retaining 864 destinations in table
order and queuing 756 distinct function offsets across the fixtures.
Repeated entries remained in the table. The fixture supplies the
symbolic LEA base and the owner-ready flag.
[Decoded jump-table registration receipt](../evidence/intel-1.0.10072.1125/decoded-jump-registration.json)

## Reconstruction 399 · Jump-table labels, CFG edges, and automatic move mode

Intel initializes `jump-tables` to `basic`. The native function walk
switches it to `move` when it sees a PIC table in that mode. It writes
the reason to the log and notifies the option callback. A subsequent
walk with `move` already selected reuses the label vector.

Across 324 tables the native worker looked up 864 local labels in
table order and recorded 1,728 source and target offset pairs over the
two walks. Both walks preserved repeated case entries. The fixture
provides local label identities, a function name, and the option
callback. The native label lookup and both vector append paths ran
before temporary-reference cleanup.
[Decoded jump-table label receipt](../evidence/intel-1.0.10072.1125/decoded-jump-labels.json)

## Reconstruction 400 · Profile attachment and jump-table guard selection

The native profile reader attached Count and Miss at the decoded jump
offset. Intel's candidate collector grouped repeated case indices under
their destination label and used one copy of that destination's edge
profile. Samples at the neighboring address left the site unweighted.

Across 324 tables and 13,608 raw branch records, the native gate and
selector matched all 5,184 decisions. The index selector stops its
prefix when a destination has multiple indices. The target selector
can retain that destination with its full index list. Both paths use
the 5% site and 30% remaining-count thresholds in this replay. The
fixture supplies the block Count and the requested selection mode.
[Decoded jump-table selection receipt](../evidence/intel-1.0.10072.1125/decoded-jump-selection.json)

## Reconstruction 401 · Jump-table guards and fallback profile repair

Intel built 7,992 guards from the selected groups. The index builder
compared the decoded index with each selected case. The target builder
compared the computed destination address using either absolute or
RIP-relative loads. Every chain retained its indirect fallback.

The repair walk scaled each guard edge to the source block Count and
deducted the corresponding raw Count and Miss from the fallback. In
the 100-count example, the three guard edges received 70, 20, and 10
hits. The harness now maps Intel's temporary successor-set growth
routine for switches with three destinations. It exercised that path
in 1,296 of 3,780 builds.
[Decoded jump-table guard receipt](../evidence/intel-1.0.10072.1125/decoded-jump-guards.json)

## Reconstruction 402 · Aggressive index promotion moves fetches to the fallback

With Intel's default aggressive index setting, all 1,188 selected
switches qualified for fetch extraction. The native rewrite moved
the LEA, indexed load, and ADD out of the guard path. The fallback
begins with those instructions in their original order, followed by
the original indirect jump. A missing aggressive mark or target mode
kept the fetches in place in all 2,376 controls.

The insertion worker reverses its temporary instruction vector in
place. The harness now extracts a fresh vector for each capacity
test. All 2,376 fallback layouts preserved the registered operands,
including the symbolic load displacement on 1,584 of them. Half
the layouts required the native worker to expand the fallback vector.
[Decoded PIC fetch placement receipt](../evidence/intel-1.0.10072.1125/decoded-jump-fetches.json)

## Reconstruction 403 · Four-byte PIC table entries and runtime relocation

Intel stages data opcode `0x4d73` as four zero bytes with native
fixup `0x526`. The late writer computes the destination address minus
the base symbol. It emits runtime kind 5 when that symbol denotes the
original image base and kind 6 when it denotes an offset in the
translated layout. An unbound destination leaves its zero word intact.

The writer staged 144 entries across 48 tables. The native runtime
relocator applied 768 fixups over 288 runs using two image bases and
three translation displacements. Both positive and negative table
entries matched the expected values. The fixture supplies the two
symbol references used by each table item.
[PIC table emission receipt](../evidence/intel-1.0.10072.1125/pic-table-emission.json)

## Reconstruction 404 · Relocated index guards and PIC fallback execution

Intel's encoder and writer emitted the index guards and the moved
fetch sequence. The native table writer supplied the offsets for
464 entries. The fallback's RIP-relative LEA reached that relocated
table. Each signed entry then reached its own translated destination.

All 928 execution pairs matched across 176 translations at two bases.
The 704 guard hits skipped the fetch sequence. The other 224 cases used
the relocated table and original indirect jump. Both paths preserved
the checked return value, stack, and nonvolatile registers. This replay
covers signed loads with zero indexed displacement and volatile fetch
registers. The fixture supplies the destination labels and table slots.
[Relocated PIC index execution receipt](../evidence/intel-1.0.10072.1125/pic-index-execution.json)

## Reconstruction 405 · Relocation of the displaced PIC load

Intel's encoder emits fixup `0x84` for the indexed load. The native
assembler folds the supplied table and original-base symbols into a
displacement. The late writer checks `Mov32PICJumpTableMov` and writes
runtime kind 4. The 84 missing-name or missing-tag controls logged
the diagnostic. The fixture lets logging return, and the native code
then writes the same displacement and fixup.

The native relocator applied 432 fixups, including 144 negative
runtime displacements. When the translated table offset was below
the original anchor RVA, the writer diagnosed the negative offset
and recorded its unsigned low word. The runtime rejected all 72
such records at the tested base separations.
[Displaced PIC load relocation receipt](../evidence/intel-1.0.10072.1125/pic-load-relocation.json)

## Reconstruction 406 · Image-base-relative PIC switch execution

The native writer and runtime relocator kept the LEA pointed at the
original image base. Runtime kind 4 moved the indexed load to the
translated table, and kind 5 made each entry resolve to its translated
case. The fixture supplies the placed labels for the original base,
table and cases.

All 2,784 original and translated execution pairs agreed across 528
translations at two original bases and two translated offsets. The
2,112 guard hits skipped the fetch sequence. The 672 fallback cases
used the relocated table. In 176 translations the native front end
widened a source `MOV32` to a signed load. The runs checked return
values, stack and nonvolatile registers.
[Image-base-relative PIC execution receipt](../evidence/intel-1.0.10072.1125/pic-image-base-execution.json)

## Reconstruction 407 · Target-address PIC guards with RIP-relative loads

With target-address mode enabled, Intel kept the table load and
address calculation ahead of the guards. Each guard loaded one
translated case address with RIP-relative `LEA`, compared it with
the computed jump address, and branched on equality. A miss took the
original register jump. Both entries for a repeated case could reach
the same guard.

The native scratch selector reused the index in 144 of 384 translations.
The fixture supplies index liveness and the placed case labels. All
2,048 execution pairs agreed at two image bases, including 1,856
guard hits and 192 fallbacks. The replay uses signed loads with zero
indexed displacement and checks the relocated guard addresses.
[PIC target-address execution receipt](../evidence/intel-1.0.10072.1125/pic-target-execution.json)

## Reconstruction 408 · Absolute target-address guard emission

Intel attaches `Mov64ImmToReg` to both `MOV64ri` and RIP-relative
`LEA` in target-address guards. The staging and binding workers check
for the named annotation on an absolute move. They accept its presence
with either boolean payload. The updated harness runs Intel's boolean
annotation writer and preserves the annotation on the relative form.

All 1,040 late writes put the supplied placed case address in the
eight-byte immediate. The writer emitted zero relocation rows for
those moves. With the initialized relocation flag left clear it logged
a late diagnostic. Setting the flag and supplying the annotation reached
the offset check in 416 runs. The missing-name and missing-tag controls
also logged diagnostics during staging and binding. The fixture lets
those diagnostics return and supplies the placed case addresses.
[Absolute target-address emission receipt](../evidence/intel-1.0.10072.1125/pic-absolute-address.json)

## Reconstruction 409 · Native lowering of bound PIC tables

Intel's table lowerer creates a data block and emits one `0x4d73`
instruction per registered destination. It preserves duplicate entries
in their original order. Each instruction carries the destination
symbol and the table's offset-zero label. A nonzero source displacement
selects the separately registered base symbol for that second operand.

The fixture copies the native bound labels and supplies the placed case
addresses. An earlier native data block gives the table a nonzero
layout offset and lets the writer assign its own table label address.
All 512 entries across 192 tables matched the emitted words and fixups,
including 64 repeated entries and 128 negative words. The runtime
replayed those fixups at two bases for 1,024 matching writes.
[PIC table lowering receipt](../evidence/intel-1.0.10072.1125/pic-table-lowering.json)

## Reconstruction 410 · Eight-byte table items and module output

The absolute table path lowers to opcode `0x4d74` and stages an
eight-byte slot with fixup `0x527`. The append worker copies the
placeholder into the module buffer before resolution. All 288
late writes reached the per-instruction buffers. The copied slots
stayed zero through the observed writer span.

With the relocation flag clear, the writer logged a diagnostic and
emitted 144 kind-zero rows in the layout vector. The native relocator
rejected that vector in all 192 replays that supplied it, in both
runtime and static modes. Setting the flag suppressed those rows and
the relocator left the copied placeholders intact. The fixture supplies
placed case symbols and exercises both membership outcomes in the
writer's symbol map.
[Absolute table output receipt](../evidence/intel-1.0.10072.1125/absolute-table-output.json)

## Reconstruction 411 · Executing switches with native bound tables

The switch replay now passes Intel's bound destination vector to the
native table lowerer. The writer places the table on an eight-byte
boundary after the emitted guards, fallback and case code. It resolves
each word using the table label or the original image base. The fixture
supplies the profile inputs and the placed case labels.

All 5,760 execution pairs agreed across 1,088 translations and 2,880
generated table entries. The replay covers both index and target-address
guards with a table-relative load, plus index guards with an
image-base-relative displaced load. It observed 4,672 guard hits and
1,088 fallbacks. The native lowerer preserved all 320 repeated slots.
[Bound PIC switch execution receipt](../evidence/intel-1.0.10072.1125/bound-pic-execution.json)

## Reconstruction 412 · Image-base-relative PIC tables in target mode

The native target-address guards also work with the displaced fetch.
Intel keeps the fetch ahead of the comparisons, loads each case address
with RIP-relative `LEA`, and preserves the original indirect fallback.
The replay follows the native `Mov64ImmToReg` annotation and checks the
original-base LEA, the displaced load and the table words separately.

All 6,144 original and translated executions agreed across 1,152
translations, two image bases and two translated offsets. The replay
observed 5,568 guard hits and 576 fallbacks. Intel widened the source
load in 384 translations. The fixture supplies the placed code labels,
branch profiles and index liveness.
[Image-base-relative target execution receipt](../evidence/intel-1.0.10072.1125/image-base-target-execution.json)

## Reconstruction 413 · Absolute tables under the default mode

Intel registered the decoded memory jumps as eight-byte absolute
tables. The disabled mode cleared the function's availability byte
and the population worker skipped all 24 of those tables. The default
`basic` mode stayed at its initial value for absolute tables. Each
enabled mode bound the destinations and kept duplicate entries.

The replay passed 96 bound tables to the native writer, including 24
in `basic` mode. It checked both source relocation settings and 32
tables whose final entry failed the instruction-boundary check. The
256 valid entries reproduced the kind-zero layout rows and zero module
slots from checkpoint 410. The fixture supplies the memory jump's
symbolic table address and the placed case labels.
[Absolute table mode receipt](../evidence/intel-1.0.10072.1125/absolute-table-mode.json)

## Reconstruction 414 · Mixed-format table placement and relocation

The native writer lowered two PIC tables and one absolute table in
registry address order. The fixture supplies the registry and placed
case labels. The harness now maps the iterator instructions between
table blocks. Across 48 layouts, Intel emitted 144 blocks and 256
bytes of eight-byte alignment padding.

The relocator stopped at the first kind-zero row in all 48 replays
that supplied one. It retained earlier PIC writes in 32 of those runs.
Later entries and absolute slots stayed zero. The alternate flag
setting let the relocator apply every PIC row and left the absolute
slots unchanged.
[Mixed table output receipt](../evidence/intel-1.0.10072.1125/mixed-table-output.json)

## Reconstruction 415 · Writer failure before payload copy

The normal writer checks the relocator's return before calling the
thunk worker. It took the failure branch for all 24 rejected queues,
including 16 with earlier PIC writes already applied. The 24 accepted
queues reached the thunk call boundary with the expected buffer and bases.

The static writer reserved a PE section before applying the fixups.
All 24 rejected queues left that section's payload zeroed. The 24
accepted queues copied the relocated payload. The replay compared the
private PE bytes and preserved the overlay in both layouts.
[Mixed table writer handoff receipt](../evidence/intel-1.0.10072.1125/mixed-table-handoff.json)

## Reconstruction 416 · Absolute relocation state initialization

The relocation state starts in the zero-filled portion of `.data`.
The native initializer clears both the absolute relocation byte and
its neighbor with one word store. The direct-reference audit in PE
unwind-described code found five byte checks and that single store.
Both writer guards and two section-processing gates read the absolute
relocation byte. A separate allocation gate reads the adjacent byte.

The branch replay covered nine combinations of supplied values and
confirmed the two bytes control independent decisions. The native
initializer cleared both after every run. A producer for a nonzero
absolute relocation byte remains unverified for this Intel build.
[Absolute relocation state receipt](../evidence/intel-1.0.10072.1125/absolute-relocation-state.json)

## Reconstruction 417 · Function ownership before table emission

Intel walks the function address tree before opening each local table
registry. A nonzero ignored byte skips the owner and its entire registry.
The writer records a metadata index for every active function, including
ones with empty table registries. It emits tables in function address
order, then in table address order within each owner.

The 98 native replays checked 192 registered table instances. The active
owners yielded 64 PIC tables and 32 absolute tables. The worker built
256 data instructions and attached each block to its function. A missing
metadata index triggers an assertion. When the fixture lets the handler
return, the native map inserts index zero for that function.
[Function table traversal receipt](../evidence/intel-1.0.10072.1125/function-table-walk.json)

## Reconstruction 418 · Owner selection through relocation and output

The native function walk now passes its actual block pointers to the
writer. The replay initializes relocation state with Intel's initializer
before resolving the table fixups. Native code skips the resolution loop
when the pending vector is empty. The harness now includes that guard.

The 64 layouts covered 96 emitted tables and 16 empty table queues.
With all absolute-table owners excluded, both writers accepted the
remaining payload. Whenever an absolute table survived, its kind-zero
rows stopped the normal writer before the thunk call and the static
writer before the payload copy. All 64 normal rejections retained
earlier PIC writes in their private buffers. The fixture supplies the
function states, bound case symbols, and a leading block.
[Owner-selected table output receipt](../evidence/intel-1.0.10072.1125/function-table-handoff.json)

## Reconstruction 419 · External references before table label binding

Intel validates external references to local labels before it binds
table destinations. It looks up nonzero offsets in the decoded
instruction map and warns on the first missing boundary. A known
reference also clears the function's eligibility when the source
relocation byte and its alternate context byte are both clear.

With source relocations enabled, an invalid boundary causes Intel to
mark the function ignored. The default path releases the instruction
tree, clears both edge-pair vectors while retaining their capacity, and
adds the local symbols to the binary context's set. `strict` and
`use-old-text` preserve the decoded state during this operation, unless
`aggregate-only` is set. All three settings initialize to false.

All 512 replays matched, covering 96 warnings, 48 ignored functions and
30 cases that cleared the decoded state. The fixture supplies external
reference records and uses Intel's x64 decoder for the boundaries.
[External reference validation receipt](../evidence/intel-1.0.10072.1125/external-reference-validation.json)

## Reconstruction 420 · External-reference decisions reach the writer

The original caller runs the reference checker and then binds the
table, including on an ignored owner. Binding preserved all 192 case
slots across 48 decoded absolute switches and cleared the pending
source-to-table records. The caller then skipped the eight owners whose
ignored byte was set.

The writer replay carried the bound labels and observed owner bytes
into a function registry with two PIC controls. The ignored owners
left no absolute table in the writer's output. Both output drivers
accepted those layouts. Sixteen replays with source relocations off
cleared eligibility without setting the ignored byte. Those tables
still reached the writer. Both drivers rejected all 40 layouts that
retained an absolute table.
[Absolute owner handoff receipt](../evidence/intel-1.0.10072.1125/absolute-owner-handoff.json)

## Reconstruction 421 · FH4 header and split-function map admission

The original `EH::CXXFH4` methods validate and expand the source header.
The first byte controls the optional compressed BBT and catch-frame
fields and the unwind and try-map RVAs. Intel's length and shift tables
decode unsigned integers from one through five bytes. For a separated
function, the reader selects the first run of metadata with a matching
function RVA, including when the split map repeats the key.

Across 340 accepted headers the methods selected the expected IP-to-state
map and expanded the optional fields. Sixteen rejection cases reached
all twelve header or extent assertions. The tested map extents must be
strictly below the image size. These replays end before entry lifting.
[FH4 header receipt](../evidence/intel-1.0.10072.1125/fh4-header.json)

## Reconstruction 422 · Native lifting of FH4 records

The original loader returned an owned `EH::FH4LSD` object. It preserved
the IP-to-state deltas and decoded states, and expanded each try range
and its catches. It retained the raw catch header and resolved compressed
continuation offsets from the source function's start RVA. The absolute
form kept its signed 32-bit values. The GS variant also copied all three
source GS words and set its payload marker.

All 112 native runs matched across 1,200 unwind rows, 120 try entries,
416 catches, and 1,360 IP states. The replay checks all four unwind
encodings, the values retained in unused unwind fields, and ownership
after vector growth. The typed cases cover the source `0x22` header from
the historical work. Symbol binding and output serialization follow
this loader.
[FH4 lifting receipt](../evidence/intel-1.0.10072.1125/fh4-lift.json)

## Reconstruction 423 · FH4 continuation and block-state binding

Intel's `FH4Writer` accumulates source IP deltas and resolves each
address to a local label. It binds catch continuations to labels and
registers missing secondary entries in the function and binary context.
The replay supplies the local labels and names for those data objects.

For block states, the original worker advances through the IP map when
the block's label matches the current entry. It uses the last state of
consecutive rows with the same label and carries that state to subsequent
blocks. It starts at state `-1`. The tests covered duplicate states,
unmatched labels and different block orders.

The native replays checked 96 IP labels, 180 catch continuation symbols,
60 new secondary entries and 720 block-state assignments. The lifted
object's shared reference counts returned to their initial values.
[FH4 writer binding receipt](../evidence/intel-1.0.10072.1125/fh4-writer-binding.json)

## Reconstruction 424 · Typed catch descriptors before image layout

The original `FH4Writer` prepares a type record for an eligible typed
catch. It copies the 16-byte source descriptor header and the terminated
name into an eight-byte-aligned zero-filled payload. The new `TYPEDATA`
symbol becomes both the output record's label and the catch's type
symbol. The cache key is the source descriptor address. Repeated catches
share that symbol and release the temporary duplicate payload.

The 144 native runs covered 576 typed catches, 72 cloned records and
72 cache hits. Exact function-address matches and the writer's option
byte can skip cloning. The fixtures supply the source descriptor bytes,
the handler-function entries and the assembler symbol service.
[FH4 type preparation receipt](../evidence/intel-1.0.10072.1125/fh4-type-data.json)

## Reconstruction 425 · Catch records after symbol placement

The original `FH4Writer` stages each catch with its encoded length and
the offsets of its 32-bit reference fields. For catches with one or two
continuations it sets flag `0x08` in the expanded record and emits those
continuations as image RVAs. The source table retains its original bytes.

Native replay reproduced the historical typed catch byte-for-byte with
supplied placements. The source header `0x22` becomes `0x2a`, the type
and handler RVAs are 64 and 27, and both continuation RVAs are 4. An
exact source-function entry supplies its placed symbol in preference to
the caller's fallback symbol. When the writer's reference-tracking mode
is set, the type retains its source RVA and the writer tracks the other
reference fields for the final copy.

The 160 replays checked 960 catches, 14,560 staged bytes, 2,560 reference
fields and 480 expanded-header updates across both personality forms and
all five compressed widths for adjectives and stack slots.
[FH4 catch emission receipt](../evidence/intel-1.0.10072.1125/fh4-catch-emission.json) · [Historical typed catch](../evidence/historical-chapters/TYPED-FH4-EMISSION-20261030.md)

## Reconstruction 426 · Catch bytes and reference RVAs in the output

The original writer emits the compressed catch count followed by each
staged record in source order. Its final-copy helper converts tracked
field addresses within each staged range to output RVAs and appends
them to the relocation vector. It removes the copied fields from the
pending list and preserves fields outside the range. With tracking
disabled the helper copies the bytes directly.

The 288 replays checked 960 catches, 12,480 destination bytes and 960
exported reference RVAs. The fixtures supply buffer placement and cover
empty and prepopulated relocation lists. Native growth occurred 324
times and preserved earlier entries before releasing the old storage.
[FH4 catch copy receipt](../evidence/intel-1.0.10072.1125/fh4-catch-copy.json)

## Reconstruction 427 · Complete unsplit FH4 metadata writer

The pinned writer ran from entry to return using natively lifted and
bound FH4 data and supplied block and symbol placements. It wrote the
runtime-function row, PE unwind information, function-info header,
unwind actions, try and catch maps, and IP-to-state map. Ordinary FH4
and the GS variant preserved their supplied unwind-code bytes. The GS
fixtures also retained the three trailing source words.

The IP writer follows placed block order. It emits a record only when
the exception state changes at a nonempty block, with its IP delta
measured from the previous emitted boundary at block start plus one.
When there are no transitions it writes an empty map and clears the
header pointer. The fixtures exercised both original and reordered
assembly and supplied the final placements.

All 128 replays matched 13,440 output bytes and 896 relocated field
positions. They checked 192 IP transitions, 1,024 staging-vector
releases, source-image integrity and the lifted object's reference
counts after the writer returned.
[FH4 image metadata receipt](../evidence/intel-1.0.10072.1125/fh4-image-metadata.json)

## Reconstruction 428 · Hot and cold FH4 metadata

When the layout splits an originally unsplit function, the native writer
sets the split flag and emits separate hot and cold metadata buffers. The
16-byte cold runtime record contains chained unwind information and
preserves the source frame byte. The writer places the hot metadata after
that cold record in RVA space and records the corresponding fixup positions.

The split IP table has two rows and each part starts its state tracking
at `-1`. A part with no emitted transitions keeps its map RVA and has
a zero part-start field. Its map contains an encoded zero count. The
unsplit writer clears the header map RVA for the same empty-map case.

The 128 replays matched 17,728 output bytes, 1,344 relocation positions,
128 chained unwind records and 160 nonempty state transitions across the
two buffers. The fixtures supply the hot and cold block placements.
[FH4 split metadata receipt](../evidence/intel-1.0.10072.1125/fh4-split-metadata.json)

## Reconstruction 429 · FH3 admission and metadata ownership

Intel's `CXXFH3` selects the GS path when the low 29 bits of the magic
word equal `0x19930522`. The native loader preserves the entire header
word, reads fixed-width unwind, try, and handler records, and keeps IP
rows in the half-open runtime-function range in source order. Duplicate
IP entries and zero action RVAs survive lifting.

The 192 ordinary and GS lifetimes checked 480 unwind actions, 384
handler records, 256 retained IP rows and 640 filtered rows. Native
cleanup released all 1,600 allocations. Eight mismatched magic values
took the rejection branch before the supplied enclosing reader ran.
[FH3 lifting receipt](../evidence/intel-1.0.10072.1125/fh3-lift.json)

## Reconstruction 430 · FH3 instruction boundaries and exception states

The native FH3 binder looks for a decoded instruction at an IP row's
function-relative offset. If the exact offset is absent it checks one
byte earlier and binds that instruction's label. It skips the lookup
when the offset is at or beyond the decoded owner's length.

The state pass starts at `-1`, advances on the next matching label, and
uses the last state in a run of adjacent rows bound to that label. The
120 replays checked 480 IP rows, including 120 preceding-byte matches
and 150 out-of-range rows, and 528 block-state assignments.
[FH3 writer binding receipt](../evidence/intel-1.0.10072.1125/fh3-writer-binding.json)

## Reconstruction 431 · Unsplit FH3 output and zero cleanup actions

The native FH3 writer preserved all 128 zero cleanup-action RVAs in the
fixtures. An exact action-function match supplied no new cleanup symbol
during preparation, so the writer retained that action's source RVA.
The symbol returned by the supplied cache was used for the other
nonzero action. Reference tracking exported the field position for the
rewritten action.

All 128 lifetimes matched the complete unsplit metadata output, including
26,624 bytes, 1,024 reference RVAs and 512 IP records. The FH3 state writer
starts from `-2` and writes absolute IP RVAs at block start plus one.
The fixtures cover typed and untyped catches, ordinary and GS metadata,
and placed blocks in two orders. Source bytes and the reader's ownership
were checked through native return and destruction.
[FH3 image metadata receipt](../evidence/intel-1.0.10072.1125/fh3-image-metadata.json)

## Reconstruction 432 · FH3 hot and cold IP records

The split FH3 writer puts hot IP rows and then cold IP rows into one
fixed-width array. It stores their combined count in the function-info
header. Each part starts from state `-2`, so the cold part emits its
first nonempty block even when its state equals the last hot state.
The writer preserves part order when the cold code has lower RVAs.

The native replays matched 57,344 bytes, 2,432 reference positions,
1,024 IP rows and 256 chained unwind records across both personality
forms. The fixtures used supplied block and symbol placements and
covered cold code on either side of the hot code.
[FH3 split metadata receipt](../evidence/intel-1.0.10072.1125/fh3-split-metadata.json)

## Reconstruction 433 · Windows SEH scope validation and lifting

The GS SEH reader requires a positive scope count and nonempty ranges
contained within the enclosing runtime function. A filter value of `1`
requires a nonzero landing-pad RVA. Accepted records stay in source
order. The loader expands each 16-byte scope to a 48-byte owned record
and copies the three GS words after the final scope.

The 45 replays checked 369 scope records, including nested and reordered
ranges. Eight rejected fixtures exercised each of the five native
validation branches. The ownership checks covered 15 replacements of
an existing object and 360 releases.
[SEH lifting receipt](../evidence/intel-1.0.10072.1125/seh-lift.json)

## Reconstruction 434 · SEH scope boundary labels

The native SEH binder uses the exact label for the start. For an end
that falls between decoded instructions, it uses the first instruction
after that boundary. A scope with a zero landing-pad RVA stores the
bound end label in its landing-pad slot. An explicit landing-pad RVA
gets its own label lookup.

The 72 replays checked 264 scopes, including 128 ends advanced to the
next instruction and 168 inherited landing-pad labels. A control with
no following instruction reached the native missing-boundary diagnostic.
[SEH writer binding receipt](../evidence/intel-1.0.10072.1125/seh-writer-binding.json)

## Reconstruction 435 · SEH protected-block memberships

The native state pass finds each scope's bound end in block order and
walks backward from the previous block through the start label. Every
visited block gains its landing pad, and the landing pad records that
block. The writer then sorts both lists by block pointer, removes
duplicates and marks each block in the layout as processed.

The 96 replays covered 352 scopes and 792 block visits. Native assignment
produced 1,112 memberships and removed 256 duplicate pairs. The fixtures
supplied different logical orders, physical block orders, and landing-pad
tables. Lookup entered the collision path 80 times.
[SEH scope membership receipt](../evidence/intel-1.0.10072.1125/seh-scope-membership.json)

## Reconstruction 436 · SEH ranges after block placement

The native writer gathers the blocks recorded for each landing pad in
final layout order. It starts a new protected span at each gap in layout
indices and places the end symbol at the last block's emitted end. The
fixtures show that scopes sharing a landing pad use the same block
membership list. The writer orders the resulting spans by end RVA and
removes adjacent duplicates with equal start, end and source filter.

All 128 ordinary and GS replays matched the complete metadata from
split and unsplit layouts. The writer emitted 1,024 spans after removing
160 duplicates and preserved filter value `1` and zero landing-pad RVAs.
The checks matched 22,528 output bytes and 2,064 exported reference
positions with supplied block and symbol placements.
[SEH image metadata receipt](../evidence/intel-1.0.10072.1125/seh-image-metadata.json)

## Reconstruction 437 · Plain and GS-only unwind records

The plain writer copies the unwind header and the aligned unwind-code
array. The GS-only writer also writes the placed handler RVA and retains
the three source GS words. Both use the cold-chain record for a split
layout. The GS preparation method skips symbol creation when the handler
already has a function entry and otherwise uses the supplied cache hit.

The 120 replays checked both writers through native return across five
unwind slot counts. All 5,120 bytes, 310 exported reference positions and
60 cold-chain records matched. The GS reader's owned record was released
after each lifetime.
[Plain and GS-only unwind receipt](../evidence/intel-1.0.10072.1125/basic-unwind-metadata.json)

## Reconstruction 438 · Native exception-writer registry

The pinned build constructs five writer objects for eight metadata
kinds. The ordinary and GS forms of SEH, FH3 and FH4 share a writer.
The reader's kind selects plain unwind at `0`, SEH at `1` and `5`, FH3
at `2` and `6`, FH4 at `3` and `7`, and GS-only unwind at `4`.

The constructors identify the integer gate as
`EnableBTExceptionHandling`, with default `1`. A zero value skips the
registry. All five writers copy the `StaticBT` byte, whose default is
zero. This is the reference-tracking mode exercised in the prior
metadata writer replays.

The 36 replays verified 120 constructed writer objects and 192 native
lookups with their retained reference counts. Twelve zero-gate controls
left the registry empty.
[Exception writer registry receipt](../evidence/intel-1.0.10072.1125/exception-writer-registry.json)

## Reconstruction 439 · Native dispatch to the registered writers

The binding and state-assignment callers find the source metadata at
the exact function address and look up its kind in the writer registry.
They dispatch the six SEH and C++ kinds, and bind the three families to
distinct scope-kind values. Plain and GS-only metadata skip both passes
and still select their emitters through the registry.

The 160 replays checked 24 binding, 24 state-assignment and 32 emission
calls, including argument pointers, missing source records and unknown
kinds. The dispatch slices stop at the selected native call. The writer
receipts exercise the corresponding methods through return.
[Exception writer dispatch receipt](../evidence/intel-1.0.10072.1125/exception-writer-dispatch.json)

## Reconstruction 440 · Original Windows LBR producer evidence

The original checkpoint 364 chapter is recovered. Its recorded addition
and formatting edits reproduce the independent file read byte for byte.
The final recorded patch matches its original line positions and context.
[Recovered producer chapter](../evidence/historical-chapters/WINDOWS-LBR-PRODUCER-20261107.md) · [Source receipts](../evidence/historical-chapters/index.json)

The chapter reports 663 format initialization and 131 gather replays
on Windows `10.0.26100.9711`. It records that the identified Intel INFO
paths copy the third hardware word into the ETW record unchanged. The
ETW handoff is supported by the original static analysis. The later
checkpoint 379 distinguishes global format selection on CPU 0 from
capability on the sampled CPU. The new recovery verifies the historical
document. Replaying the producer still depends on the pinned kernel.
[Historical review](HISTORICAL-REVIEW.md) · [Checkpoint 379 fingerprint](../evidence/retained-checkpoints.json)

## Reconstruction 441 · Exception records in the shared image buffer

The original image writer appends each native writer's cold record before
its hot record, using one-byte alignment for both. It stores their separate
RVA ranges and the source metadata kind in the outgoing function row. The
next function starts at the previous hot end. An unsplit function stores an
empty cold range at the start of its hot metadata.

The replay feeds native output from all five registered writers into this
continuation in forward and reverse order. Across 32 buffers and 256
function rows, both runs matched all 33,024 appended bytes, 128 cold records,
and ranges covering 1,984 reference positions. The native append routine
grew its output 116 times and released both ordinary and aligned temporary
vectors. The replay supplies code placements and carries the vectors
between the original writer and its caller's continuation.
[Exception image append receipt](../evidence/intel-1.0.10072.1125/exception-image-append.json)

## Reconstruction 442 · Native metadata in the static exception directory

The static writer rebases the reference words reported by the native
metadata writers. It collects the first 12 bytes of each nonempty hot
or cold span, merges those runtime-function entries with the original
directory, then sorts the combined table by function start RVA.

Across 64 private PE buffers, the replay carried 128 function records
from the native writers through the shared buffer and final section
writer. The 32 enabled cases produced 96 translated and 48 source
runtime-function entries, and rebased 992 reported words. The disabled
cases kept the original directory. Code placement and the original PE
sections are supplied by the fixtures.
[Native exception directory receipt](../evidence/intel-1.0.10072.1125/native-exception-directory.json)

## Reconstruction 443 · Table classification from a data reference

The binary context constructor clears the source relocation flag. The
x64 data-reference resolver runs the jump-table classifier only when
that flag is set. It registers a table only when the classifier returns
the PIC kind and the caller permits registration. A recognized absolute
table resolves through the ordinary data lookup. That lookup also returns
the byte offset for references inside the data object.

All 76 replays matched. The classifier recognized eight absolute and
eight PIC candidates, and the resolver registered four permitted PIC
tables. The replays use native classification, registration and symbol
resolution with supplied section data and relocation entries. Normal
production output for an absolute table still requires a captured case.
[Reference table resolution receipt](../evidence/intel-1.0.10072.1125/reference-table-resolution.json)

## Reconstruction 444 · Entry points for references into other functions

The native resolver queues references into another function's code. The
post-decode worker skips zero addresses, references to the same function,
and addresses outside a known function. For a target inside another
function it registers a secondary entry at the target offset. References
to a function's start use the existing entry. The alternate context flag
allows references from an ignored source to reach these rules.

All 32 replays checked the resolver's 288 queued references, plus 64
controls. The worker called the secondary-entry routine 120 times and
created 72 new associations. It warned on 36 references into unrelated
fragments and retained eligible entries. A second pass through each
drained queue left its entries intact. The fixtures supply source
extents and labels. The replay records the warning condition before
formatting it.
[Interprocedural reference receipt](../evidence/intel-1.0.10072.1125/interprocedural-references.json)

The matching upstream BOLT resolver names the registration gate
`IsPCRel`. Its reference worker names the ignored-source override
`HasBATSection`. These source names identify the corresponding policy
in the replay. The Intel binary supplies the measured decisions.
[Upstream data reference resolver](https://github.com/llvm/llvm-project/blob/f7fe6f1a86f3ad5e773a22e301b844ac08938c83/bolt/lib/Core/BinaryContext.cpp#L621-L651) · [Upstream queue policy](https://github.com/llvm/llvm-project/blob/f7fe6f1a86f3ad5e773a22e301b844ac08938c83/bolt/lib/Core/BinaryContext.cpp#L1587-L1611)

## Reconstruction 445 · Secondary entry ordinals and dependency analysis

The native symbol lookup reports entry zero for the primary symbol. For
a secondary entry with a block, it counts secondary entries in the
function's block vector. Otherwise it starts at one again and counts
entries in the source-address-ordered label tree. In a partial block
vector, these separate orders can yield the same ordinal for two labels.

The replay carried the associations created by the native reference queue
into the original symbol lookup. All 48 primary and 60 secondary queries
matched across 48 supplied block vectors. The dependency-analysis caller
passed every resolved primary and rejected every secondary or unresolved
symbol at its entry gate.
[Secondary entry ordinal receipt](../evidence/intel-1.0.10072.1125/secondary-entry-ordinals.json)

## Reconstruction 446 · Cross-function entries become basic-block boundaries

Intel's driver binds jump-table labels, drains the cross-function reference
queue, then builds each eligible function's control-flow graph. An interior
reference can create a missing local label. The block builder finds that
label at the decoded instruction offset and starts a block there. A local
label that already exists also starts a block when the queue is empty.
Repeating a reference reuses its label. Reversing reference order preserves
the source-address order of the blocks.

Across 120 replays, 168 queued references created 72 missing local labels.
The original block builder partitioned 540 decoded instructions into 312
blocks. Their input offsets, operands, ordinals and symbol mappings all
matched. With alignment preservation enabled, a label at offset four
immediately after a NOP retained four-byte alignment. The fixtures supply
two x64 instruction sequences, temporary symbol identities and source-offset
annotations. This replay ends before the builder adds successor edges.
[Secondary entry block receipt](../evidence/intel-1.0.10072.1125/secondary-entry-blocks.json)

## Reconstruction 447 · Complete initial graphs for secondary entries

Intel's CFG builder adds recorded taken edges first, then inferred
fall-through edges. A conditional branch to the very next instruction
produced two successor slots pointing to the same block. A branch over a
secondary entry left that entry in the layout with zero local predecessors
and a valid external entry ordinal. Both behaviors matter when attaching
branch counts to the graph.

The original builder returned success on all 50 runs across five x64
functions. All 40 taken edges and 82 fall-through edges agreed with an
independent disassembly, including backward branches. The replay verified
both directions of every edge, all 152 block extents and layout positions,
and all 60 secondary entry ordinals after Intel released the decoded
instruction tree. It supplies branch records from native decoding and
uses one fragment with empty exception and unwind data.
[Secondary entry CFG receipt](../evidence/intel-1.0.10072.1125/secondary-entry-cfg.json)

## Reconstruction 448 · Raw profiles on the graphs Intel actually builds

For a conditional branch to the next instruction, the raw-profile writer
visits both successor slots and finds the first slot both times. A profile
with 17 traversals and three misses produced `(34, 3)` in the first slot
and `(0, 0)` in the second. The same profile on a branch with a distinct
taken target produced `(17, 3)` on that edge. An unknown miss count stayed
unknown in the populated slot.

The primary-entry counter sums incoming records at the exact function
start. In the backward-branch case, 23 external arrivals and 17 internal
returns to the start gave a function count of 23 and a first-block count
of 40. With 41 external arrivals at a secondary entry alone, the function
count was zero and the first-block count stayed unknown.

Both runs matched across 100 graphs, 196 constructed BTF0 records and
230 successor slots. The native reader supplied the profile trees, and the
writers updated the block objects produced by the original CFG builder.
The numbers describe these stages before later flow repair or layout.
[Secondary entry profile receipt](../evidence/intel-1.0.10072.1125/secondary-entry-profiles.json)

## Reconstruction 449 · Branch counts and entry points after CFG normalization

Given the raw writer's two slots for a branch to the next instruction,
the ordinary normalizer removed the jump and merged `(34, 3)` and
`(0, 0)` into `(34, 0)`. It also reset an unknown miss count to zero.
The destination still listed the source twice in its predecessor vector.
A second normalization left that state intact. With Intel's type-nine
dynamic-branch annotation on the jump, each pass counted the duplicate
and retained the jump and both slots. Branches with distinct destinations
kept their counts and misses.

Removing the only NOP in a block preserved the empty block and its entry
ordinal when an external reference had registered that offset. With only
a local label, Intel retired the block and forwarded its incoming edge.
A profile record arriving at the same offset did not give it entry status.

The replay ran normalization twice on each of 104 graphs. It verified
18 ordinary merges, 18 preserved dynamic pairs and 36 distinct pairs.
Of 16 NOP removals, eight retained an empty secondary entry and eight
retired the block. The native CFG builder, raw profile writers and
normalizer shared the same block objects. The replay invokes these
workers separately and omits intervening profile finalization.
[Secondary entry normalization receipt](../evidence/intel-1.0.10072.1125/secondary-entry-normalization.json)

## Reconstruction 450 · The complete raw-profile routine before normalization

Intel's raw-profile routine ran from entry to return on the block objects
its CFG builder produced. The count worker set profile quality to `1.0`,
set the branch-profile flag, and called all three finalizer workers. With
23 external entries and 17 recorded traversals of a conditional branch to
the next instruction, default block-count repair assigned 34 to both
blocks. The function count stayed at 23. Subsequent normalization removed
the jump and left one edge with 34 traversals and zero misses.

With 73 external entries, the default path left the destination count
at 34. Enabling fall-through inference assigned the remaining 39 to the
second slot and raised the destination count to 73. Normalization then
merged the two slots into an edge with 73 traversals and zero misses.
With distinct destinations and 23 external entries, inference instead
assigned six to the fall-through and kept 17 on the taken edge.

Two replays matched across 192 complete raw-profile calls, 576 finalizer
phase calls and 504 input blocks. They used four x64 functions, constructed
branch records and single-function profiling trees with empty exception
directories. Each case also ran the original normalizer separately on the
returned graph and checked its instructions, edge weights, block counts,
source offsets and surviving entry ordinals.
[Secondary entry finalization receipt](../evidence/intel-1.0.10072.1125/secondary-entry-finalization.json)

## Reconstruction 451 · Original block order, emitted bytes and execution

On the same ten-byte conditional function, the default small-function
layout worker put the arm with 17 recorded traversals immediately after
the entry. Intel swapped the two arms and inverted `JNE` to `JE`.
The arm starting at source offset six moved to output offset two, and the
other arm moved from two to six. With 73 external entries and fall-through
inference enabled, the other arm received 56 traversals. The worker
kept the original order and emitted the original ten bytes.

The duplicate-destination function shrank from six bytes to four when
the branch disappeared. Its primary entry and the secondary entry at
source offset two then shared output offset zero. In the NOP example,
the normalizer removed the instruction, but four-byte alignment on the
following block caused the writer to emit a one-byte NOP in the same
position. That function's output bytes matched its input.

Across 216 layouts of three x64 functions, 42 changed block order and
114 changed the emitted bytes. The original profile, normalization,
ordering and branch-repair workers shared the same CFG. Separate native
encoder, displacement and padding replays consumed the result. Source
and output matched in 1,728 emulated execution comparisons covering both
values of the zero flag and two register patterns. Half of those checks
started at registered secondary entries. Both runs matched the native
branch targets, return address, stack and general-purpose registers.
[Secondary entry layout and execution receipt](../evidence/intel-1.0.10072.1125/secondary-entry-layout.json)

## Reconstruction 452 · Profiles across the default layout solver threshold

The same two-arm x64 function was built with nine, ten, eleven and
twelve blocks. Intel selected Precise TSP for nine and ten. At eleven
and twelve it selected ExtTSP, encoded each instruction to measure its
size, and passed those sizes, the finalized block counts and the directed
edge weights to the solver. All 64 sets of ExtTSP input vectors matched an
independent reconstruction of what the solver should receive.

With 17 samples on the taken branch, both strategies placed that arm
first and inverted the conditional. With 73 external entries and
fall-through inference enabled, the fall-through arm received 56 samples
and stayed first. On the eleven-block input, branch repair removed eight
short jumps to adjacent blocks, reducing the function from 50 bytes to
34. The two profiles emitted different conditionals at the entry.

Two runs matched across 128 layouts. Each strategy ran 64 times, 80
layouts changed order, and ExtTSP made 1,408 instruction-size measurements.
Source and output matched in 1,024 emulated execution comparisons, including 512
from registered secondary entries. The fixtures use constructed branch
records and local target labels derived from disassembly.
[Layout threshold and execution receipt](../evidence/intel-1.0.10072.1125/secondary-entry-layout-threshold.json)

A separate Linux x86-64 host check ran the exact source and output bytes
from the 12 saved examples in checkpoints 451 and 452. It called 36 pairs
of primary and secondary entry points with both values of the zero flag
and 32 register patterns. All 2,304 pairs returned the value selected by
the original instructions. This check covers the return value on the CPU.
The emulated comparisons above also examine registers, flags and stack.
[Host return-value receipt](../evidence/intel-1.0.10072.1125/host-layout-returns.json)

## Reconstruction 453 · Direct-call samples at primary and secondary entries

The native CFG builder and raw profiler processed both functions in one
address tree. Intel attached a scalar `Count` of 17 to a call sampled
5 and 12 times. With 23 independent entries to the callee, targeting its
primary entry raised the function count to 40. Targeting either registered
secondary entry left the callee function count at 23. The caller's
instruction carried the same 17 in each case.

A missing sample left the call without a `Count` operand. An explicit
zero sample created an operand holding zero. With 73 entries to the
caller and 97 samples on the call, default count repair raised the
caller's block count to 97 and kept its function count at 73.

The 96 two-function profiles exercised 192 native CFGs and 576 finalizer
phases. Both functions shared their original blocks from construction
through normalization. The fixtures supply function extents, source
labels, a registered annotation name and arena storage. Intel decoded the
bytes, registered the secondary entries, looked up the annotation name
and allocator, and wrote and consumed the count.
[Direct-call profile receipt](../evidence/intel-1.0.10072.1125/direct-call-profiles.json)

## Reconstruction 454 · Profiled direct calls after block and function ordering

The raw profiler, callee block-ordering pass and default HFSort used the
same two native CFGs. With a call `Count` of 17 and a containing block
count of 73, HFSort assigned the arc a weight of 73. A missing or zero
call sample also yielded 73 on that arc. With 97 samples, count repair
raised the block to 97 and HFSort used 97. Across 72 images the stored
call count and arc weight differed.

Intel joined the caller and callee in 96 images and placed the caller
first. With 12,000 independent callee entries it kept them separate and
placed the callee first in all 48 images. A call to source offset six
could reach offset two within the reordered callee. With the caller
first this produced a signed displacement of +3. With the callee first,
the same target produced −16, or −12 when its block stayed at offset six.

The writer used the assigned function indices, the resolved symbol's
owning function and its block in the new layout. It resolved 288 native
fixups in 144 synthetic PE images. All 4,608 source and output execution
pairs agreed at two image bases, including both branches, both operand
patterns, the primary entries and both interior blocks. The checks covered
general-purpose registers, flags, stack guards and the return address
written by the nested call. The writer's symbol and block tables were
reconstructed from the ordering output.
[Direct-call layout and execution receipt](../evidence/intel-1.0.10072.1125/direct-call-layout.json)

## Reconstruction 455 · Inliner decisions on jointly profiled functions

With the original inliner enabled, a primary call in a block counted 73
times was inlined with an absent, zero or positive call-site `Count`.
For 17 sampled calls, Intel's own report recorded 73 from block execution
and 17 from the instruction. For a missing or explicit zero sample it
recorded 73 and zero. A block with zero executions kept its call.
The pass subtracted the block count from the callee function count,
with a floor of zero.

Registering a secondary entry also prevented inlining a call to the
**primary** entry of this ten-byte callee. Its candidate summary compared
the number of secondary entries with zero before measuring instructions.
For calls to an interior entry, the call visitor also checked the
nonzero ordinal returned by the native symbol lookup.

The complete original pass visited both functions in 192 runs. It inlined
24 sites, including four with a missing call count and four with an
explicit zero. It preserved all 64 primary calls to callees with secondary
entries and all 96 interior calls. The extra-entry controls registered
an independent reference to a callee block. Both schedule directions used
the same original objects from raw-profile attachment through cloning.
[Direct-call inlining receipt](../evidence/intel-1.0.10072.1125/direct-call-inlining.json)

## Reconstruction 456 · Emission after the original direct-call inliner

The dispatcher places function ordering before branch repair. The earlier
two-function replay had those steps reversed. Correcting the sequence
reproduced checkpoint 454's receipt byte for byte. For a caller that
acquired four blocks through inlining, HFSort measured 12 bytes. Branch
repair subsequently added a two-byte jump to its shared return block.
This difference appeared in all 24 images in which the call was inlined.

With 73 executions of the calling block and 40 callee entries, the clone
scaled the callee's 17 taken branches and three misses to 31 and five.
With fall-through inference enabled, the other arm carried 41 traversals
in the clone and moved ahead of the 31-count arm. The writer emitted
different conditional instructions for the two paths. HFSort saw no
caller-to-callee arc after a successful inline.

The connected replay emitted 96 synthetic PE images, including 72 with a
retained direct call. The native writer resolved 216 fixups. All 3,072
execution pairs agreed at both load bases, including 768 pairs from images
where the call was inlined. Each caller execution checked the stack slot
where the original call wrote its return address. The inlined path
returned with the original contents of that slot. The replay covers
inlining, block ordering, function ordering and branch repair in their
relative dispatcher order. It supplies both retained source extents and
the writer's symbol tables.
[Inlined caller emission and execution receipt](../evidence/intel-1.0.10072.1125/inlined-call-emission.json)

## Reconstruction 457 · How inlining changes misprediction optimization

The inliner updates the profile of the original callee as well as the
clone. With 200,000 callee entries, a 100,000-execution caller and
10,000 mispredictions, each copy retained 5,000 misses. Both fell below
Intel's 10,000-miss minimum. Raising the input to 20,001 misses gave
each copy 10,000 after truncation. Both then passed the profile checks.
In another case a 200,000-execution caller inlined a callee with 100,000
entries and 5,000 misses. The clone reached 10,000 and the original
callee's known counts fell to zero.

Intel built a postdominator tree directly from each function's surviving
blocks. The original callee had two independent returns, so its branch
had a virtual exit. Inlining joined both arms at the caller's continuation.
Of 28 branches that passed the profile checks, 17 reached the selector's
virtual-exit path and 11 reached its real-join path. The replay observed
the selector through that decision. Region construction and code generation
for these same branches remain open.

The branch's two outgoing counts supplied a 32-bit denominator. Intel
admitted 10,000 misses out of 200,000 traversals at the five-percent
boundary and declined 10,000 out of 200,001. In a separate profile,
inferring 200,000 fall-throughs grew the denominator from 100,000 to
300,000 and changed the decision. An unknown miss count remained unknown
through scaling and failed the profile checks.

The connected runs covered 44 constructed modules, 88 native postdominator
trees and 242 visited blocks. The reconstruction also implements the
residual block and edge calculation. Nine arithmetic controls checked
unknown values and binary64 rounding against the original routine,
including a function that retained one entry while its block count
rounded to zero.
[Profiled branch and postdominator receipt](../evidence/intel-1.0.10072.1125/profiled-mispredict-branches.json)

## Reconstruction 458 · Region construction on the original inlined blocks

Intel's per-function driver built the region manager, calculated the
postdominators, checked the instructions in both arms and constructed
the region from the original inliner's blocks. Every standalone callee
in this replay had two independent returns. Its head went into the
negative cache before Intel allocated a region node. In the inlined
caller, Intel recorded the conditional as the head, the common return
as the exit and the two arm blocks as members.

The size check counted instructions inside the two arms. A register move
in each arm cost two instructions and two blocks. Replacing one three-byte
move with three one-byte no-ops raised the cost to four instructions at
the same byte length. Replacing both raised it to six. Intel's defaults
of ten instructions and two blocks admitted every one of these layouts.
A limit of two instructions admitted the two-move case, and a limit of
one block excluded all three. Rejected regions had already gone through
instruction checks. Intel staged instructions only after the size check.

The reconstructed decoder adapter now preserves all 16 x86 conditional
jump predicates. Intel's decoder and Capstone agreed on both short and
near encodings with forward and backward targets. All 16 predicates reached
the region record unchanged when construction succeeded. Across 384 modules
the original driver ran 768 times, checked 768 arm instructions, built
64 regions and staged 224 instructions. Every staged record pointed back
to the instruction in its owning block. The replay ends at the return
from region enumeration, before the conversion stages begin.
[Profiled region construction receipt](../evidence/intel-1.0.10072.1125/profiled-mispredict-regions.json)

## Reconstruction 459 · Which inlined branches Intel converts to conditional moves

With the same hot branch profile, Intel made different decisions on two
small inlined callers. When both paths contained a register move, Intel
kept the conditional jump. When the taken path went straight to the common
exit, Intel replaced the jump with a conditional move. This held for all
16 x86 condition codes. Both shapes passed all nine conversion stages and
the stack check. The difference arose in the subsequent flag lowering.
For the two-arm case, the first flag operation needed the branch predicate
directly, which the lowering routine declined. For the one-arm case, the
first operation needed the inverse predicate, which the routine could emit.

The stack check counted spill records inside the region. The generated
prologue and epilogue each had two such records, and the interior had
zero. A zero stack-instruction limit therefore admitted the one-arm
conversion, even though the generated code allocated a 24-byte frame.
With dry-run enabled, the selection counter advanced and the original
branch remained. With rewriting enabled, the head had a single successor
with 100,000 executions and zero recorded misses.

Across 96 runs on these constructed functions, the original driver made
864 stage calls. It declined all 48 two-arm cases. It selected the
48 one-arm cases and installed 32 of them with rewriting enabled.
The independent liveness calculation agreed on 384 block and 480
instruction masks. Intel's x64 encoder emitted the reachable blocks
through the return. Across 4,096 paired emulated runs, both versions
produced the expected result, preserved the other general registers,
returned with the same stack pointer and preserved the stack guards.
Arithmetic status flags differed in 3,968 pairs. Intel's liveness mask at
the return marked EFLAGS dead in every function.
[Intel conversion and encoded function records](../evidence/intel-1.0.10072.1125/profiled-region-conversion.json)

The workspace's x86-64 CPU also executed the saved source and the
52-byte converted caller for all 16 conditions. Across all 64 combinations
of the six arithmetic flags and four pairs of register values, both
versions returned the expected value in all 4,096 comparisons.
Arithmetic flags differed at return in 4,032 pairs. Every other observed
flag bit matched. The CPU check runs the recorded bytes as isolated
functions. Emission of the surrounding Windows image and its unwind
metadata remains open.
[x86-64 host comparison](../evidence/intel-1.0.10072.1125/host-profiled-region-returns.json)

## Reconstruction 460 · The converted caller in Intel's static PE writer

After the per-function driver installed the conditional move, it walked
the caller again and retired the original move block. The block orderer
placed the shared exit between the head and the return. After branch
repair, late normalization forwarded that empty exit to the return.
This left two blocks and a 52-byte caller in the emitted PE. Dry-run
also ran the reachability walk and incremented the function counter.
It kept all four blocks at that point. Late normalization subsequently
forwarded the empty exit, leaving a 12-byte caller with a conditional
jump. The two-arm control retained its 14-byte branched caller.

The replay carried the original blocks through HFSort, branch repair,
late normalization and final block alignment. The module writer resolved
the remaining branches and the static writer appended the translated
code. Both functions were called at their source and translated RVAs
from the emitted image at two load bases. The PE entry point still
points to the source caller. These comparisons explicitly enter each
version and check both the return value and the rest of the registers.
The 96 images covered all 16 conditions and 272 resolved branch
fixups. All 24,576 emulated execution pairs returned the expected
value and stack pointer. The converted caller changed arithmetic flags
at return in 4,032 pairs.

The source PE in this checkpoint has no exception directory. With
exception handling enabled, the native metadata loop looked up each
function's source address and skipped both. The final directory writer
emitted zero runtime-function rows, including for the caller with the
new 24-byte frame.

Correction from reconstruction 461. The first replay entered the
metadata loop after the native four-byte alignment step. Replaying
from RVA `0x15a1cd` added three zero bytes after the code in each of
the 48 one-arm images, 144 bytes in total. The two-arm images already
ended on that boundary. The updated receipt includes the corrected
section sizes and PE hashes. All 24,576 execution comparisons and the
instruction bytes at both function entries still match the original run.
[Converted PE, cleanup and execution records](../evidence/intel-1.0.10072.1125/profiled-region-image.json)

## Reconstruction 461 · Which unwind record covers the converted caller

When the source caller had a Windows runtime-function entry, Intel's
plain writer emitted a new entry covering all 52 bytes of the converted
caller. It copied the four source unwind bytes, `01 03 00 00`, which
describe a three-byte prologue, zero unwind operations and no frame
register. At ten instruction boundaries from caller offset 8 through 46,
the translated stack pointer was 24 bytes below its entry value.
It had returned to its entry value at the `ret` at offset 51. The
source caller kept the entry value at every observed instruction.
The copied header contains no operation for the extra 24 bytes.

Source-record ownership determined which translated functions got
entries. With a callee entry alone, Intel converted the caller and
emitted a translated entry only for the callee. With entries for both,
the final PE contained both original rows and both translated rows.
In the recorded JNE example, the converted caller occupies RVAs
`0x180009` through `0x18003c` inclusive, and its unwind record starts
at `0x18005c`. Dry-run and the two-arm control kept their conditional
jumps and held the entry stack depth at every caller instruction.

Across 18 constructed images, Intel's source-table reader found the
same extents at two load bases. The replay supplied plain-kind source
records keyed by those addresses and pointing to the PE's unwind bytes.
Intel's registry, function binding, metadata writer and final directory
builder produced 24 translated entries alongside the 24 original entries.
All 18 files grew from 512 to 1,024 bytes of PE headers when the new
directory section was added. Across 4,608 paired x64 emulations, the
source and translated functions returned the expected value and stack pointer.
The instruction-boundary observations cover ordinary execution. Windows
exception dispatch from inside the converted caller remains untested.
[Source entries, emitted PE rows and instruction-by-instruction stack depths](../evidence/intel-1.0.10072.1125/profiled-region-unwind.json)

## Reconstruction 462 · Branch conversion inside an existing Windows stack frame

Intel installed the conditional move in callers whose prologues reserved
40, 72 or 120 bytes. Each source caller reserved Windows shadow space,
compared two registers, called the conditional callee, restored its stack
and returned. The six converted callers each occupied 63 bytes. Their
maximum stack depths were 64, 96 and 144 bytes respectively. The native
writer copied each source `UWOP_ALLOC_SMALL` record byte for byte to the
translated caller. Its allocation still described 40, 72 or 120 bytes.

The replay placed a known return address on the stack. At every body
instruction it read the allocation from the PE and checked the actual
eight bytes at the resulting return-address slot. At ten instruction
starts per converted caller, that slot was 24 bytes below the saved
return address and contained a different value. In the dry-run and
two-arm controls the recorded allocation located the saved return address
at every body instruction. This checks the serialized operation against
live stack contents in x64 emulation. Windows exception dispatch remains
open.

All 4,608 source and translated execution pairs agreed on the return value,
general registers, stack pointer and return flags. The cases covered both
outcomes of JE and JNE, two load bases, three source allocations and all
64 initial arithmetic-flag combinations. The source and translated
epilogues both executed the same `add rsp` immediately before returning.
[Frame sizes, PE unwind bytes and return-slot checks](../evidence/intel-1.0.10072.1125/profiled-stack-allocation.json)

## Reconstruction 463 · The false-dependency pass counts loop backedges

The 10,000 threshold in reconstruction 91 applies to the summed backedge
count of a natural loop. Intel's pass first discovers the loops in each
function, then visits the roots of each loop tree. A control with one
function entry and 10,000 backedges reached dependency-graph construction.
A control with 200,000 function entries and 9,999 backedges stopped before
scanning a single instruction. The original admission replay still
produces the same 4,608 worker visits. Its field names and description now
identify the loop being visited.

For a nested loop, the worker visits the child first. An outer loop with
10,000 backedges reached the graph when the inner header had zero visits.
Changing that header count to one, with zero inner backedges, caused both
loops to finish without entering the graph. Raising the inner backedge
count to 10,000 admitted the child. In the admitted outer and inner
controls the scan visited only the two blocks owned by that loop.

The same module pass ran after block reordering on 12 caller/callee
fixtures from reconstruction 462. It analyzed all 24 functions,
including four callers with an installed conditional move. All their
loop trees were empty. The worker made zero instruction scans and the
80 ordered blocks retained their instructions and successors. Together
with 12 loop controls, the replay observed 16 worker visits, eight
instruction scans and six entries to dependency-graph construction.
The positive controls stop at graph entry. The acyclic controls run
through the last function before the pass writes its diagnostic.
[Function traversal, loop counts and graph admission](../evidence/intel-1.0.10072.1125/false-dep-loop-dispatch.json)

## Reconstruction 464 · How a converted loop reaches the dependency scorer

Intel inlined a conditional assignment into a counting loop, converted its
branch to a conditional move and reordered its blocks. The dependency pass
then analyzed the same function. The input supplied 90,000 function entries
and either 9,999, 10,000 or 10,001 taken backedges. Intel assigned the sum
to the header. At 9,999 backedges it skipped the instruction scan in all
eight cases, including four with an installed conditional move.

At and above the threshold, the instructions left at the inlined callee's
return mattered. In eight cases inlining removed the return and left an
empty block where its paths rejoined. The dependency worker stopped at that
block. Keeping one NOP before the return let eight loops reach graph
construction. Intel indexed 112 instructions across those loops.

In each of the four converted cases Intel indexed 18 instructions, including
the conditional move. Its stack-offset analysis completed. Its separate
stack-reference collector then rejected the generated `lea rsp,[rsp-24]`
at the start of the conversion's temporary frame. The region returned
before baseline scoring. With conversion held in dry-run mode, the collector
accepted all four corresponding loops and the scorer returned an empty
dependency path. The pass made zero instruction edits across the 24 cases.
The receipt records each scan position, index ordinal and stage reached
for JE and JNE on the supplied function bodies and branch samples.
[Converted and branch-retaining loop traces](../evidence/intel-1.0.10072.1125/converted-loop-dependencies.json)

## Reconstruction 465 · A scalar AVX rewrite at the original defaults

Intel rewrote a scalar conversion and multiply in a decoded, inlined
counting loop with 10,000 backedges. The two instructions used each
other's result as a register input. When the branch profile contained
zero mispredictions, the earlier pass found no region to convert. The
dependency scorer then traced a two-instruction cycle, removed the
merge-source dependency in a trial, and measured an empty path.

Intel changed `vcvtsi2ss xmm1,xmm2,eax` to `vcvtsi2ss xmm1,xmm15,eax`.
It inserted `vmovss xmm1,xmm2,xmm1` immediately before the multiply.
That move takes the new low 32 bits from XMM1 and restores bits 32
through 127 from XMM2. Intel made the equivalent edit for XMM9 and XMM7.
The original x86 emitter produced the bytes of all three instructions.

Of 24 profiled runs, eight produced that rewrite. Four used the original
defaults and four held conditional conversion in dry-run mode. With
22,224 sampled callee mispredictions and the conversion installed, all
four qualifying loops stopped at its generated stack adjustment. The
other 12 runs had 9,999 backedges and stopped before instruction scanning.
[Native scores, selected registers and emitted bytes](../evidence/intel-1.0.10072.1125/profiled-scalar-merge.json)

On a Linux x86-64 AVX CPU, the source and emitted join instructions
produced identical contents in all three 256-bit registers and identical
MXCSR state in 1,440 paired executions. The inputs covered four rounding
modes, ten signed integers, distinct upper-lane patterns and one, two
or seven loop iterations. Removing just Intel's recovery move changed
the destination's upper 96 XMM bits in every case while the low scalar
results still matched.
[Host vector-lane and floating-point status comparisons](../evidence/intel-1.0.10072.1125/host-scalar-merge-lanes.json)

## Reconstruction 466 · When Intel keeps the hot/cold split after scalar recovery

With the scalar dependency rewritten, Intel first measured 41 hot bytes.
Its default `profile2` strategy assigned the unsampled branch arm and
exit to a cold fragment. The original assembler then measured 43 hot and
10 cold bytes. The trial needed three cross-fragment branches with
four-byte relative fixups. Intel rolled it back.

Padding only the cold exit exposed the exact decision. Three extra NOPs
raised the original hot size to 44 bytes. The proposed 43 hot bytes also
rounded to 44 at the two-byte comparison alignment, and Intel rolled the
split back. Four NOPs raised the original size to 45 bytes and Intel kept
the split at 43 hot and 14 cold. The AVX conversion, recovery move and
multiply stayed together and retained their operands.

When Intel had already converted the branch to a conditional move, the
trial moved only the exit. The original hot size started at 77 bytes,
and the proposed hot size was 81 with one cross-fragment jump. Five
extra NOPs tied the rounded sizes. Six were enough to retain 81 hot
and seven cold bytes.

The replay covered JE and JNE, 28 callers and 56 native size measurements.
Intel retained 14 splits and rolled back 14. The split worker received
an address-preserving snapshot of the post-dependency caller. The replay
checked every instruction, operand, weighted edge and block count at
that handoff. The source NOPs were preserved for this size comparison.
Checkpoint 469 runs Intel's earlier NOP-removal worker on the same loop shape.
[Hot and cold sizes, branch encodings and final fragment assignments](../evidence/intel-1.0.10072.1125/profiled-scalar-split.json)

## Reconstruction 467 · Executing the complete caller after fragment placement

The module writer received the caller's actual split layout, instructions
and profile edges. After a rollback, Intel's branch repair removed the
redundant transfers left by the trial. After a retained split, it preserved
the transfers that crossed the caller's logical fragments. The fixture
used a single-fragment callee as the other function in the module.

The splitter had charged four-byte relative fixups for the cross-fragment
branches. Final placement brought their targets within short-branch range
in the appended PE section. Across 12 images, all 58 final branch targets
resolved to the intended blocks. All 14 cross-fragment transfers used
signed one-byte displacements. Six callers retained the split and six
rolled back. Eight contained Intel's scalar AVX recovery sequence.
[PE hashes, function entries, fragment tags and resolved branches](../evidence/intel-1.0.10072.1125/profiled-scalar-image.json)

The hardware replay called the source and translated bytes extracted
from those PEs, using Windows argument registers, shadow space and loop
counts of one, two and seven. All 4,608 paired executions on Linux
x86-64 AVX matched on the return value, input registers, exhausted
counter, return stack depth, six arithmetic flags, three full YMM
registers and MXCSR. The runs exercised both source branch outcomes
equally and included 2,304 comparisons apiece for retained and
rolled-back splits.
[Complete caller execution on an AVX CPU](../evidence/intel-1.0.10072.1125/host-profiled-scalar-image.json)

## Reconstruction 468 · Branch distances with two independently split functions

Intel split the caller and callee in the same measurement context. The
writer placed the callee's hot fragment first, then the caller's hot
fragment, then their two cold fragments in the same order. Both functions
retained their split in all 24 constructed images. This series preserved
the source NOPs to vary distances by one byte. Half the callers contained
the recovered AVX dependency rewrite and half contained the conditional
move produced by branch conversion.

The forward comparison uses the distance from the start of the source
block. At 84 bytes of caller exit padding, Intel measured a block span
of 127 and emitted a short conditional branch with displacement +115.
One more byte raised the span to 128. Intel widened the branch, whose
final displacement was +116. For the backward caller jump, an initial
span of −128 stayed short and −129 widened to a final displacement of
−132. Those signed spans came from the live operands at the two native
comparison instructions.

Changing only the caller's hot length also changed the callee's code.
At 35 and 36 added caller bytes the callee's backward jump crossed its
limit. At 38 and 39 added bytes its forward conditional crossed its
limit. Intel widened 26 of 120 branches across the series. All 96
cross-fragment destinations resolved to the intended blocks in the PE.
[Native sizes, branch comparisons and final encodings](../evidence/intel-1.0.10072.1125/competing-scalar-fragments.json)

Both function entries were executed separately on a Linux x86-64 AVX
CPU. All 9,216 original/translated caller comparisons and all 9,216
direct callee comparisons matched. The direct callee checks supplied
the accumulator and flags that the source caller sets before calling.
They verified the incoming arithmetic flags and loop counter on return.
[Hardware comparisons for both entries](../evidence/intel-1.0.10072.1125/host-competing-scalar-fragments.json)

## Reconstruction 469 · How early NOP removal changes the split decision

The original NOP worker now runs after profile attachment and before
inlining. It erased 104 source instructions across 20 constructed PE
images. Each erased instruction was identified by its decoder address,
including instructions in unexecuted blocks whose profile-offset
annotation had been cleared. Both functions kept their block counts,
weighted edges and surviving instruction offsets through early
normalization.

Removing the single NOP in the callee's cold arm reduced its original
hot size from 17 to 16 bytes. The proposed hot size was 15 bytes. Both
rounded to 16, so Intel rolled the split back. A three-byte
`mov r9,r9` in the hot join survived cleanup. The original and proposed
sizes became 19 and 18, which rounded to 20 and 18. Intel kept the split.

The caller's eight-byte exit gave a second control. Eight single-byte
NOPs disappeared entirely. Two register moves and two NOPs left six
bytes. Without the extra join move, these two inputs produced original
hot sizes of 40 and 46 against the same 43-byte proposal on the scalar
rewrite path. On the branch-conversion path the sizes were 76 and 82
against an 80-byte proposal. In both cases the first caller rolled back
and the second kept its split.
[Removed source offsets, split measurements and final PE encodings](../evidence/intel-1.0.10072.1125/early-cleanup-scalar-image.json)

Intel retained 24 of the 40 function splits. Eight images kept both
splits, eight kept one and four rolled both back. Ten callers contained
the scalar AVX recovery and ten contained the conditional move. The
final writer emitted eight four-byte displacements across the 92
branches. All 7,680 caller and 7,680 direct callee execution comparisons
matched on the Linux x86-64 AVX host.
[Hardware comparisons after early cleanup](../evidence/intel-1.0.10072.1125/host-early-cleanup-scalar-image.json)

## Reconstruction 470 · A surviving direct call after splitting and HFSort

Registering the hot join at callee offset six as a secondary entry
made the inliner preserve the call to the primary entry. Both functions
then went through the misprediction driver and retained their hot/cold
splits. The caller had 9,999 backedges, below the dependency worker's
admission threshold. Its hot block had 99,999 executions.

HFSort gave the call edge weight 99,999 with a missing call annotation,
an explicit zero or 17 sampled calls. The callee's entry count supplied
the denominator. At 999,990 entries the probability was exactly 0.1.
HFSort merged the pair, placed the caller first, and emitted a forward
call with displacement +12. At 999,991 entries it kept the functions
separate and placed the callee first. The call then used displacement
−29 for the ten-byte caller prefix. With external entries fixed at
999,990, adding 17 sampled calls changed the denominator to 1,000,007
and also reversed the call.

The call graph used the offset after early cleanup. Three NOPs and
`mov r9,r9` each put the source call at byte 13. The NOPs disappeared
and gave HFSort offset 10. The move survived and gave offset 13. Both
split size measurements carried the call as an unresolved four-byte
field. Final PE placement resolved it to the translated callee entry.
The audit now finds the original call by its decoder address after NOP
removal compacts the instruction vector. All 12 compacted sites preserved
their original call annotations, including the missing and zero cases.
[Measured calls, graph weights, placements and final PE displacements](../evidence/intel-1.0.10072.1125/split-direct-call-image.json)

The 36 constructed images contained 18 forward and 18 backward calls.
All 180 final transfers reached the expected blocks. Execution on the
Linux x86-64 AVX host matched for 13,824 original/translated caller
pairs and 13,824 independent callee pairs. Each translated caller
entered the callee through its final relative call and returned through
its counting loop.
[Hardware comparisons through the surviving call](../evidence/intel-1.0.10072.1125/host-split-direct-call-image.json)

## Reconstruction 471 · Which surviving calls enter the dependency graph

At 9,999 loop backedges the dependency pass skipped the caller's
instructions in all 16 cases. At 10,000 and 10,001 it looked up the
target of every surviving direct call. Both target symbols resolved to
the same function. All 16 calls to its primary entry returned ordinal
zero and reached graph construction. All 16 calls directly to the
registered entry six bytes later returned ordinal one. The worker
stopped at the call before examining the callee's loop information.

For a primary call the original code checked the empty callee loop
list, recorded the call at caller offset 13 and identified the return
at callee offset 17 in the block starting at offset six. It then scanned
the rest of the caller's loop. The distinction held for JE and JNE,
with three NOPs removed or a three-byte register move retained, and
with a missing call count or 17 sampled calls. Those 17 samples increased
the callee's primary entry count only when they targeted that entry.

Checkpoint 97 tested the callee resolver with supplied symbol and
block records. These 48 cases reach it through native decoding,
secondary entry registration, profile application, inlining decisions,
block ordering and loop discovery. The shared replay now maps the
entire 1,084-byte call helper. The audit checks those bytes against
the pinned DLL and reads the actual provisional record before the
helper returns. The last observed stage on the admitted path is entry
to graph construction.
[Native call resolution, scanned instructions and recorded return sites](../evidence/intel-1.0.10072.1125/split-call-admission.json)

## Reconstruction 472 · How a surviving call changes the dependency decision

Intel accepted the checkpoint 471 primary call and indexed the caller
and callee. The next decision depended on the outgoing block marker
at the loop header's last instruction. With the call in the header,
the marker pointed to the callee's return block. Intel's register-read
collector required a predecessor of the loop header inside the loop.
It returned before scoring in all 16 cases with a single loop block
or a jump immediately after the call.

Moving a two-byte jump to immediately before the call put the call in
the block that branches back to the header. The outgoing marker now
matched that block and Intel scored all eight cases. With a register
self-copy in R8 in the caller and R9 in the callee, the baseline cycle
contained the callee multiply and the scalar conversion. Intel tried
XMM15 as the conversion's merge source, reduced the selected cycle
from two instructions to zero, and installed a `VMOVSS` lane restore.
It rewrote the caller when the conversion preceded the call and the
callee when the conversion accompanied the multiply there.

Changing only the caller self-copy from R8 to R9 produced a different
two-instruction baseline cycle, through the two R9 moves. Intel checked
both moves, found neither eligible for its scalar rewrite and ended
the pass. The choice held for JE and JNE. Across 24 admitted cases,
the replay checked 132 callee instruction postdominator masks, 352
instruction ordinals, every selected cycle and every final instruction.
Four additional controls covered the 9,999-backedge threshold case and
calls directly to the registered secondary entry.
[Native graph, marker checks, baseline and trial paths, and selected edits](../evidence/intel-1.0.10072.1125/split-call-dependencies.json)

## Reconstruction 473 · Executing the cross-function edit at three entries

The original splitter retained both functions' hot/cold layouts in 24
constructed PE images. Eight images carried the scalar rewrite through
final placement, four in the caller and four in the callee. When Intel
rewrote the caller, it emitted `vcvtsi2ss xmm1,xmm15,eax` followed by
`vmovss xmm1,xmm2,xmm1`. Both split measurements, HFSort and the final
writer placed the call at caller offset 21. The equivalent unedited
caller used offset 17. Branch repair removed the two-byte jump that
had supplied the block boundary during dependency analysis.

At 100,000 caller-block executions and 1,000,000 total callee entries,
HFSort merged the two functions. One additional callee entry separated
them. All 120 final transfers reached their recorded targets. Resolving
the registered secondary symbol after placement led to the first
instruction of the translated callee join in every image.
[Split measurements, linked instructions and all three PE entry offsets](../evidence/intel-1.0.10072.1125/split-call-dependency-image.json)

On the Linux x86-64 AVX host, the original and translated code matched
in 9,216 caller runs, 9,216 direct primary callee runs and 9,216 direct
secondary callee runs. The comparisons covered three full vector
registers, integer results, arithmetic flags, return stack depth and
MXCSR under all four rounding modes. In a separate control, replacing
just the lane restore with a four-byte NOP changed bits 32 through 127
of YMM1 and YMM2 in all eight executions that reached it. The four
direct callee executions that bypassed a caller-side edit matched.
[Hardware comparisons and the lane-recovery control](../evidence/intel-1.0.10072.1125/host-split-call-dependency-image.json)

## Reconstruction 474 · When Intel rewrites a loop whose longest cycle stays the same

Two independent two-instruction cycles crossed the same call. One used
the scalar conversion and multiply. The other used the caller's and
callee's R9 moves. Intel visited the register reads in ascending hash
table slot order and retained the first maximum-length cycle. With
XMM3 as the scalar merge register, its ZMM3 parent occupied slot 9
and R9 occupied slot 33. Intel selected the scalar cycle. With XMM2
instead, ZMM2 occupied slot 56. Intel selected the R9 moves, found
neither editable and ended the pass. The read discovery order was the
same in both cases, with the scalar read arriving second.

At the original default of 15, Intel rewrote the conversion in six
of twelve loops. In each rewrite the trial's longest cycle still
contained the two R9 moves. The native comparison accepted a trial
score of 2 against a bound of 170, computed as `2 × (100 − 15)`.
Intel emitted the XMM15 conversion and a `VMOVSS` restore using the
actual merge register. In six controls, setting the option to 99
accepted a trial of 2 at the exact bound of 2. Setting it to 100
rejected the same trial and accepted a trial of zero when the R9
cycle was absent. Both conditional branch directions gave the same
decisions. Checkpoint 94 isolated this comparison. These loops trace
both input scores from the decoded instructions through the edit.
[Native cycle choices, threshold comparisons and emitted scalar instructions](../evidence/intel-1.0.10072.1125/false-dep-resource-order.json)

The reference now reconstructs resource order from the insertions.
Intel hashes the low 16 bits of a register or stack key and compares
stack offsets across all 32 bits. Stack offsets 65,536 bytes apart can
therefore collide and occupy distinct slots. The model matched 524
native hash results and the full native table after each of 847
insertions across 18 sequences, including growth at 48, 96 and 192
distinct keys. The earlier whole-region scoring replay now supplies
the independently predicted order to the reference scorer.
[Resource table reconstruction](../reference/dependency_resource_order.py) · [Portable regression checks](../tests/test_dependency_resources.py)

## Reconstruction 475 · Which scalar edit wins when several conversions qualify

Intel scans the instructions on the original longest cycle. For a
conversion, it finds the instruction that last wrote the register
supplying the upper lanes. A trial requires that writer to belong to
the selected cycle. The trial removes only this conversion's read of
that register. A successful recovery returns immediately and the
dispatcher advances to the next region. A rejected trial advances to
the next instruction on the original cycle.

Across eight loops with two independent editable cycles, Intel always
rewrote the conversion using XMM3 and left the XMM2 conversion alone.
Reversing either the caller's conversions or the callee's multiplies
preserved that choice. Connecting the same operations into one
four-instruction cycle changed the chosen conversion and reduced the
trial score to zero. Adding a separate two-instruction cycle left a trial
score of two. At the explicit minimum-reduction setting of 100, Intel
tried both conversions on the four-instruction cycle, rejected both
trials and left all three conversions in their original form.

In two other loops, the callee conversion participated in the winning
cycle through its integer input. Its upper lanes came from a multiply
outside the cycle. Intel skipped this conversion, reached a caller
conversion whose merge writer was on the cycle and rewrote the caller.
The portable model starts from the reaching definitions, decoded register
reads and block order. It reproduced the collected reads, every baseline
and trial path and iteration count, and all 22 edits in 30 loops. Ten
restores moved past one or two independent conversions.
[Scalar selection and recovery model](../reference/scalar_dependency_rewrite.py) · [Native paths, merge writers, edge cuts and emitted instructions](../evidence/intel-1.0.10072.1125/scalar-candidate-selection.json)

The shared decoder adapter now carries the source register of
`VCVTTSS2SI` into the optimizer. All 512 VEX register encodings across
32-bit and 64-bit integer destinations round-tripped through Intel's
encoder, decoder, operand adapter and encoder again. Capstone confirmed
the source and destination of each encoding.

## Reconstruction 476 · Two hot loops in one function

One invocation of Intel’s dependency pass can rewrite both loops. On
these inputs, Intel discovered the second loop first. It admitted each
loop independently at 10,000 backedges, then processed the occupied
slots of its per-function table in ascending address order. The first
loop occupied slot 14 and the second occupied slot 27. Each worker
returning success incremented the same count. When the first worker
found only an uneditable cycle of register moves, the second still
ran and rewrote its conversion. When the second conversion merged
from its own destination, its baseline had no qualifying cycle.

Sixteen two-function images covered both branch conditions, independent
backedge counts of 9,999 and 10,000, and both hot-loop rejections. Of 32
discovered loops, 24 reached the worker and 16 received an edit. Four
images had two edits, eight had one and four had zero. The portable
selection model matched every baseline and trial path, each worker
result, and every instruction after each region. Both split trials
placed the direct call at caller offset 17 or 21 according to whether
the first conversion received a four-byte lane restore. The second
restore came after the call. The final PE writer resolved 96 transfers,
including both loop backedges in each image and forward and backward
calls across the function-order threshold.
[Dispatcher, region slots, model comparisons and linked PE text](../evidence/intel-1.0.10072.1125/sibling-loop-image.json)

On an AVX x86-64 Linux host, the source and translated code matched
an independent register and floating-point calculation in 30,720 paired
executions. The test entered the caller, primary callee and separately
registered interior callee 10,240 times each. It checked both loop
counters, all 256 bits of five vector registers, the return and input
registers, stack depth, six arithmetic flags and the full MXCSR across
four rounding modes. Replacing either restore with a four-byte NOP
corrupted only the predicted pair’s upper scalar lanes in all four
caller controls. The eight direct callee controls bypassed both edits
and preserved the expected state.
[Host results and restore controls](../evidence/intel-1.0.10072.1125/host-sibling-loop-image.json)

## Reconstruction 477 · Prologue prefetch policy and Windows unwind offsets

Intel’s constructor disables prefetch removal. When enabled, its
worker applied the ordinary hint policy inside a Windows stack
prologue. With a leading five-byte hint and a four-byte
`sub rsp, 40`, removing the hint moved the end of the allocation
from offset 9 to offset 4. Retargeting the hint to displacement
2,048 enlarged the hint to eight bytes and moved the allocation end
to offset 12. A hint after the allocation changed the prologue length
while leaving the allocation end at offset 4.

Across 24 constructed PEs, the native x86 decoder, prefetch pass,
encoder, module writer and plain unwind writer produced 48 functions.
All 48 translated unwind records retained the source bytes. In 34
functions, the emitted instruction boundaries required a change to
`SizeOfProlog`, an operation’s `CodeOffset`, or both. The fixtures
supply a single block per function and both physical function orders.
The populated mixed policy uses one native cursor across the functions.
[Native decisions, instruction positions and serialized records](../evidence/intel-1.0.10072.1125/prefetch-prologue-image.json)

Wine 10’s exported `RtlVirtualUnwind` returned the wrong caller state
in 28 of 528 translated instruction-boundary checks across two image
bases. At offset 4 after removal of a leading hint, the allocation had
executed while the copied record still placed it at offset 9. In the
two-hint removal case, the stale prologue length also covered the
`ret` at offset 13, after the epilogue had already restored the stack.
The reference now remaps the prologue size and each operation header
from the measured instruction ends. The same code and remapped records
gave the expected caller state in all 528 checks. All 608 source checks
passed. This comparison ran the Wine API in x64 emulation.
[Wine results at each mismatched position](../evidence/intel-1.0.10072.1125/wine-prefetch-unwind.json) · [Unwind offset model](../reference/windows_unwind.py)

Three recovered chapters include the original prologue experiment, the
earlier independent repair and the handler-bearing follow-up. Their
additions and later edits were recovered from thread history. The
older build recorded six bad positions for its 40-byte removal cases.
The current build reproduced those same six across two functions at
one load base. The packaged DLL and historical DLL have separate hashes.
[Original experiment](../evidence/historical-chapters/PREFETCH-PROLOGUE-20261108.md) · [Earlier port](../evidence/historical-chapters/PREFETCH-PROLOGUE-PORT-20261108.md) · [Handler cases](../evidence/historical-chapters/PREFETCH-EH-20261108.md)

## Reconstruction 478 · How the vectorizer loses the generated helper's counter

The packaged DLL generated a four-block helper with a counter initialized
by `XOR` in the preheader and incremented by `ADD` in the latch. During
lifting, Intel constructed a header phi, the value that merges the entry
counter with its value on the next iteration. Its constructor passed the
header, a null prior value, the new phi and register 400 to the native
use rewriter. The call returned to RVA `0x82e952`. The rewriter visited
all 17 lifted instructions then present in the header. The phi had yet
to be inserted and no operand there matched. The latch still read the
preheader XOR. The nested count analysis returned normally with an
unknown backedge count and the same four blocks, for both caller branch
polarities. [Constructor call, register scan and nested results](../evidence/intel-1.0.10072.1125/vectorizer-virtual-counter.json)

Eight fresh constructions each had one further component call after
lifting. Giving the rewriter the latch changed the ADD input to the
counter phi in all four latch controls. With a known prior XOR, Intel
found the ADD through that value's use list. With a null prior value, it
matched the counter register on the first latch instruction. On the
completed header the same choices changed only the phi's entry operand
or both incoming operands, respectively. Neither header control reached
the latch. The audit checked the written operand slots and the reverse
use lists for the XOR, ADD and phi. These controlled calls establish
how the component selects operands. Automatic admission of a helper
that reaches vector lowering remains open. [Native component audit](../tools/audit_intel_vectorizer_virtual_counter.py)

The recovered checkpoint 375 records the same constructor arguments and
latch input on the earlier Intel DLL, with the call returning to RVA
`0x7f4632`. It describes the null-value branch as cleanup. On the
packaged DLL that branch selects the register scan measured above. The
earlier binary is unavailable for rechecking that branch. The historical
index now contains complete reports for 65 of 77 named technical chapters,
including 53 recovered at this checkpoint. Twelve have surviving edits
without a complete base in the file-change records reviewed.
[Recovered helper chapter](../evidence/historical-chapters/VECTOR-UNREPAIRED-HELPER-20261108.md) · [Historical chapter index](../evidence/historical-chapters/index.json)

## Reconstruction 479 · Which count sources Intel can type from the x86 register table

The immediate count builder accepts a 16-bit source register ID. When
the caller leaves the type empty, the builder probes four integer
register classes. Intel's register-info initialization installed the
table at RVA `0x1758880` and set the physical register count to 388.
For each class, its membership bitmap matched its separately stored
list of register IDs.

We ran the original lookup for all 65,536 source IDs. It recognized 36
8-bit registers, 32 16-bit registers, 32 32-bit registers and 33 64-bit
registers. The largest ID in those sets was 371. All 65,403 other IDs
returned a null type, including every ID from the x86 virtual-register
threshold of 400 through 65,535. These counts apply to the immediate
builder's integer lookup. [Class descriptors, members and exhaustive replay](../evidence/intel-1.0.10072.1125/vectorizer-count-source-types.json)

Twelve selected source loops reached that same table with addition
flattening disabled. They used either R8 or R10 as the bound,
both exit polarities, and three preheader definitions. A register copy,
a sign-extended 32-bit move of 16 and a 64-bit move of 16 all produced
the symbolic backedge count `bound - 1`. The first count instruction
used the physical bound, inferred i64 and wrote virtual register 400.
The second used register 400 and supplied no type. We observed its null
lookup return in all twelve cases. Reconstruction 480 traced the same
inputs with the option value installed by the packaged DLL.
[Count-source replay](../tools/audit_intel_vectorizer_count_source_types.py)

## Reconstruction 480 · Intel's default folds the trip count and emits the packed loop

Intel initializes `scev-addops-inline-threshold` to **500**. The earlier
replay omitted its startup store and left the option at zero. This
changed whether the count builder needed a virtual-register type.
For a latch tested after a unit increment, Intel derived `bound - 1`
backedges. Computing the trip count added one. Both additions had two
operands. The native routine flattens the nested addition when each
operand count is at most the threshold. The constants then cancel and
the result is the original physical bound.
[Initializer and folding branches](../evidence/intel-1.0.10072.1125/vectorizer-trip-count.json)

The replay used 12 selected decoded loops, two physical bound registers,
both exit polarities, and bounds set by a register copy or either form
of a move of the constant 16. At limits zero and one, both count
instructions reached the earlier path and the second lookup returned a
null type. At limits two and 500 all 24 workers completed, used the
physical bound directly and invalidated the cached plan. The original
returned byte-identical code for the two successful settings on every
input. No type, recurrence or count was supplied by the fixture.
The source and translated functions were independently branch-repaired
and encoded. The translated guard selected the scalar path through eight
and the packed path above eight. [Native decisions and emitted code](../evidence/intel-1.0.10072.1125/vectorizer-trip-count.json)

We executed the 12 source and translated pairs on an x86-64 AVX host.
All **3,792 paired executions** returned the expected counter. In
2,688 cases the last load left all eight expected input words in YMM0,
directly observing packed execution. The remaining cases ended with
the scalar bypass or scalar remainder. The load result serves as an
execution witness in these fixtures. The original counted loop only
returns its counter. A separate 44-case emulated trace checked all
memory-read offsets and widths. The replay starts with one selected
loop in the driver. Automatic selection and lowering of the generated
helper remain separate work. [Hardware results](../evidence/intel-1.0.10072.1125/host-vectorizer-trip-count.json)

## Reconstruction 481 · How far the generated helper gets with one counter correction

Four callers satisfied Intel's selection signature, each with three calls
to one helper. The cases covered both source exit polarities and helpers
with 16 integer or 16 floating-point literal loads. With Intel's
addition-flattening default, the unmodified nested worker returned zero
in all four. The helper latch still read the preheader's counter.

In each paired control we used Intel's own operand rewriter once to
connect the latch increment to the header phi. The original analyzer then
recognized induction on register 400. Its derived count used the
zero-extended virtual bound 404. The resulting width-eight guard was
`CMP32ri 404, 8`. The caller used its physical R10 bound. Both stages
completed with zero immediate count-builder calls and zero supplied
types. The earlier controls had introduced a 64-bit temporary to carry
the helper count. [Nested guard and paired runs](../evidence/intel-1.0.10072.1125/vectorizer-callee-recurrence.json)

All four controlled drivers returned and released the compiler and module.
The caller kept the original helper on the scalar path and referenced
the final helper at the three packed call sites. Intel produced ten caller
blocks, saving RCX, RDI, RDX and RSI on either entry path and restoring
them on either exit. The floating-point helper contained 16 broadcasts
and 16 vector moves. The integer helper contained 16 placeholder rows.
The caller also retained its two previously identified placeholder rows.

For the floating-point case, eight metadata buffers covered both exit
polarities, two alignments, and forward and backward literal placement.
Each buffer described nine local branches, six calls and 32 literal
references. All 376 serialized references matched decoded instructions
and their targets. The single explicit latch relink remains the
intervention in these four completed signature-matching passes.
[Pass returns, code layout and metadata](../evidence/intel-1.0.10072.1125/vectorizer-default-pipeline.json)

## Reconstruction 482 · The latch's register map and its add disagree on the second sweep

Intel revisits the generated helper's latch in all three register sweeps.
The helper starts at zero. Its header phi merges that initial value with
the counter returned by the latch. The trace follows virtual register
400 through the original lift, with no edits to the helper or its
operands. Both caller exit polarities and both helper load types produced
the same sequence.

| After this step | Header outgoing value | Latch incoming value | Input actually read by the latch add |
| --- | --- | --- | --- |
| Initial lift | Entry XOR | Unset | Entry XOR |
| First latch refresh | Entry XOR | Entry XOR | Entry XOR |
| Second header refresh | Header phi | Entry XOR | Entry XOR |
| Second latch refresh | Header phi | Header phi | Entry XOR |
| Third sweep and lift return | Header phi | Header phi | Entry XOR |

On each latch refresh the original code clears the incoming map cell at
`0x82d7d2` and copies its predecessor's value at `0x82dc76`. In sweeps
one and two that changes the cell. Intel finds key 400 in the latch's
local set and takes the branch at `0x82de42`, preserving the latch add
as the outgoing definition. In the third sweep it sees that the incoming
value already matches. The only operand-rewriter call for register 400
targets the header in sweep two. At lift return the latch add is still
on the entry XOR's use list and the header phi has zero uses. All eight
nested workers returned zero with the same four blocks and an unknown
backedge count. [Native register trace and normal returns](../evidence/intel-1.0.10072.1125/vectorizer-helper-propagation.json)

The replay also corrected a second startup value. Intel's constructor
sets `terminal-trap` to one. The original helper lift read it three
times and the nested count analysis read it once. We executed the
constructor's store in four cases and repeated each with the old zero
setting. All eight register traces matched. Across the four writable PE
sections, the lift read only this flag, the stack cookie and the
instruction serial. The count analysis also read the ISA feature mask
and four scalar-evolution limits. All four limits matched their
constructors. The addition-flattening limit from checkpoint 480 was
never read during this rejected helper's count analysis.
[Option values and per-stage read counts](../tools/audit_intel_vectorizer_helper_propagation.py)

## Reconstruction 483 · The original selector and the effects of packed lowering on memory

We ran Intel's automatic candidate collector on 24 decoded functions.
Each had five blocks, with the loop header and latch in separate blocks.
The collector inspected all five predecessor entries in each function,
found zero self-predecessors and selected zero heads. The source cases
varied the output operation, physical bound register and exit polarity.
We then supplied the loop head in a fresh replay to measure what the
downstream filter and worker do on those same inputs. This distinction
matters for a generic optimizer that might broaden Intel's selection.
[Collector verdicts, gates and encoded functions](../evidence/intel-1.0.10072.1125/vectorizer-observable-outputs.json)

| What the source code does | Result after supplying the loop head | Cases |
| --- | --- | ---: |
| Write the final counter, or reload the final input word and write it | Packed load loop with its scalar exit | 8 |
| Return the bits of the float loaded inside the loop, or store that value on exit | The loop-output gate retains byte-identical scalar code | 8 |
| Fill a byte or 32-bit array with 90 | The worker reports success. The packed body's store becomes opcode zero and encodes to zero bytes. | 8 |

On AVX hardware we ran all 24 source and post-driver pairs for 79
positive counts and four input alignments. We compared the return value
and every byte in both buffers, including the untouched regions. All
5,056 pairs in the first two rows agreed. For the fills, all 256 pairs
through eight elements agreed. Above eight, **2,272 fill pairs produced
different buffers**. At nine elements the translated loop wrote only the
ninth. At sixteen it wrote none. In every case the full eight-element
groups were left untouched and the scalar remainder was stored correctly.
The discrepancy was observed under explicit preselection. The original
collector declined all eight fill fixtures.
[7,584 hardware comparisons and fill examples](../evidence/intel-1.0.10072.1125/host-vectorizer-observable-outputs.json)

## Reconstruction 484 · How executable names affect the default pass sequence

The original DLL built its 57-entry application table, extracted the key
from the main module path and published the selected settings. We tested
each compiled name with two spellings and six unlisted names. On these
ASCII paths Intel used the final filename, removed the last extension
when it matched `.exe` case-insensitively, and preserved other extensions.
For example, `ordinary.app.EXE` became `ordinary.app`, while
`ordinary.exe.config` retained its full filename.

| Lookup outcome | Paths | Native startup behavior |
| --- | ---: | --- |
| Recognized, with a callback | 44 | Marked the name as recognized, published the options, then ran the selected callback |
| Recognized, without a callback | 70 | Marked the name as recognized and published the options |
| Unlisted | 6 | Left the recognition flag clear and published the options |

All 120 resulting configurations dispatched the same **13 default pass
calls**, for 1,560 calls in total. We watched the value storage for all
20 dispatcher settings. There were zero writes to those values during
lookup and callback execution. Some callbacks changed module lists,
function filters or thread settings, which can change the work presented
to those passes. The optional vectorizer remained off. `Cinebench.exe`
was one of the six unlisted names.

The replay supplies the main module path and ASCII conversions at the
Windows API boundary and starts with the recovered option defaults.
Intel's code performs the path handling, hash lookup, callback writes
and pass dispatch. The dispatcher uses successful stand-ins for the pass
bodies. This establishes the DLL's behavior once its startup and
dispatcher are entered. Service-side workload selection is a separate
stage. [Lookup outcomes, settings and pass order](../evidence/intel-1.0.10072.1125/application-dispatch.json)

## Reconstruction 485 · Which modules the shipped presets propose

Intel's default settings propose the main executable first. The only
additional configured name is `nvwgf2umx.dll`, NVIDIA's user-mode
graphics driver. When Intel can read the PCI device list, it includes
the driver if an enumerated name contains `VEN_10DE`. If it cannot
open the PCI key, it includes the configured driver. An accessible
empty key and an accessible list containing only other vendors both
produce the main executable alone under the defaults.

We ran the DLL's name builder after each of the 57 shipped presets and
one unlisted program had published its settings. Four simulated PCI
inventories yielded 232 ordered lists. All 232 matched the reference.

| Settings used by the name builder | Shipped names | Result |
| --- | ---: | --- |
| Main executable and default driver setting | 47 | Main executable first, then the driver when included |
| Main executable with an empty configured list | 1 | Main executable alone for `ibtpgo_test` |
| Exclude executable, select engine DLLs and the driver | 6 | Engine names in configured order, then the driver when included |
| Exclude executable with an empty configured list | 3 | Empty for all four inventories |

The unlisted program used the defaults. For `NarakaBladepoint`, for
example, Intel proposed `UnityPlayer.dll` and `UnityPlayer_LVB.dll`
even with an empty PCI list. With an NVIDIA entry, it also proposed the
driver. Across all 58 applications, 196 lists contained the main image,
108 contained the driver, and 12 were empty.

Additional controls confirmed that the PCI vendor marker can occur
inside a name and that its comparison is case-sensitive. Duplicate
module names are removed by exact byte comparison in first-seen order.
The replay supplies the process descriptor's stem and extension and
the read-only Windows registry responses. The observation ends when
the DLL finishes constructing the candidate names. Whether an image
is present and receives an optimization is decided downstream.
[Native outputs and registry observations](../evidence/intel-1.0.10072.1125/profile-module-names.json)
· [Reference implementation](../reference/application_profiles.py)

## Reconstruction 486 · Which function exclusions the shipped presets reach

Two of the 57 shipped presets enable `DoSpecFilter`, `FarCry6` and
`NarakaBladepoint`. The setting has two effects. It can mark a function
when its decoded size disagrees with its Windows exception record. It
also enables a second worker that checks signatures selected by the
module name. A preset can trigger the first effect even when none of
its proposed modules selects a signature.

We passed the names and settings published for all 57 presets and one
unlisted program to the original filter. With empty and NVIDIA-present
PCI inventories, this produced 168 module runs. Each began with the
same nine functions. One had a decoded size of 14 bytes and an exception
extent of 16 ending in a return. One was an exact-length control, and
the other seven contained exact copies of the compiled signature patterns
with their required function lengths.

| Shipped configuration | What happened to those functions |
| --- | --- |
| `FarCry6` | Removed the short descriptor from every proposed module. In `FC_m64d3d12.dll` it also removed the 702-byte signature match. |
| `NarakaBladepoint` | Removed the short descriptor from every proposed module. Its Unity and driver names selected zero signatures. |
| `oriwotw` | Proposed `GameAssembly.dll` with the filter off. All six exact GameAssembly matches survived. |
| Other presets and the unlisted program | Every proposed module retained all nine functions. |

All runs reconciled the short descriptor to 16 bytes. Eight then
removed it, and two also removed the Far Cry match, once per PCI
inventory. **1,502 of 1,512 function instances survived.** In separate
positive controls, enabling the worker explicitly removed all six
matches from each GameAssembly spelling and one from the Far Cry DLL.

The startup and filter replays exchange the module names and the two
published setting values. Within each filter replay, Intel's own
instructions carry one function index through boundary reconciliation,
flagged-function removal and signature matching. The audit checks each
surviving object's identity and the complete set of released allocations.
These are synthetic function bodies and exception records.
[Filter decisions, input hashes and positive controls](../evidence/intel-1.0.10072.1125/preset-function-filter.json)

## Reconstruction 487 · Four real switch tables in the packaged PE

We used the packaged DLL as a source image and compared four of its
compiled switches with the original translator's table reader. The
source range checks supplied the bounds. We executed the original
switch instructions for all 56 table entries and two out-of-range
indices per switch, at two image bases. All 128 dispatches reached
the expected instruction address.

| Table encoding and location | Entries | Intel's behavior with relocation lookup off |
| --- | ---: | --- |
| Signed offsets from the table, in `.rdata` | 4 and 31 | The classifier returned the position-independent table kind. The reader recovered every destination in order. |
| Offsets from the image base, inline in `.text` | 15 and 6 | The classifier skipped the executable section. Given those same tables directly, the reader recovered every destination in order. |

Changing only the section's code bit reversed each classification.
With relocation lookup enabled and only the PE base-relocation entries
available, the reader accepted zero entries. None of the four tables
has a base relocation covering one of its words. These cases establish
how the reader handles the program's actual switch bytes under the two
supplied relocation settings.

The entire PE contains 107,147 relocated 64-bit words. Of their
destinations, 49,367 are starts in the Windows runtime-function table,
21,249 are other executable addresses, and 36,531 are in non-executable
sections. Zero point strictly inside any of the 91,464 recorded
runtime-function extents. GNU objdump independently reproduced every
relocation location and every start and end in that table. Functions
outside its coverage remain candidates. The production writer's behavior
on an absolute switch table still needs an original translated image.
[Source switch destinations, classifier decisions and PE directory counts](../evidence/intel-1.0.10072.1125/packaged-switch-tables.json)

## Reconstruction 488 · Absolute switch tables in the packaged memory routines

The 21,249 relocated words outside Windows runtime-function extents
point to 2,620 distinct executable addresses. One read-only section,
`_RDATA`, contains 574 relocated pointers to 574 distinct instructions
inside a byte-fill routine and a byte-copy routine. Both are leaf
routines outside the recorded unwind extents.

In those two routines, **18 indexed indirect jumps use eight absolute
table bases**. Each loads a table address relative to the instruction
pointer, then jumps through an eight-byte slot. The eight referenced
regions contain 570 consecutive relocated words in total. Four more
words at the end of the section point into the copy routine. None of
the 18 jumps references that ninth base.

| Source routine | Referenced tables | Physical words in those tables | Indexed jump sites |
| --- | ---: | ---: | ---: |
| Byte fill | 4 | 353 | 8 |
| Byte copy | 4 | 217 | 10 |

We gave Intel's original reader the PE words, their virtual addresses,
the two routine extents, and a data window for each pointer group.
At the preferred base and a second base, with relocation lookup both
off and on, the classifier returned its absolute-table kind in all
36 cases. The reader returned all 2,296 expected destinations in order.
This includes the four-word group with no observed reference, so the
classifier result alone cannot establish reachability. The physical
word counts also include slots beyond individual dispatch range checks.
[Real table bytes, jump sites, destinations and native results](../evidence/intel-1.0.10072.1125/packaged-absolute-tables.json)

## Reconstruction 489 · Which absolute switch slots execute

The packaged fill and copy routines both ran from entry to return in
private emulated memory. **11,480 calls** covered two image bases,
all lengths from zero through 384, larger size boundaries, and all
sixteen source and destination alignments for selected lengths. The
original size thresholds were 131,072 bytes for fill and 65,536 bytes
for copy. We supplied CPU-mode cache values zero and two to exercise
both paths. Every return pointer and full destination buffer matched
the byte operation, including the surrounding untouched bytes.

The routines executed **21,476 absolute dispatches**. Every recorded
pointer read led directly to its stored case address. At each image
base they used the same 515 distinct slots across all eight referenced
tables. They visited 17 of the 18 indexed jump sites. The four pointers
at the end of `_RDATA` received zero reads in these calls.

| Routine | Reached slots per table, in address order | Physical words per table |
| --- | --- | --- |
| Fill | 7, 128, 2, 176 | 8, 136, 17, 192 |
| Copy | 7, 177, 15, 3 | 8, 184, 16, 9 |

For example, the fill routine entered the 16-byte alignment step at
an address that was already eight-byte aligned. It used indices zero
and eight in that table. Differences between the physical and observed
counts are specific to the tested inputs and paths.
[Per-site dispatches, observed indices and source checks](../evidence/intel-1.0.10072.1125/packaged-switch-execution.json)

## Reconstruction 490 · Instruction-level admission of the packaged switches

Intel's x86 analyzer declined **all 18 absolute jump sites** in the
packaged fill and copy routines at both source image bases. Their `LEA`
loads the table address into R10 or R11, and their `JMP` reads a pointer
at that register plus an index times eight. The analyzer extracted the
base and index from the jump, compared the base register with RIP,
and returned kind zero. Its caller received a null memory-instruction
pointer and took the zero-result exit in all 36 replays.

Each preceding instruction was decoded at its actual location. The
source `LEA` and `JMP` re-encoded byte for byte. For this form the
intervening records were opaque. Read hooks confirmed that the analyzer
consulted zero preceding instruction records or operands. This explains
how the table reader in checkpoint 488 can recognize the pointers while
the instruction analyzer declines the jumps that use them.

The four relative switches from checkpoint 487 provided controls. All
eight replays read the preceding add, load and address definition in
reverse order, returned kind three, and passed the caller's first check.
All four instructions in each control re-encoded to the original bytes.
These results establish the first instruction-level decision. The
caller's handling of a zero result and the separate resolution of a
reference to the table address are the next parts of this path.
[Per-jump decoded registers, predecessor reads and native caller decisions](../evidence/intel-1.0.10072.1125/packaged-switch-discovery.json)

## Reconstruction 491 · Where the disassembler records a declined jump

The disassembler records **the offset of the jump instruction within
its function** when the x86 classifier returns zero. The packaged fill
routine accumulated eight offsets and the copy routine ten. This code
path preserves the function's eligibility flag and registers zero tables.
The first fill record, for example, is offset `0x43`, the position of the
indexed jump in the routine. Its table is at image RVA `0x2369240`.

The replay started at the disassembler's indirect-branch predicate and
executed both nested callers, native iterator creation and destruction,
result dispatch, set insertion and tree balancing. It reached the next
instruction in the disassembler with the stack restored. Each source
jump was visited twice at both image bases with the eligibility flag
initially clear and set. Across **144 visits**, 72 first visits inserted
an offset and 72 repeat visits found the existing node. All 72 address-load
controls bypassed the classifier. The entire function record was checked
after each visit, as were all links and retained allocations in its set.

The inputs supplied the decoded instruction and preceding instruction
offsets in a private function record. This establishes which state the
original caller hands to later control-flow processing. The later
treatment of that set is examined separately.
[Source offsets, original caller paths and per-visit set contents](../evidence/intel-1.0.10072.1125/packaged-unknown-jumps.json)

## Reconstruction 492 · CFG edges from unknown indirect jumps

With Intel's constructor default for `strict`, the control-flow binder
added **zero edges from the unknown-jump set**, even when it had all
570 candidate case offsets from the eight referenced tables. The
disassembler populated the jump set and the original binder consumed
the same function object. Both routines entered with empty registered
table lists. The candidate destinations were supplied separately so that
the test could distinguish the effect of the option from missing data.

With `strict` enabled explicitly, the binder paired each recorded jump
with every supplied candidate in the same function. It skipped the
function-end offset. Each pair contains two 32-bit function-relative
offsets. The order of every pair matched the two nested tree walks.

| Routine | Source jumps | Candidate case offsets | Edges at the default | Edges with `strict` | Edges to another table's cases |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fill | 8 | 353 | 0 | 2,824 | 1,815 |
| Copy | 10 | 217 | 0 | 2,170 | 1,024 |

An empty candidate set produced zero new edges under both settings.
At both source image bases the original method ran from entry to return
and preserved a preexisting edge. Its default and explicit settings
describe this binder's treatment of supplied target sets. How the
separate data-reference path processes the source `LEA` remains open.
[Input sets, control-flow counts and hashes of the complete ordered edge lists](../evidence/intel-1.0.10072.1125/packaged-unknown-edges.json)

## Reconstruction 493 · How Intel rewrites the packaged table-address loads

Intel's disassembler rewrote the `LEA` at each of the 18 sites as a
reference to ordinary data. Its own address calculation reached the
correct one of the eight tables. The symbol writer replaced only the
displacement operand. With a data symbol at the table start, the new
operand was that symbol. With a symbol at the section start, it was the
section symbol plus the actual table offset, ranging from `0x200` to
`0x1390`. The later register-based `JMP` bypassed this RIP-relative
rewrite in every pair.

The replay used all 5,120 bytes of `_RDATA` and its 574 original PE
relocation locations at two source image bases. Across **144 instruction
pairs**, the two relocation settings took different paths to the same
data reference. With lookup off, the resolver skipped table classification.
With lookup on, all 72 calls to the table classifier returned absolute-table
kind one. Both the global and owner table registries stayed empty in
every case. The supplied data-object boundaries controlled the choice
of symbol and addend. The original address evaluator, resolver and
symbol writer ran together through return to the disassembler.

Together with checkpoints 490–492, this accounts for the data reference
and the unknown-jump record on these source forms. A production
translation containing a registered absolute table would exercise a
different entry path into the writer.
[Per-instruction symbol addends, native classifications and registry results](../evidence/intel-1.0.10072.1125/packaged-table-references.json)

## Reconstruction 494 · Portable reconstruction of unknown-jump edges

The offline reconstruction now implements the recovered rule for any
function's source and candidate offset sets. It preserves existing
edge order and multiplicity. With `strict` enabled, it visits each
distinct source and candidate in unsigned order and skips a candidate
equal to the full function size. Intel stores the low 32 bits of each
offset in the output. Distinct 64-bit input keys can therefore produce
identical output pairs, which the reconstruction preserves.

All 16 recorded fill and copy cases matched the original edge-buffer
hashes using only the Python standard library. A separate comparison
ran the original binder 44 times on empty, repeated, high-bit and
function-end inputs with both spare and exhausted output capacity.
Every emitted word matched. The native vector grew 20 times across
those cases. One run grew a one-pair vector six times and finished
with 121 entries. The repository suite now has 50 passing tests.
[Generic edge binder](../reference/indirect_edges.py) · [Native comparisons and vector growth](../evidence/intel-1.0.10072.1125/unknown-edge-binding.json)

## Reconstruction 495 · Discovery of a compiled absolute switch

GCC compiled an eight-case unsigned C switch to `jmp qword ptr
[rcx*8+disp32]` in a Windows x64 PE. The instruction contains the
table address directly. Intel's decoder read that numeric operand, and
its emitter regenerated all seven instruction bytes. The native indirect
branch classifier returned kind zero with a pointer to the jump operand.
The disassembler used its displacement to locate the table in the PE,
classified it as absolute, registered it with both the function and the
binary context, and replaced the displacement with the data symbol. The
packaged R10/R11 jumps at checkpoint 490 returned a null operand pointer
at this decision.

With the constructor's default table mode, the binder looked up all
eight local symbols and emitted eight edges in source table order. The
jump at function offset 7 targets offsets 40, 48, 64, 72, 80, 88, 16
and 32. Disabling table handling still registered and annotated the
jump, then cleared function eligibility and skipped population. Each
result held with PE relocation lookup on and off. The replay supplied
ordinary section bounds, instruction boundaries and local label identities.

The two input images were independently linked at `0x400000` and
`0x60000000`. Together they passed 110 original-function executions
against unsigned C arithmetic, including out-of-range indices. Every
in-range execution read the expected eight-byte slot and entered the
case address later recovered by the optimizer.
[Compiler inputs, native registration and ordered control-flow edges](../evidence/intel-1.0.10072.1125/compiled-absolute-switch.json)

## Reconstruction 496 · The compiled absolute switch reaches both output drivers

Intel's writer received the eight labels that its disassembler had bound
on each GCC input. The supplied layout kept the original case offsets
and placed the 104 source text bytes before the emitted table. Intel's
relocation initializer cleared the two state bytes. The writer then put
all eight new case addresses into its item descriptors, left the eight
output slots zero, and emitted one kind-zero relocation row per slot.

Both output drivers rejected those rows in all four configurations. The
normal driver returned before its thunk call. The static driver reserved
a section at RVA `0x6000` in the original compiled PE and left its
payload zero. As a control, submitting the same staged bytes with an
empty relocation queue reached the normal thunk call and completed the
static section copy. The four copied entries passed 220 arithmetic calls
and dispatched through the original table. The original entry also
passed all 440 calls made across the eight output buffers.

The static writer moved the 1,813-byte COFF overlay by one file-alignment
unit. All 51 symbol records remained in the output. The file header kept
the old symbol-table offset `0xe00` after the table moved to `0x1000`.
The replay verified both offsets against the compiled `choose` symbol.
These are private output-driver replays with supplied case placement.
An original production translation containing an absolute table would
show which placement and relocation state the full pipeline supplies.
[Native descriptor values, submitted queues, PE output hashes and executions](../evidence/intel-1.0.10072.1125/compiled-switch-output.json)

## Reconstruction 497 · Physical and virtual counters in the generated vector helper

Intel generated the same six uses of virtual register 400 across the
initial XOR, latch ADD and compare. We left those operands intact in
four runs. In twelve controls we changed only their register identifier
before lifting, using virtual register 408 or one of two unused physical
registers. The native candidate selector chose the source caller in
all 16 runs. The helper body varied between integer and floating-point
loads, with both caller exit polarities.

Both virtual counters received a header phi, the value that joins the
entry counter with the prior iteration. Intel called its use rewriter
on the header. The latch's incoming map contained the phi, but its ADD
still read the entry XOR. All eight nested workers returned zero with
an unknown backedge count. For R11D and R14D, Intel keyed each value
by its 64-bit register alias. Its dense-register refresh saw a changed
input and a live use in the latch. One native write changed the ADD
operand from the XOR to the phi. The resulting backedge count was the
zero-extended bound minus one. No type or operand relink was supplied.

All eight physical-register controls completed the native vectorizer
driver with a ten-block caller and one final helper. For the floating-
point workload, 16 layouts matched the earlier explicit-latch-relink
control across 48 emitted code regions and all 16 relocation metadata
buffers. The integer helper retained its 16 placeholder rows and return.
The physical register assignment is a controlled change to the original
helper. How the builder chooses its counter and bound is the next
question about the unchanged path.
[Register use lists, native decisions, code hashes and relocation hashes](../evidence/intel-1.0.10072.1125/vectorizer-counter-storage.json)

## Reconstruction 498 · Where the generated counter and bound come from

The x64 module constructor calls the target builder for its first
temporary register. Intel's implementation returns 400. The constructor
stores that base in the module's target state and initializes its
allocation ordinal to zero. Each allocation advances the ordinal by one.
For an integer type the helper builder computes `400 + 4 × ordinal`.
It sets the low bit for other type kinds. The instruction builders
receive the low 16 bits. The helper requests the native i32 type for
both its counter and its bound.

On a fresh module Intel emitted counter 400 and bound 404. We repeated
the selected source with 1, 2, 17, 128 and 513 earlier allocations on
that same module state. Intel's own allocation instructions made every
reservation. The last case emitted counter 2452 and bound 2456. Across
both caller exit polarities the native constructor, XOR, increment and
compare agreed with the portable allocator on every ID. All 12 generated
helpers still returned an unknown backedge count. This identifies the
source of register 400 and shows why prior allocations did not reproduce
the physical-register behavior from checkpoint 497 on these inputs.

The portable implementation matched 1,322 preceding allocations and
24 helper allocations. The standard-library tests also reproduced the
recorded register streams and the counter and bound from every run.
[Module allocator](../reference/vector_registers.py) · [Native construction, instruction operands and count results](../evidence/intel-1.0.10072.1125/vectorizer-temporary-allocation.json)

## Reconstruction 499 · Wait replacement changes the next pass's padding budget

The last two passes enabled by default share a function's instruction
list. Intel's wait worker replaces the first `TPAUSE` in each block
with `PAUSE`. The Aligner then measures the rewritten block. A shorter
instruction can therefore change both the block's size and its address.

In one profiled function, four `MOV` instructions occupied the first
12 bytes. The hot block had 1,100 executions against 100 function
entries and contained one four-byte `TPAUSE ECX`. With alignment alone,
the Aligner allowed four bytes of padding, the writer placed the block
at offset 16, and the function occupied 21 bytes. With both defaults,
`PAUSE` occupied two bytes. The Aligner still requested a 16-byte
boundary, but its two-byte budget could no longer cover the four-byte
gap. The writer placed the block at offset 12 and the function occupied
15 bytes. With two consecutive waits, Intel replaced only the first.
The resulting six-byte block could still pay for the gap and began at
offset 16. Its function shrank from 25 to 23 bytes.

Across 48 combinations of block contents, prefix length, execution
count and profile quality, the replay exercised all four combinations
of the two pass settings. With alignment enabled, turning on wait
replacement changed the padding budget in nine cases and the emitted
block address in two. The portable rewrite, alignment and placement rules matched
the original on all 192 runs. The replay used Intel's dispatcher gates,
both native workers on the same function, and its fragment writer.
The harness supplied the other 11 pass results and delivered the
function to the two workers.
[Pass settings, per-block decisions and emitted fragments](../evidence/intel-1.0.10072.1125/wait-alignment-pipeline.json)

## Reconstruction 500 · An inlined wait changes a branch in the final PE

The full-image replay now carries decoded `TPAUSE` and `PAUSE`
instructions through inlining, splitting, late wait rewriting and PE
emission. Intel's x64 decoder and encoder agreed on the bytes for all
16 register forms of `TPAUSE` and for `PAUSE`.

In one input, the callee contained a wait at `0x14008002e` and the
caller contained another at `0x140080079`. Inlining copied the callee
wait into the caller and preserved its source address. Intel's late
worker rewrote all three instances. The original callee and the inlined
copy were in hot fragments. The caller's own wait was in its cold
exit. With consecutive waits it rewrote only the first in each block.

With 28 register self-copies after the exit wait, the three replacements
saved six instruction bytes. They also changed the native branch
writer's first forward span from 129 to 125 bytes. It emitted a two-byte
`JNE` with displacement +113. With the wait pass disabled it emitted
a six-byte `JNE` with displacement +117. The translated code in the PE
shrank from 158 to 148 bytes. Two nearby input sizes retained the same
branch width and shrank by exactly six bytes.

Five source and profile pairs produced ten constructed PE images.
All ten inlined the call. Six used scalar dependency recovery and four
converted the profiled branch to a conditional move. Comparing each
pair verified the same split measurements before the wait pass and all
52 final branch destinations. These profiles exercised the wait and
branch-width interaction. Their block counts stayed below the Aligner's
selection threshold in the full-image replay.
[Source locations, native pass decisions, branch encodings and paired PE hashes](../evidence/intel-1.0.10072.1125/profiled-wait-image.json)

## Reconstruction 501 · A sampled loop crosses the alignment threshold in the final PE

The full-image replay previously assumed no blocks qualified for
alignment. It also calculated the writer's initial offsets in Python.
It now carries the Aligner's exact padding budget to the block writer
and runs Intel's initial placement loop at RVA `0x1553c9`. That loop
reads each encoded size and boundary, calculates the gap, and writes
the block offset and label address before branch relaxation begins.

With 5,000 sampled caller entries and 45,000 loop backedges, the caller
head executed 50,000 times. It began at byte 18. One more backedge
raised its count to 50,001. Intel requested a 16-byte boundary and
moved the same head to byte 32. The source instructions were identical
in the two runs.

One selected head contained 12 encoded bytes and received a 12-byte
padding budget. Initial placement put it at byte 32, leaving a 14-byte
gap. Branch relaxation compared the gap with the block size. At that
point no branch had shortened and the running offset, 18, was below
the saved offset, 32. Intel kept the saved position and emitted a
ten-byte NOP followed by a four-byte NOP. The translated code grew
from 148 to 162 bytes. In a second input the head itself contained a
timed wait. Replacing it reduced the requested budget from 15 to 14.

Across 12 constructed PE images, the replay checked 96 block placements
and 72 branch destinations. Six loop heads qualified and received 78
padding bytes in total. The native initial offsets, final padding bytes
and conditional branch that retained the oversized gap are recorded.
[Recorded profiles, writer decisions and PE bytes](../evidence/intel-1.0.10072.1125/profiled-alignment-image.json)

The four emitted images on either side of the threshold, with the wait
pass enabled, also ran on the Linux x86-64 AVX host. All 768 caller
comparisons and all 768 direct callee comparisons matched for registers,
flags, stack depth, vector lanes and floating-point control state.
[Paired hardware executions and image identities](../evidence/intel-1.0.10072.1125/host-profiled-alignment-image.json)

## Reconstruction 502 · When Intel moves a promoted call's fallback out of hot code

The promotion block constructor at RVA `0x35904c` writes `0x0101`
to each new block at offset `+0xc0`. The earlier promotion replay
copied instructions, counts and successors into the inliner but left
both of those bytes zero. The connected replay now reads the fields
from Intel's actual block vector and preserves them through inlining
and block ordering. The splitter reads the first byte to determine
whether a block may move. It separately protects the entry block.

With 100 sampled calls and two selected targets, Intel assigned 70
and 30 executions to their inlined bodies. It assigned zero to the
original indirect call and tried moving it to a cold fragment. For
`call rax` the measured hot size stayed at 51 bytes with the absolute
guards. Intel restored the original layout. For `call [rax+0x90]`
the measured hot size fell from 63 to 59 bytes and Intel kept the
11-byte cold fragment. The corresponding RIP-relative guards reduced
the hot size from 57 to 53 bytes. A one-byte saving on two other
call encodings fell within the same two-byte rounding bucket and
Intel reverted those proposals.

Across 16 native cases there were eight split proposals, two retained
and six reverted. In each one-target case the fallback had 30 sampled
executions and Intel took only the original size measurement. Clearing
just the eligibility byte also suppressed both register-call proposals
with zero fallback samples. The dependency pass visited 40 functions
across the native cases and found no loops in these acyclic callers
and leaves. These sizes come from Intel's object-file measurements
before the final writer relaxes branches.
[Native constructor bytes, block counts and both split measurements](../evidence/intel-1.0.10072.1125/promoted-fallback-split.json)

## Reconstruction 503 · Executing both paths after final output

The original dispatcher selected absolute guard addresses for runtime
translation and RIP-relative guard addresses for static translation.
The replay carried checkpoint 502's measured blocks through branch
repair, late normalization, wait rewriting and alignment. It then
ran Intel's block writer and used the output driver for each mode.
The fixture translates the caller and keeps three leaf functions at
their original addresses. The static PE preserves its source entry
point. The execution comparison enters the translated caller directly.

In the static PE for the retained split, the writer shortened the
conditional jump at byte 38 to reach the cold fallback at byte 49.
After the original six-byte indirect call, a short jump at byte 55
returns to the shared continuation at byte 23. The complete translated
caller occupies 57 bytes. The runtime version occupies 63 bytes and
also uses short jumps in both directions. The splitter's 11-byte cold
estimate included a long jump during object-file measurement. The
final cold fragment occupies eight bytes in each output.

Eight static PE images and eight runtime translations covered four
indirect-call encodings and one or two promoted targets. At two image
bases, all 96 branch destination checks and all 96 source/translation
execution pairs matched. Forty-eight calls entered an inlined body and
48 reached the original indirect call.
[Dispatcher-selected modes, actual guard fixups, final branch bytes and execution paths](../evidence/intel-1.0.10072.1125/promoted-fallback-image.json)

The same emitted bytes also ran on a Linux x86-64 processor. All 768
unmodified pairs matched across the measured registers, arithmetic
flags and stack depth. For a separate path check, the three original
leaf functions each returned a value 64 higher while the translated
bytes stayed identical. All 384 selected-target calls returned their
inlined values. All 384 fallback calls returned the changed values
from the original leaves.
[Hardware comparisons on pristine and changed leaves](../evidence/intel-1.0.10072.1125/host-promoted-fallback-image.json)

## Reconstruction 504 · A single target sample changes hot-loop admission

The indirect call now sits inside a decoded counted loop. Intel's
promotion rewrite moved the decrement and conditional branch into the
shared continuation. Its CFG repair transferred both original edges,
including their counts, to that block. After inlining and basic-block
reordering, Intel's loop finder recovered the guard blocks, both
inlined bodies, the fallback and the continuation as one natural loop.

With 100 entries and 10,000 sampled backedges, the call block had
10,100 executions. Target counts of 6,060 and 4,040 accounted for all
of them. The surviving indirect call had count zero. At RVA
`0x376ad2` Intel accepted that call without resolving a callee, and
the loop reached dependency graph construction.

Adding one target sample to the second target left the source bytes,
backedge count, two promoted targets and block order identical. Intel
scaled the counts of 6,060 and 4,041 to 6,059 and 4,040. That left a
count of one on the indirect fallback. The dependency worker then
checked the call operand. Both register and memory forms failed the
direct-symbol requirement and the worker rejected the whole loop.
The input profile itself contained only the two known targets.

Eight controls with 9,999 backedges returned before checking the
call. At 10,000 backedges four cases reached graph construction and
four failed the call check. The same result held with absolute and
RIP-relative guards. This checkpoint follows the original admission
decision up to graph construction.
[Raw branch records, native loop members, scaled counts and executed checks](../evidence/intel-1.0.10072.1125/promoted-loop-admission.json)

## Reconstruction 505 · A one-sample remainder changes the emitted scalar loop

An AVX conversion and multiply ran in the continuation of the counted
loop from checkpoint 504. In eight pairs of profiles, the source bytes,
two inlined targets and final block order were identical within each
pair. With zero samples left on the fallback, Intel's dependency
worker found a cycle from the multiply to the conversion. The trial
removed the cycle and the worker committed the edit in all eight cases.
With one sample left on the fallback, admission stopped before the
worker and both output routes emitted the source scalar instructions.

For the XMM1/XMM2 pair, the conversion originally read XMM2 for its
upper lanes. In the recovered sequence it read XMM15. Intel inserted
`vmovss xmm1, xmm2, xmm1` to merge the original upper lanes with
the new low result before the multiply. The same transformation used
XMM9 and XMM7 in the second register pair. The emitted caller grew by
four bytes in the first pair and five in the second. Both register
and memory indirect calls exhibited the same behavior. The original
writers produced eight static images and eight runtime translations.
[Native worker paths, emitted instructions and linked branches](../evidence/intel-1.0.10072.1125/promoted-loop-recovery.json)

All 1,152 source-versus-translation comparisons matched on an AVX
x86-64 CPU running Linux. The test called the source and translated
entries directly at two image bases, with three call targets, loop
counts of 1, 2 and 9, and all four MXCSR rounding modes. It compared
the full contents of five YMM registers, five integer registers, six
arithmetic flags, MXCSR and stack depth. There were 576 comparisons
for the recovered sequence and 576 for the one-sample case.
[Hardware register and vector comparisons](../evidence/intel-1.0.10072.1125/host-promoted-loop-recovery.json)

## Reconstruction 506 · Helper registration after the nested vectorizer returns

Intel's optional vectorizer automatically selected four callers with three
calls apiece. The generated helpers used their original virtual counters.
In all four cases the nested worker returned zero, left the working helper
at four blocks and wrote nothing to the packed-body output. The enclosing
routine continued into ordinary function registration. It added
`FinalVectorFUNCat0x602` alongside the caller and the working helper.

In four controls the same inputs used the single latch relink from
checkpoint 481. The worker returned one, grew the working helper to nine
blocks and published its ninth block exactly once. The enclosing routine
registered the same final name. At the instant registration returned, each
new function had zero blocks, all three calls in each source caller still
targeted the original helper, and the generated-helper cache was empty.
The two helper load types and both branch directions gave the same result.

This fixes the point at which the two outcomes can be distinguished.
The packed-body output already differs when nested lowering returns.
The new function's name alone cannot establish that the caller switched
to packed code. The continuation of an unmodified caller beyond this
registration has no verified final image in this replay.
[Worker publications, function registrations and caller graph comparisons](../evidence/intel-1.0.10072.1125/vectorizer-helper-registration.json)

## Reconstruction 507 · An observable exit value keeps a selected loop scalar

Intel's optional vectorizer automatically selected all twelve callers.
Each loop called one helper three times, computed a floating-point result,
converted it to an integer and wrote its low byte on every iteration.
Only the value stored to a separate address on exit varied within each
group. The same loop either stored its final integer, its final floating-
point result or its iteration count.

The eight integer and floating-point exits reached the loop-output
check. Intel rejected the loop there, returned normally and released its
compiler and module. The caller's four blocks, instruction operands,
branch counts, and three original calls survived the pass. The four
iteration-count exits passed all four admission checks and reached the
start of lowering. Both source branch directions and both helper load
types followed this rule. The check runs before a packed helper is
requested, which distinguishes this return from checkpoint 506.
[Native selection, driver returns, encoded functions and fixups](../evidence/intel-1.0.10072.1125/vectorizer-selected-outputs.json)

We independently assembled the source and returned functions with Intel's
branch repair, layout, x86 encoder and fixups. At identical placements
their bytes matched. For hardware execution, the returned functions
called backward to their helper and read a literal placed below it.
The source functions used forward references. Across 79 positive trip
counts and five input alignments, all **3,160 pairs** matched an
independent scalar FMA calculation. Every output byte, the four-byte exit
store, their surrounding bytes, the full input and the returned count
matched, including on the unaligned inputs and across width-eight
boundaries.
[Hardware input, output and exit-store comparisons](../evidence/intel-1.0.10072.1125/host-vectorizer-selected-outputs.json)

## Reconstruction 508 · Three calls share their helper's return-register budget

Ten callers satisfied Intel's automatic selection signature. Each made
three calls to the same helper, which defined RCX, RDX and XMM0. A caller
that read RCX after the first call, RDX after the second and XMM0 after
the third failed the numerical limit at its first call. The worker saw
three distinct consumed result registers on the shared helper. Changing
the last read to RCX gave counts of two, two and two and the caller
reached lowering. Reading XMM0 and YMM0 at different sites counted as
one vector register. Both branch directions agreed.

The separate output check ran on 66 fully lifted three-call graphs and
admitted 42. With the same three result reads spread over helper A,
helper B and helper A, the checks saw two, one and two. Distinct symbols
resolving to the same function preserved the shared count. An already
lifted second caller could add a distinct register to the first helper's
count. A use after the loop in the function being analyzed rejected that
helper before the numeric check. This cross-caller test supplied the two
lifted callers to the gate. The normal module driver's order of lifting
and reusing functions is a separate question.

The portable check now follows the resolved callee at each call. It
reads the attached consumers of that callee's actual exit definitions
and returns the sequence of counts up to Intel's first rejection.
All 66 direct checks and ten automatically selected callers matched.
[Portable call-output rule](../reference/vector_call_outputs.py) · [Native counts, alias cases and driver outcomes](../evidence/intel-1.0.10072.1125/vectorizer-shared-call-outputs.json)

## Reconstruction 509 · An earlier function changes admission for identical code

Intel's vectorizer visited two callers in the same module. The main
caller read RCX, RDX and RCX across its three calls and stored its
iteration count on exit. The other caller stored its final computed
integer, so its own loop stayed scalar. The same main caller and
helper encoded identically at the comparison placement in all 16
module configurations.

| Functions visited in order | Helper used by the earlier caller | Earlier result read | Counts at the main caller | Main loop |
| --- | --- | --- | --- | --- |
| Main first | — | — | 2, 2, 2 | Reached lowering |
| Other, then main | Separate function with identical instructions | ECX or XMM0 | 2, 2, 2 | Reached lowering |
| Other, then main | Same function | ECX | 2, 2, 2 | Reached lowering |
| Other, then main | Same function | XMM0 | 3 on the first call | Stayed scalar |

The driver lifted the shared helper once and reused the exact same
three exit definitions on its second visit. The earlier XMM0 consumer
remained attached, even after the other caller's loop had been rejected.
The separate-helper controls had different exit definitions. Fourteen
main loops reached the start of lowering. In the other two modules
the driver returned normally after visiting both functions and released
its compiler and module.
[Function visits, definition reuse, source hash and emitted code](../evidence/intel-1.0.10072.1125/vectorizer-caller-order.json)

The two completed modules covered both source branch directions. All
790 source-versus-returned executions on AVX/FMA hardware matched the
independent calculation of every per-iteration byte and the separate
eight-byte count. The two paths used opposite directions for their
helper calls and literal references.
[Hardware comparisons for the completed modules](../evidence/intel-1.0.10072.1125/host-vectorizer-caller-order.json)

## Reconstruction 510 · Automatic selection produces executable eight-wide loads

Each source function ran two sequential self-loops. The first called one
helper three times, computed and stored an output byte per iteration, then
stored its final integer after the loop. That exit use kept the first loop
scalar. The second loop loaded one float per iteration and returned its
count. It contained none of the calls the collector requires.

| Input to Intel's original pass | Heads selected | Outcome |
| --- | --- | --- |
| Signature loop visited first | Both | The second loop gained an eight-wide load and a scalar remainder |
| Load loop visited first | Signature loop | Both loops stayed scalar |
| Signature loop first, last loaded float also stored on exit | Both | The use outside the second loop kept it scalar |

Both branch directions for each loop gave four modules per row. Reversing
the collector's order preserved every source machine-code byte, both loops'
execution order and the output layout. The portable collector predicted
all 20 selected heads. All twelve original drivers returned and released
their compiler and module. The four successful workers used the second
loop's original RAX induction variable and R10 bound. Intel widened the
load to `VMOVDQUYrm` and retained all three calls in the first loop.
This route uses the caller's counter and makes zero requests for a
generated helper. The virtual counter in a generated helper is a separate
path. [Collector order, gate outcomes, emitted code and branch targets](../evidence/intel-1.0.10072.1125/vectorizer-sibling-selection.json)

All **4,740 source and returned execution pairs** on an x86-64 AVX/FMA3
CPU matched the independent scalar calculation, including each output byte,
the integer and count exit stores, and the optional final float. On 200
runs the last load left eight distinct input words in YMM0. The same
source at the same loop counts left only its final scalar word. These
observations cover 79 positive counts and five input alignments, including
addresses one byte past a 32-byte boundary.
[Hardware results and register witnesses](../evidence/intel-1.0.10072.1125/host-vectorizer-sibling-selection.json)

## Reconstruction 511 · Automatically selected fills omit full groups of writes

The isolated fill loops in checkpoint 483 lacked the selection signature.
Here the original driver selected a fill through the earlier loop in the
same function. The three fills wrote a constant byte, a 32-bit integer or
a scalar float to a separate destination. Each variation used both branch
directions in both loops, with a paired control that reversed collector
order and preserved source code and layout.

In all twelve signature-first modules the fill passed all four checks.
The lowering worker returned success and invalidated the plan. The store
failed the x86 lowering membership check and reached the path with no
fallback. Intel placed opcode zero in its slot. The encoder produced zero
bytes for it. The resulting packed loop contained two adds, a compare
and branches. The scalar loop still contained its store. In all twelve
fill-first modules the pass returned the original scalar function.
[Store decisions, original and returned machine code](../evidence/intel-1.0.10072.1125/vectorizer-sibling-fills.json)

Across **9,480 hardware comparisons**, 5,220 destination buffers matched
their source and 4,260 differed. The differences were confined to the
automatically lowered fills with more than eight elements. Each complete
group of eight retained its prior contents, and the scalar remainder was
written correctly. The rule held for every tested width, value and
alignment. At nine elements the returned function wrote only the ninth.
At sixteen it wrote none. At seventeen it wrote only the seventeenth.
The input, first loop's output, returned count and surrounding bytes
matched in every case.
[Full buffers, per-operation totals and examples](../evidence/intel-1.0.10072.1125/host-vectorizer-sibling-fills.json)

## Reconstruction 512 · Portable x86 opcode admission and widening

The portable implementation now reproduces both x86 builder methods used
when Intel widens an instruction. One tests membership. The other looks
up the operation for a source width, target width and operand form.
For `VMOVSSrm`, the regular lookup returns an eight-wide load and the
alternate lookup returns a register move. For `VANDPSrr`, the regular
lookup returns the packed integer AND, `VPANDYrr`.
[Portable opcode rules](../reference/vector_opcodes.py)

We called Intel's membership method on all 19,817 x86 opcode IDs, then
called its lookup for each ID with eight combinations of widths and
operand form. All **158,536 catalogue lookups** matched the port. A
further 840 calls checked neighboring widths and nonzero high bits on
every opcode with a mapping. Intel accepted 31 instructions for
membership. Four instructions had a mapping outside that set, namely
`MOV8mr`, `VCVTSI2SSrr_Int`, `VROUNDSSri_Int` and `VUCOMISSrr`.
That distinction accounts for the unused byte-store mapping in
checkpoint 511. [Native membership, complete mapping tables and width comparisons](../evidence/intel-1.0.10072.1125/vectorizer-opcode-policy.json)

## Reconstruction 513 · Packed float-to-int conversion follows the CPU rounding mode

Intel automatically selected a sibling loop that loaded one float and
either doubled it or converted it to a signed integer. All eight
signature-first cases with an unused final arithmetic result produced
packed code. The scalar addition became `vaddps ymm1, ymm0, ymm0`.
The scalar truncation `vcvttss2si` became `vcvtps2dq ymm0, ymm0`.
Its intermediate destination carried the ZMM0 register ID. The original
encoder emitted a 256-bit operation on YMM0. When the function stored
the final arithmetic result after the loop, all eight cases stayed
scalar. Scanning the arithmetic loop first also kept it scalar across
all eight order controls with identical source code. All 24 original
drivers returned normally.
[Native selection, register operands and final instruction bytes](../evidence/intel-1.0.10072.1125/vectorizer-sibling-arithmetic.json)

On hardware we captured the result registers under all four MXCSR
rounding settings. All **37,920 source and returned pairs** agreed on
the application-visible buffers, exit stores and returned count.
The 800 final packed additions doubled all eight lanes. The 800 final
packed conversions exposed 6,400 integer lanes. Of these, 2,025 differed
from scalar truncation. For example, the source converted 2.75 to 2
in every mode. The packed instruction produced 3 when rounding to
nearest or upward and 2 when rounding downward or toward zero.

| CPU rounding mode | Observed packed conversion lanes | Lanes different from scalar truncation |
| --- | ---: | ---: |
| Nearest, ties to even | 1,600 | 637 |
| Downward | 1,600 | 641 |
| Upward | 1,600 | 747 |
| Toward zero | 1,600 | 0 |

These register observations came from loops where the converted result
had no consumer after the loop. The separate live-result controls
stored the scalar answer in every mode. The harness restored the exact
host MXCSR after each execution.
[Per-mode results, eight-lane examples and hardware checks](../evidence/intel-1.0.10072.1125/host-vectorizer-sibling-arithmetic.json)

## Reconstruction 514 · A generated helper passes the count check with its original counter

Intel's optional vectorizer selected the original three-call loop in all
36 decoded-function replays. The callee contained the same sixteen
literal loads, distributed across two or three linear blocks, two arms
with a shared return, or two arms with separate returns. In each branched
shape we varied where the callee set the CPU flags and tested both
directions of the caller and callee branches.

| Callee shape and flag definitions | Replays | What Intel did |
| --- | ---: | --- |
| Two or three blocks in a straight line | 4 | The generated increment read the entry zero. The worker returned with an unknown count. |
| Either branched shape, compare only before the branch | 8 | The caller stopped at the loop-output check and returned normally. |
| Two arms share one return, all other flag placements | 12 | The generated increment still read the entry zero. The worker returned with an unknown count. |
| Two separate returns, branch reads incoming flags | 8 | Intel recognized the counter, but two branches consumed the latch flags. The worker returned with an unknown count. |
| Two separate returns, compare before the branch and again at each return | 4 | The generated increment read the header's merged counter. Only the latch branch consumed the latch flags. Intel accepted the count. |

In the four accepted cases the original analysis identified register 400
as the induction variable and derived the number of backedges as the
64-bit extension of bound register 404 minus one. The count check
returned one. The source graphs and the generated increment operand
were observed without a fixture relink or a supplied type. The positive
observations end immediately after the successful check. Packed-body
publication for this helper remains open.
[Source shapes, exact flag consumers, recurrence and native count results](../evidence/intel-1.0.10072.1125/vectorizer-helper-topology.json)

## Reconstruction 515 · Intel imports a two-return helper into an eight-lane vector plan

Twelve generated helpers with their original counters reached Intel's
vector plan builder. Both width arguments specified eight fixed lanes.
The builder opened one trial starting at eight with an exclusive upper
bound of sixteen. The same call and trial occurred in the four call-free
loops from checkpoint 510 that went on to emit a packed load. The eight
scalar controls completed their driver visits without requesting a plan.

The initial plan contained eight objects. The `vector.ph` preheader
led into the `vector loop` region, which contained `vector.body` and
`vector.latch`. The region led to `middle.block`, whose two successors
were the original exit and `scalar.ph`. Intel also kept a separate
reference to the original preheader. Both references pointed to the
expected source blocks in every case. The replay's data map previously
left the latch name empty. The shared harness now reads `vector.latch`
from the official DLL.

For the two-return helper, Intel queued four source blocks and imported
the header into `vector.body`. The plan's induction entry pointed to the
header's merged value for virtual register 400. Each load entry pointed
to the lifted instruction for one exact source load, in order. Moving
the loads between the header and its two arms changed the number imported
from the header to one, six or ten. All **68 source-to-plan load links**
matched across both branch directions. These observations stop as Intel
begins processing the first arm. The call-free control imported its one
source block, identified RAX as its induction register, and returned the
packed `VMOVDQUYrm` body.
[Plan graph, source block bindings, width trials and instruction-by-instruction links](../evidence/intel-1.0.10072.1125/vectorizer-initial-plan.json)

## Reconstruction 516 · Portable tracing of the instructions that consume a value

Intel uses the same routine to find the instructions that consume a
callee's return value, a definition in a loop, and the flags that decide
its exit. The portable implementation follows forwarding definitions
through their users, even when a forwarding definition itself is detached
or marked ignored. A terminal instruction contributes once when it is
attached and visible. Its own users do not extend the search.
[Portable implementation](../reference/vector_uses.py)

The returned instruction identities matched Intel's set in **6,330
comparisons**. The component replays included every directed graph on
two values with every combination of forwarding, attachment and ignore
flags, followed by larger graphs containing cycles and duplicate uses.
The remaining comparisons read the live graphs of the 36 helper variants
from checkpoint 514.

| Input to the comparison | Exact instruction sets checked | Observed result |
| --- | ---: | --- |
| Two-value graphs, both roots | 2,048 | Zero to two distinct terminal users |
| 512 graphs with three to twelve values, every root | 3,834 | Zero to five distinct terminal users |
| Call results at the native caller's output gate | 140 | 132 empty sets and eight single users |
| Loop definitions at the same gate | 280 | One to four distinct users |
| Generated helper's latch flags | 28 | Twelve reached the latch branch alone. Sixteen reached both the latch and the helper branch. |

The port reproduced the extra flag consumer in the helpers that lost
their count. Counter recognition remained a separate decision. Of the
twelve cases with only the latch branch as a consumer, four also had
the induction operand that Intel accepted.
[Native collector, per-case outputs and result hashes](../evidence/intel-1.0.10072.1125/vectorizer-terminal-consumers.json)

## Reconstruction 517 · Both arms and their join enter the vector plan

Intel imported all four loop blocks from each of the twelve two-return
helpers. Their original `CMP64rr` supplied one value to the vector plan.
The first successor used that value directly. For the other successor
Intel created a unary operation with opcode 70 and the comparison as
its sole operand. The two arms carried those exact values to the common
loop latch, where opcode 29 combined them in predecessor order. Reversing
the source branch condition preserved these links.

| Source block | Value assigned to incoming paths | Entries observed in its plan block |
| --- | --- | --- |
| Loop header | Entry to the region | Induction and literal loads |
| First arm | Original comparison | Literal loads |
| Second arm | Result of unary opcode 70 | The unary operation and literal loads |
| Common latch | Result of binary opcode 29 | The operation combining the two arm values |

Across 48 source blocks, **all 192 load recipes** pointed back to the
correct source instruction. Each had three direct operands. None of those
operand slots held the comparison, unary result or join value. The block
mask table retained the separate assignments for both arms and the latch.
This records how Intel represents these literal loads when source-block
import finishes. Publication and execution of this branched helper remain
open.
[Both branch directions, all four source blocks and individual recipe operands](../evidence/intel-1.0.10072.1125/vectorizer-plan-arms.json)

## Reconstruction 518 · The selected helper plan emits its first two blocks

Intel recorded width eight in the plan, moved that same plan into its
candidate list and selected it for machine instruction generation. All
sixteen source-load recipes and both branch-mask recipes retained their
identities through selection in all twelve helpers. The emitter received
the selected plan with a fixed width of eight and one part.

The header and first branch arm wrote into the same newly created machine
block. Each completed `VMOVSSrm` recipe emitted `VBROADCASTSSYrm` to a
fresh vector register followed by `VMOVDQUYrr` to `YMM0`. The broadcast
retained the original RIP-relative address and referenced the same literal
symbol. Both instructions were inserted ahead of the working block's
temporary terminator.

| Source loads in header / first arm / second arm | Loads emitted before the second arm's mask | Machine instructions emitted |
| --- | ---: | ---: |
| 1 / 7 / 8 | 8 | 16 |
| 6 / 5 / 5 | 11 | 22 |
| 10 / 3 / 3 | 13 | 26 |

Each split was replayed with both helper conditions and both caller exit
directions, for **128 individual loads and 256 emitted instructions**.
At the next recipe, opcode 70 requested the original `CMP64rr` comparison
as its first operand. The body output slot still held its entry value.
This checkpoint covers the working instruction block up to that call.
[Plan ownership, source locations, temporary registers and emitted instruction counts](../evidence/intel-1.0.10072.1125/vectorizer-plan-emission.json)

## Reconstruction 519 · The x86 instructions for opposite branch masks and their join

The x86 backend implements the second arm's opcode 70 as a bitwise
complement. `VPCMPEQDYrr` compares a temporary YMM register with itself,
creating 256 one-bits. `VXORPDYrr` XORs that temporary with the input
mask. The join's opcode 29 emits `VORPDYrr` on its two input registers.
Both calls in Intel's recipe dispatcher request 256 bits. At the two
builder methods, seven other tested width values left the output empty,
including a 64-bit argument whose low 32 bits equal 256.
[Portable instruction selection](../reference/vector_masks.py)

The reconstructed operations matched **816 native builder calls** across
three initial instruction-buffer capacities, sixteen physical register
assignments and one virtual register assignment. Intel's encoder produced
the bytes for all sixteen physical assignments. Executing them on an
AVX2 host gave the following results, including one-bit inputs at every
position and non-Boolean input bit patterns.

| Encoded operation | Executions | Result in the destination register |
| --- | ---: | --- |
| Second arm | 5,168 | Complement of every source bit |
| Join with two independent inputs | 5,168 | Bitwise OR of both inputs |
| Join of a mask with its computed complement | 5,168 | All 256 bits set |

MXCSR was preserved in all 15,504 executions. These tests supplied
register operands at the two builder methods. Checkpoint 518 traces
the complete helper up to its request for the comparison operand.
Publication of that helper still requires a trace through that request.
[Original methods, encoded bytes, register assignments and hardware results](../evidence/intel-1.0.10072.1125/vectorizer-mask-builders.json)

## Reconstruction 520 · Measured switch traffic changes the default block layout

On the eight-case Windows PE from checkpoint 495, Intel's default block
ordering placed the most frequently used case immediately after the
indirect jump. When out-of-range inputs dominated, it placed the default
return immediately after the entry comparison. The effect held at both
image bases. Under balanced traffic Intel put case 4 first.

The original switch ran **1,714 calls** in x64 emulation. Each visit
and table dispatch was counted, and each return matched the arithmetic
for the input. Intel's profile reader consumed the measured taken
branches. The replay supplied the guard's observed fallthrough count,
the eleven reachable blocks and the eight destinations from Intel's
table binder to the ordering pass. All 28 reachable instructions
round-tripped through Intel's decoder and encoder. Only alignment NOPs
were outside those blocks.

| Traffic on each PE | What the default pass installed |
| --- | --- |
| A single case took 65 of 73 calls | That case immediately followed the dispatch block for all eight choices |
| The default return took 65 of 73 calls | The default block followed the entry guard and preceded the table dispatch |
| Only case 7 or only the default ran | The unvisited case blocks remained in the installed layout |
| Case 0 dominated, with the supplied profile-quality field reduced from 1.0 to 0.75 | The ordering callback preserved the input order and skipped its solver |

Intel's ExtTSP solver received the expected encoded sizes, execution
counts and edge weights on all 24 accepted profiles. Its installed order
matched the portable solver every time. The twelve workloads produced
eleven distinct orders. This establishes profile-driven placement before
branch repair and absolute-table output.
[Source PE hashes, measured edges, accepted and declined layouts](../evidence/intel-1.0.10072.1125/profiled-switch-layout.json)

## Reconstruction 521 · Branch repair and table output after the switch cases move

Intel's branch repair kept `JA` when the table dispatch followed the
entry guard. It changed the guard to `JBE` when the default return
became the fallthrough block. In all 24 layouts the indirect jump kept
its index-register and table-address annotations. All eight bound case
symbols stayed in the order used by the original C switch.

With the 65 bytes of repaired code followed by an eight-byte-aligned
table at offset 72, Intel's writer put the newly placed case address
into each of its **192 item descriptors**. The case selected by 65 of
73 calls moved to offset 14 for each of the eight choices. When the
default dominated, `JBE` targeted the dispatch at offset 8. Both results
held at both PE image bases.

The original relocation initializer still produced eight kind-zero
rows per layout. Both output drivers rejected every queue. The normal
driver stopped before publishing the code and the static writer left
its reserved section payload zero. In a separate execution check, the
replay put Intel's eight descriptor words into the table slots and ran
the repaired switch in isolation. All **1,320 calls** returned the
expected arithmetic result, read the expected table slot when in range,
and reached the newly placed case or default block. The relocation
state of a production translation with an absolute table is still open.
Checkpoint 532 resolves the symbolic operand of the indirect jump itself.
The 1,320 execution controls above supplied that operand as a numeric
table address and submitted only the eight case-slot relocations.
[Repaired guard bytes, case addresses, relocation rows and output-driver results](../evidence/intel-1.0.10072.1125/profiled-switch-output.json)

## Reconstruction 522 · Conditional branch repair at fragment boundaries

After block placement, Intel can reverse an ordinary x86 conditional
branch for two reasons. When the original taken block is next in the
same fragment, it becomes the fallthrough. When neither successor is
next and only the original fallthrough belongs to the source fragment,
Intel reverses the condition to branch to that local successor and adds
an unconditional jump to the other fragment. A successor at the start
of the next fragment still needs an explicit transfer.

The conditional instruction keeps its original short or near form and
its source location. A required trailing jump starts as a short jump.
Later branch relaxation can widen it. Sample and misprediction counts
stay with their destinations when the successor order swaps, including
zero and the all-ones unknown count.

The portable repair matched Intel's worker in **3,120 cases** across all
16 conditions and 15 layouts. These included 240 branches with an old
target symbol after a CFG change. A second pass produced the same
instruction rows and edge profiles in every case. Running Intel's
encoded branches in x64 emulation for all 32 combinations of the five
condition flags selected the expected successor in **15,360 executions**.
The same portable rule also matched the repaired guard and both profile
edges in all 24 measured layouts of the compiled switch from checkpoint
521. This covers ordinary reversible branches with two distinct successors.
[Portable branch repair](../reference/branch_repair.py) · [Original worker results and encoded branches](../evidence/intel-1.0.10072.1125/fragment-branch-repair.json)

## Reconstruction 523 · Both output drivers accept the compiled position-independent switch

GCC emitted three dispatch sequences for the same eight-case C switch.
With a 32-bit index it zero-extended the index either before or after
the instruction that loads the table address. With a 64-bit index it
omitted that move. Intel recognized the signed four-byte table in all
three PEs, bound its eight cases in order and changed its table option
from the constructor default `basic` to `move`.

The replay kept the compiler's block order, used Intel's encoder to
retarget the RIP-relative address load and placed the table at offset
120 in the new PE section. With the original relocation initializer,
the writer produced eight kind-six rows per image. The normal output
driver applied them and reached its publication call. The static driver
wrote the same 152 bytes to its new section. Its table contained the
eight signed distances from that table to the case blocks.

Across two load addresses, **450 calls into the emitted sections**
returned the expected results and reached the expected destinations in
x64 emulation. In-range calls read the appropriate four-byte slot in
the new section. The 450 original-entry calls read the source table
when in range. Inputs with nonzero upper bits also distinguished the
32-bit and 64-bit index contracts. The source sections were linked at
the reader fixture's addresses, and the replay supplied the output
placement. Profile-selected placements of these inputs are a separate
check.
[Source hashes, classified instructions, writer rows and PE executions](../evidence/intel-1.0.10072.1125/compiled-pic-output.json)

## Reconstruction 524 · Profile-selected switch cases execute from the emitted PE section

Across the same three compiled PEs, 2,571 source calls supplied twelve
case distributions per binary. The original profile reader consumed
the taken branches, and the measured entry count supplied the guard's
fallthrough count. Intel's default ExtTSP pass produced eleven distinct
orders per binary. Its installed orders matched the portable solver in
all 36 runs.

When one case took 65 of 73 calls, Intel placed it immediately after
the dispatch. That put each of the eight possible hot cases at byte 23
in both 32-bit-index builds and byte 22 in the 64-bit-index build. When
the default dominated, Intel reversed the guard and placed the default
return directly after it. The guarded register jump kept its table and
index annotations through branch repair.

Both original output drivers accepted every placement. The new PE
sections each contained 112 bytes, including an eight-entry table at
offset 80 that pointed to the newly placed cases. Across two load
addresses, all **5,400 emulated calls** reached the correct destination
and read the expected slot when in range. On the x86-64 host, all
**2,700 pairs** of calls into the compiled source bytes and the bytes
from the emitted PE sections returned the expected arithmetic result.
The host replay called those bytes with the Microsoft x64 calling
convention on Linux. The compiler stages exchanged the decoded
instructions, bound symbols and annotations between replay contexts.
[Measured layouts, final case positions, signed table words and execution results](../evidence/intel-1.0.10072.1125/profiled-pic-output.json)

## Reconstruction 525 · Portable relative-table output and corrected alignment bytes

The portable writer now accepts placed case offsets, orders tables by
their source address and aligns each to eight bytes. It preserves
repeated entries. For tables anchored to themselves it emits kind-six
relocations. For tables anchored to the original image base it emits
kind-five relocations. A case at code offset zero gets a relocation.
An empty table keeps its position and has no slots.

Across 288 layouts, Intel and the portable writer produced identical
staged bytes, table positions and relocation rows. The comparison covered
864 table blocks, 1,872 slots and 432 repeated entries. At three relative
image placements, the two relocation consumers agreed on every byte of
all 864 outputs.

The replays for checkpoints 523 and 524 had supplied zeros between the
end of the code and the first table. Intel's block writer fills that
gap with a multi-byte NOP. The current receipts for all 39 outputs now
use Intel's placement and padding routines. The input-order builds
needed a five-byte NOP. The profile-selected builds needed six bytes for
a 32-bit index and seven for a 64-bit index. The full PE hashes changed.
All case positions, table values, return checks and slot-read checks
matched on replay, including the 2,700 source/output pairs on hardware.
[Portable table writer](../reference/jump_tables.py) · [Padding bytes, table layouts and relocation checks](../evidence/intel-1.0.10072.1125/relative-table-layout.json)

## Reconstruction 526 · Where the selected helper looks for its branch comparison

At the second arm, Intel's operand resolver first looked for a packed
value for part zero, then for its first scalar lane. Neither table held
the `CMP64rr` comparison in any of the twelve selected helpers. Its
plan value carried the original lifted comparison and had no defining
recipe. Intel passed that original value to its broadcast materializer.
The materializer selected the plan's `vector.ph` preheader. In all
twelve clones that mapped to machine block 8, which contained the
fourteen trip-count and setup instructions. The trace ends at that
mapping, before a broadcast of the comparison or a body publication.

The packed-value table held exactly the 8, 11 or 13 literal loads
already emitted for the header and first arm. All **128 native lookups**
returned their own generated packed move, including a pointer to the
matching instruction in the working block. Each move wrote `YMM0`
from the temporary produced by its source load's broadcast. The shared
destination register therefore did not merge the loads' plan identities.
[Native lookup results, original comparison path and preheader mapping](../evidence/intel-1.0.10072.1125/vectorizer-mask-operand.json)

## Reconstruction 527 · Intel publishes a branched helper and calls it from the vector loop

Twelve helpers defined both floating-point operands in the header before
`VUCOMISS`. The original compiler accepted all twelve, selected eight
lanes and widened the comparison to `VCMPPS`. A source `JE` selected
immediate 0 through lifted selector 32. A source `JNE` selected
immediate 4 through selector 33. This path used the comparison's own
instruction recipe and recovered its generated result directly from the
packed-value table. The inputs varied the header length (2, 6 or 10
loads), the branch condition and the caller's exit layout.

Intel emitted both arms into the same working block. It complemented
the comparison with `VPCMPEQD` and `VXORPD` and joined the two masks
with `VORPD`. The published block had 38 instructions. Intel copied
the 36 instructions preceding the loop test into a one-block helper
and appended a return. The original module driver then returned with
**36 calls to the generated helper** across the twelve vector loops.
All 36 corresponding scalar calls still targeted the source helper.
Each run created its helper once and reused it at the other two calls.
The fixture supplied decoded source functions and one shared literal.
Intel performed admission, count recognition, register assignment and
publication. Whether the two arms select distinct data at execution
requires a fixture whose arm values can be distinguished.
[Portable predicate selection](../reference/vector_masks.py) · [Register assignments, helper contents and caller targets](../evidence/intel-1.0.10072.1125/vectorizer-float-helper.json)

## Reconstruction 528 · What the two arms actually return on x86-64

Twelve new scalar helpers compared a float with its double. One arm
returned the original value and the other added the value to itself.
We varied which arm contained the addition, the source condition and
the position of the comparison. Intel selected all twelve, assigned the
registers, generated the final helpers and redirected the vector calls.
Intel's encoder and fixup writer supplied the scalar and packed bytes
that ran on the Linux AVX2 host.

Across **1,080 paired calls** with 90 binary32 inputs, the low word of
`XMM0` agreed 576 times and differed 504 times. The packed helper
executed both arms in sequence. Its last arm determined the value in
all eight lanes of `YMM0`. For example, with input 1.0 and a `JNE`
whose taken arm doubled the input, the scalar helper returned 2.0 in
`XMM0` and the generated helper returned 1.0 in every lane. Swapping
the arithmetic between the arms swapped those results. At all three
call sites Intel's output check identified one consumed register,
`ZMM1`, the alias family for `XMM1` and `YMM1`. The scalar helper
left the doubled input in its low word. The packed helper left the
joined mask there. The measurements end at the helper return.

A second copy of each encoded scalar comparison exposed its hardware
flags. Against the surviving packed mask and its complement, the scalar
branch decision differed on all **48 NaN cases** and agreed on all
ordered cases. The joined mask was all ones in every lane and every
run. Inputs included signed zero, subnormals, infinities, quiet and
signaling NaNs, and finite values that overflow when doubled. The
receipt includes both helpers' bytes, input words and individual
results for four representative values per helper.
[Original encodings, call-site result counts and hardware outputs](../evidence/intel-1.0.10072.1125/vectorizer-float-execution.json)

## Reconstruction 529 · Caller saves and the first arithmetic after the three generated calls

At each redirected call Intel saved `YMM2` and `YMM3` in two
32-byte stack slots. It restored them in reverse order. We executed
the encoded scalar and packed caller instructions through all three
calls, including their real helper bodies. Distinct bit patterns in
both saved registers survived every call sequence. All **12,960 stack
checks** returned to the entry stack depth across the two observation
points and the two versions.

Immediately after the calls, the low word of `XMM0` differed in
1,512 of **3,240 caller pairs**. The low word of `XMM1` differed
in all 3,240. The next three caller instructions loaded from the
input array, multiplied that value by itself and copied the result.
Every scalar square and every lane of every packed square matched
the independent input calculation. The low words agreed in all 3,240
pairs at that point. This accounts for the fate of the helper's
different return values in these callers. It also locates precisely
where the original code overwrote them.

The portable x86 spill-opcode selector matched the original builder on
50 width and direction combinations. A 256-bit vector uses an unaligned
packed move, a 64-bit value uses the quadword vector-register move, and
the other tested widths select no instruction. The builder reads the
low 32 bits of the width and the low byte of the direction argument.
The generated caller supplied the 256-bit stores and loads seen on
hardware.
[Portable spill opcode selection](../reference/vector_registers.py) · [Caller bytes, register checks and native builder decisions](../evidence/intel-1.0.10072.1125/vectorizer-float-calls.json)

## Reconstruction 530 · A live helper result changes the caller's multiplication

The source change was one destination register. Loading the next array
element into `XMM6` left the helper's return in `XMM0`, where the
following multiply read it. Intel's output gate counted both `ZMM0`
and `ZMM1` at all three call sites in each of the twelve callers.
It accepted the loops and redirected the calls. Both helpers and both
three-call sequences encoded byte-for-byte identically to checkpoint
529. In the measured caller prefixes the only changed instruction was
the array load, in both scalar and packed code.

On the AVX2 host, **768 of 2,376 caller pairs produced different
low-lane products**. With helper input 1.0 and array element 3.0, a
scalar `JNE` took the arm returning 2.0. Its caller multiplied to 6.0.
The generated helper left 1.0 in every lane and its caller multiplied
to 3.0 in the low lane. All eight packed products matched the value
actually left by the generated helper times the corresponding array
element. The run covered 66 finite binary32 inputs including both
signed zeros, three input vectors, both arm placements, and both
source conditions. It measured the caller through the multiply and
the following register copy.

In each completed caller Intel also placed a register broadcast in
the setup block immediately preceding the vector loop. Its type-size
query returned 32 bits and the requested vector width was 256. The
portable broadcast rule matched the native instruction and its
register operands in all twelve callers, and matched the native
builder on 30 element-size and width combinations.
[Portable register broadcast](../reference/vector_registers.py) · [Matched caller prefixes, concrete arithmetic results and builder decisions](../evidence/intel-1.0.10072.1125/vectorizer-live-result.json)

## Reconstruction 531 · Complete callers through return and destination writes

We linked and ran all the blocks of sixteen source and transformed
callers, together with both branched helpers. Half the callers read
the helper result in their multiply and half overwrote it first.
Intel's branch repair, layout, encoder and fixup routines produced
the executable bytes. Every transformed caller contained three calls
to the source helper on the scalar path and three to the generated
helper on the packed path. Its only destination-byte store was in the
scalar loop. Two opcode-zero rows in the packed loop emitted zero bytes.

The AVX2/FMA3 host ran **4,352 paired calls** with seventeen positive
lengths from 1 to 65, four helper literals, two alignments and two
different initial output bytes. Every call returned the requested
iteration count. Every scalar source output matched an independent
calculation using binary32 fused multiply-adds and truncating conversion.
The input and the bytes surrounding each destination stayed intact.

At lengths through eight, the transformed callers wrote the expected
bytes. Above eight, each complete group of eight kept its initial bytes
and the scalar remainder wrote its expected results. All 1,024 pairs
at lengths through eight matched. All 3,328 longer pairs had different
destination buffers. At length nine, for example, the first eight bytes
kept their fill and the ninth matched the source. At sixteen all sixteen
kept their fill. Both caller variants showed this behavior, including
the one whose multiplication consumed the differing helper result.
[Complete linked programs, scalar and packed call targets, output bytes and guard checks](../evidence/intel-1.0.10072.1125/vectorizer-branched-output.json)

## Reconstruction 532 · The symbolic dispatch can fail before the first case slot

Intel's writer registered two instructions in the compiled switch for
relocation. One was the short conditional guard. For the indexed
indirect jump it found the symbol in the displacement operand, emitted
`ff 24 cd 00 00 00 00`, and queued a signed four-byte fixup at byte
three. All eight case symbols and the dispatch used the same native
placement. The writer supplied the seven-byte NOP before the table.

The private instruction descriptor received the absolute table address.
The copied instruction still had a zero displacement. When resolving
its single-symbol expression, Intel looked for the annotation used by
its PIC table load, recorded a diagnostic, and continued under the
replay's returning diagnostic handler. The resulting kind-four layout
record contained the low 32 bits of the source image base minus the
writer's layout base. The table's offset of 72 never entered that
field. The resulting relocation queue contained the guard, the dispatch,
and eight kind-zero case slots, in that order.

| Writer placement across two input PEs and twelve workloads | Normal and static driver results |
| --- | --- |
| New PE section at RVA `0x6000`, 24 layouts | Both applied the guard. Both stopped at the dispatch when the signed four-byte relocation evaluated to `0x100000000`. Neither read a case-slot row. |
| Equal or lower writer base, 48 placement controls | The normal driver wrote zero into the dispatch displacement. The static driver wrote `0x6000` or `0xc000`. Both then stopped at the first case-slot row. |

Across the 72 layouts the original writer emitted **720 records**.
Every normal driver stopped before its thunk call, and every static
driver left the reserved section payload zero. This extends checkpoint
521 through the dispatch's symbolic fixup using the same repaired
compiler graphs. A production source and translation pair is still
needed to establish which form reaches this writer in a deployed run.
[Native instruction ranges, staged bytes, descriptor addresses and exact rows visited by both output drivers](../evidence/intel-1.0.10072.1125/absolute-dispatch-writer.json)

## Reconstruction 533 · The translator and writer share one relocation-state initializer

The translator and three sites in its image writer check the same
process-wide initialization epoch. Starting from the DLL's own TLS
template, the first site to run cleared the two state bytes, registered
one cleanup callback and published the next epoch. When a second thread
entered, the native C runtime refreshed its thread-local epoch and
returned. In 48 sequences covering every ordering of the four sites
and two TLS slot indices, **384 guard visits ran the constructor 48
times**. Both state bytes stayed zero throughout. Windows lock and
callback services were recorded at their boundaries under serialized
thread schedules.

The direct-reference search now covers all **24,450,799 file-backed
executable bytes**, including code outside the PE unwind table. Checking
every possible instruction start for RIP-relative operands up to 64
bytes wide found the same five reads and one zero store as checkpoint
416. Four instructions take addresses inside the 92-byte state object.
They pass two vector members to a destructor. On empty and populated
vectors, all four cleanup wrappers confined their writes to the
corresponding member.

None of the DLL's 107,147 DIR64 pointers points into that storage.
One four-byte sequence in the file spells an interior RVA. It decodes
as `test byte ptr [rdx + 0x25], 2`. The initialized clear state is
therefore the observed default at all four entry sites. A computed or
externally supplied write in a production run remains unverified.
[Scanned sections, reference sites, original TLS epochs and native cleanup results](../evidence/intel-1.0.10072.1125/writer-state-lifetime.json)

## Reconstruction 534 · Portable staging of absolute and mixed jump tables

The portable writer now stages eight-byte absolute slots alongside
both four-byte relative formats. It places tables in source-address
order, preserves repeated targets and queues their relocations after
the code's fixups. For a symbolic indexed jump into an absolute table
it reproduces the base-difference field recovered in checkpoint 532.
The table address still goes into Intel's private instruction descriptor.

Using the two compiled source PEs, the reconstruction matched all
**720 relocation records and 9,792 staged bytes** across the 72 native
switch layouts. It also matched Intel on 114 mixed layouts containing
342 tables and 741 slots. These included empty tables, repeated case
offsets and all three table encodings. At three runtime placements,
both consumers agreed on all 342 outcomes and their full output
buffers. Of the 306 rejected runs, 144 retained earlier relocation
writes. The 36 accepted runs had empty absolute tables.
[Portable writer](../reference/jump_tables.py) · [Native comparisons and mixed-table results](../evidence/intel-1.0.10072.1125/absolute-table-layout.json)

## Reconstruction 535 · The position-independent switch passes both writers with all ten fixups

Checkpoint 524 supplied two displacements when assembling the placed
code. This replay passes the short guard and the RIP-relative table
address load to Intel's writer as symbolic instructions. The writer
recognizes the x86 `LEA64r` opcode and takes the relative-instruction
path before the named-data lookup. It queues the guard first, the
address load second and all eight case slots after them. The copied
output buffer still has zeros in those ten fields when the native
resolver finishes computing the displacements in private descriptors.

The two code records specify the distance from the end of the guard
to its destination and from the end of the address load to the table.
The eight data records specify the distance from the table to each case.
Across 36 measured layouts of three compiled PEs, the portable writer
matched all 360 records and the staged and relocated bytes. The normal
driver produced the expected output at three load addresses. All 36
complete static PE hashes matched the existing checkpoint 525 receipts.

All **8,100 emulated calls** reached the expected case or default
and read the expected table slot when in range. On the x86-64 Linux
host, all **2,700 source and emitted pairs** returned the expected
arithmetic result using the Microsoft x64 calling convention. These
are compiled switch fixtures with measured profiles. The compiler and
writers ran in private replay contexts.
[Original instruction ranges, both writers' results and per-layout execution counts](../evidence/intel-1.0.10072.1125/symbolic-pic-writer.json)

## Reconstruction 536 · Binding code to jump-table symbols after layout

The portable writer now accepts a table's source address as a symbol
in a RIP-relative instruction. It lays out all the tables, looks up
that symbol's final offset and generates its code relocation. It also
accepts placed code labels for short and near branches. It clears the
declared displacement fields in the staged bytes and keeps instruction
fixups in their original order, ahead of the case entries.

In 40 two-table layouts, Intel and the portable writer agreed on all
**110 code references and 104 case slots**, including every staged byte.
The fixtures varied the order in which the two tables were supplied,
the order of the address loads, repeated references and empty tables.
In 16 layouts an empty first table gave two distinct symbols the same
final address. Both writers preserved both symbols. The original
static driver emitted all 40 PE sections. Its normal driver produced
the same bytes at three image bases. Executing the sections in x64
emulation verified the actual destination register for all 330 loads.

The compiled single-table switches from checkpoints 532 and 535 also
replayed through the new interface. All 108 layouts retained their
recorded relocation rows and staged bytes. The 36 position-independent
outputs retained their full PE hashes.
[Portable symbol binding](../reference/jump_tables.py) · [Two-table writer output, emitted bytes and load addresses](../evidence/intel-1.0.10072.1125/symbolic-table-binding.json)

## Reconstruction 537 · How each x86 branch condition becomes a packed comparison

Intel's planner reads the conditional branch and writes a selector into
the scalar comparison that produced its flags. For `VUCOMISSrr`, the
planner distinguishes all ten equality and ordering conditions. It writes
zero for the six overflow, sign and parity conditions. We followed this
write to the packed instruction builder in all 32 helpers, covering all
16 conditions with the arithmetic placed on either arm.

Only `JNE` (selector 33) emitted the not-equal-or-unordered `VCMPPS`
immediate 4. Every other branch emitted ordered equality, immediate 0.
For a fixed arithmetic-arm placement those two immediates accounted for
the only two distinct packed helper binaries. All 32 helpers reached
publication, and all 96 vector-loop calls targeted the generated helpers.
The portable selector matches Intel's native condition converter, including
its use of the low 32 bits of the input.

On the AVX2 host we ran **2,880 source/output pairs** over 90 binary32
inputs. The scalar branch and packed mask differed on 1,204 ordered
comparisons and 72 unordered comparisons. With input 1.0, a scalar
`JB` comparing 1.0 with 2.0 took its doubling arm and returned 2.0.
The packed comparison produced a false mask and the emitted helper
returned 1.0. The receipt gives the observed scalar decision and packed
mask for less, equal, greater and unordered for each branch.
[Portable condition mapping](../reference/vector_masks.py) · [Native planner and emitter, encoded helpers and hardware outcomes](../evidence/intel-1.0.10072.1125/vectorizer-branch-predicates.json)

## Reconstruction 538 · Integer flags and comparison insertion before vectorization

Intel's planner reuses the existing flags definition for 36 integer
compare forms and seven scalar floating-point compare forms. We checked
both classifiers across all 19,817 machine opcodes in the pinned DLL.
For these 43 forms it writes the branch selector to the lifted comparison,
including a zero selector for a parity branch.

For other producers the planner requests a comparison against zero when
the branch is `JE` and the producer has an integer result. In the working
copy this inserted `CMP32ri` after a 32-bit add or AND and `CMP64ri32` after
a 64-bit add or subtract. Intel connected the new comparison to the
arithmetic result and a lifted zero constant, then redirected the
branch's flags operand and its corresponding use-list entry. The two
`TEST` forms had result type kind 2 and kept their original flags.
The register/immediate builder accepted 32- and 64-bit widths and both
unsigned and sign-extended 32-bit immediate representations in 72
independent builder controls.

Across 32 admitted helpers the planner inserted four comparisons, reused
eight and left twenty flag definitions untouched. We encoded the original
and prepared scalar branches using Intel's emitter. On x86-64 all **3,200
branch decisions** agreed with one another and with the integer flags
calculated from the inputs. These measurements cover the scalar preparation
stage of the working copy.
[Portable preparation and builder rules](../reference/vector_masks.py) · [Native classification, use-list checks, encoded branches and hardware results](../evidence/intel-1.0.10072.1125/vectorizer-integer-predicates.json)

## Reconstruction 539 · Why identical integer comparisons get different vector plans

Intel scans the original instructions before preparing the branch. One
part of that scan records each integer compare and each branch that passes
its tail-call annotation check. It records the lifted instruction's
identity. When the planner later imports the block, it skips identities
in that set. The portable rule matched the DLL on all 19,817 unannotated
opcode IDs, of which 79 were marked, and on 100 operand-annotation controls.

We compared four pairs of helpers. One member of each pair already had
an explicit compare against zero before `JE`. In the other, Intel inserted
the same compare after the scan. The final scalar instructions encoded to
identical bytes in every pair, including both 32- and 64-bit adds. The
preexisting compare was skipped at import and the branch referred to it
as an external value. The inserted compare received its own instruction
recipe, which supplied the mask to both outgoing edges.

Across **36 completed plan imports**, 24 masks had an instruction recipe
and 12 referred back to the scalar definition. We followed the selected
value to the first successor, its complement to the second, and both
inputs to the join. All 3,600 scalar branch decisions matched on x86-64,
including the 3,200 cases from checkpoint 538. Checkpoint 541 follows the
32-bit arithmetic cases with an instruction recipe through to machine code.
[Portable opcode exclusion rule](../reference/vector_masks.py) · [Native lookup results, matched instruction bytes and per-edge masks](../evidence/intel-1.0.10072.1125/vectorizer-comparison-import.json)

## Reconstruction 540 · Packed integer comparison and constant broadcast selection

Intel has a dedicated integer comparison builder outside its regular
opcode widening table. The emitter passes the lifted predicate and the
total vector width. Only selector 32 (equality) at 256 bits returns
`VPCMPEQDYrr`, a comparison of eight pairs of 32-bit integers. All 144
selector and width controls matched this rule, including high bits in
either argument.

The emitter checks the scalar machine opcode name when it encounters an
immediate. Names beginning with `SHL`, `SHR` or `VROUND` keep their
immediate operand. Both the native and portable classifiers selected
the same 396 names across all 19,817 opcode IDs. This includes names
such as `SHLD` that share a prefix. Opcode admission remains a separate
decision.

For a 32-bit element and a 256-bit target, Intel can broadcast an
immediate with `MOV32ri`, `VMOVDI2PDIrr` and `VBROADCASTSSYrr`. Its
register-source builder emits the final broadcast alone. The 336 direct
builder controls checked the instruction operands, 16-bit register IDs,
signed immediate representation and that existing instructions survived
each append. Both broadcast builders read the low 32 bits of target width.
The comparison selector reads all 64.
[Portable comparison selector](../reference/vector_masks.py) · [Portable immediate and broadcast rules](../reference/vector_immediates.py) · [Native opcode catalogue and builder outputs](../evidence/intel-1.0.10072.1125/vectorizer-integer-builders.json)

## Reconstruction 541 · Integer branch masks in the published helper

Intel's automatic vectorizer accepted 40 helpers with a conditional branch
after a 32-bit add, AND, left shift or logical right shift. Each caller
retained three scalar calls and redirected its three vector-loop calls to
the published helper. For `JE`, the emitter broadcast zero, compared it
with the eight arithmetic results and cached that equality mask. For
`JNE`, it cached the arithmetic result itself. Adding one to a locally
loaded two produced a taken scalar branch and a packed `0x00000003` in
each lane. The opposite edge got `0xfffffffc` and the joined edges got
`0xffffffff`.

The origin of the integer changes which physical register feeds the
operation. A locally loaded word supplied all eight lanes. When the
scalar source read its incoming `ECX`, the published operation instead
read `YMM1`. The register broadcast for that case was in the working
clone's vector preheader. Intel copied only the body into the published
helper. Seeding `ECX` and the eight incoming lanes independently confirmed
which values the helper used.

The host executed **2,240 paired scalar and packed runs**, covering 17,920
mask lanes. Of those lanes, 3,948 held values between zero and all ones.
Each run also checked the scalar branch and the packed mask before its
complement and join. Scalar and packed shifts kept the same immediate even
when the two x86 instructions interpret it differently. With a locally
loaded two and a left shift of 33, the scalar instruction produced four
and the packed instruction produced zero in every lane.
[Native trace and AVX2 replay](../tools/audit_intel_vectorizer_integer_masks.py) · [Published helper bytes and measured masks](../evidence/intel-1.0.10072.1125/vectorizer-integer-masks.json)

## Reconstruction 542 · Which integer values survive successive helper calls

In eight automatically generated callers, Intel saved `RSI`, `YMM2` and
`YMM3` around each of three calls. Each save took 72 bytes on the stack
and the registers came back in reverse order. The published add and AND
helpers left `YMM1` filled with ones. The next call read that value whenever
its source integer came from an incoming register.

For a scalar `ADD 1` followed by `JNE`, an initial `ECX` of zero became
one, two and three across the three calls. In the packed caller, the
first call added one to each independently seeded `YMM1` lane. On calls
two and three, every input was `0xffffffff`, so the sum and mask were
zero in all eight lanes. The incoming `ECX` stayed zero. Changing the
source to a locally loaded two made all three packed calls produce the
same mask of three in every lane.

The AVX2 replay measured **1,344 scalar and packed call-position pairs**.
It captured the helper's four vector registers before the caller restored
the saved values and checked them again after the restore. All 448
uninterrupted three-call controls matched the observed sequences at the
last return. All 3,136 caller executions returned to the original stack
pointer. The comparison ends before the caller's following loop arithmetic.
[Caller replay](../tools/audit_intel_vectorizer_integer_calls.py) · [Relocated call instructions and per-call register measurements](../evidence/intel-1.0.10072.1125/vectorizer-integer-calls.json)

## Reconstruction 543 · Portable emission of 32-bit arithmetic masks

The reconstruction can now generate the instructions that produce the
branch mask for the four 32-bit arithmetic forms in checkpoint 541. It
starts from the scalar instruction and branch, the register supplying
the input, and the module's next temporary-register number. It handles
the optional move from a vector register, materializes constants,
widens the arithmetic and returns the register that supplies the mask.

Register allocation order differs from instruction order for a broadcast.
Intel first reserves the vector temporary, then the integer temporary and
then the arithmetic destination. The first instruction writes the integer
temporary. A shift with an immediate uses just one new register. An
inserted equality comparison reserves three more and consumes the result
of the widened arithmetic.

We varied the number of preceding loads between two, six and ten. Intel
entered the first modeled recipe with allocation ordinals 10, 14 and 18.
Across **48 published helpers**, the portable implementation matched all
96 native recipes, all 240 instructions including their operands, and all
192 temporary allocations. Every final mask register matched the one
Intel's next stage read. For the 16 overlapping cases, the full scalar
and packed helper bytes also matched checkpoint 541. Intel performed the
subsequent physical register assignment in this comparison.
[Portable arithmetic mask emitter](../reference/vector_integer_recipes.py) · [Native rows, register numbers and published helper hashes](../evidence/intel-1.0.10072.1125/vectorizer-integer-recipes.json)

## Reconstruction 544 · Portable dispatch of the module optimization passes

The reconstruction now dispatches pass implementations in Intel's order
using the 20 constructor settings. The default configuration invokes 13
sites, including indirect call promotion, inlining, basic-block and
function ordering, and alignment. The forward vectorizer is an opt-in
pass. Enabling every setting invokes all 23 sites. Clearing every setting
still invokes branch fixup.

We changed settings inside the supplied pass callbacks to measure when
the original dispatcher reads them. Disabling normalization during its
early invocation suppressed its late invocation. Disabling data ordering
inside MAPAdder still let ReorderData run, even when MAPAdder returned an
error. They share a single settings check. Changing `StaticBT` inside
indirect call promotion affected the later serialization pass. The
promotion pass had already read its own copy of the low byte.

The portable and native dispatchers agreed across **1,028 configurations
and 20,940 pass calls**, including 903 changes made during calls and
20,666 supplied errors. This comparison covers scheduling, error handling
and settings. The wait-replacement and alignment implementations also ran
through the portable dispatcher on the same decoded function. Across 192
layouts, the instruction streams, block addresses, alignment budgets and
fragment bytes matched the existing native results. Replacing a wait
changed the hot block's address in two layouts.
[Portable pass dispatcher](../reference/pass_dispatch.py) · [Native comparisons and default pass list](../evidence/intel-1.0.10072.1125/pass-dispatch-model.json) · [Matched wait and alignment output](../evidence/intel-1.0.10072.1125/wait-alignment-pipeline.json)

## Reconstruction 545 · NOP removal, CFG cleanup and inlining on one module

The portable dispatcher now carries decoded instructions, edge profiles,
function counts and both block orders through NOP removal, early CFG
cleanup, the inliner and late CFG cleanup. The comparison ran Intel's
dispatcher, the original per-function cleanup workers and the full module
inliner. The other dispatcher callbacks returned success. The inputs have
three functions, ordinary direct calls, single-block returning callees
and fallthrough edges in the caller.

With three equally hot calls, removing the NOP-only block made Intel
inline source locations 22, 4 and 15 in that order. Keeping an add in
the block changed the order to 15, 4 and 22. Both cases charged 114
executions from the block counts and 23 from the call annotations.
In a nested case the default caller-first order left the two outer calls
in place. Visiting the leaf first made its caller eligible in time for
both outer calls to inline. Inlining a return-only helper emptied a
caller block that the late cleanup then removed.

The native and portable states matched at **3,296 pass boundaries across
848 modules**, including 2,208 inlined calls and 6,800 block-queue pops.
The comparisons include every decoded instruction and operand, callee
counts, edge counts and misses, physical layout and owned-block order.
The original x86 NOP predicate accepted seven of its 19,817 opcode IDs.
[Portable module passes](../reference/inline_module.py) · [Native comparisons and four worked examples](../evidence/intel-1.0.10072.1125/dispatched-inlining.json) · [Replay](../tools/audit_intel_dispatched_inlining.py)

## Reconstruction 546 · Inlining changes default function placement

The default function-order pass now consumes the call instructions and
entry counts that the inliner leaves in the module. At the native
`ReorderFunctions` dispatch site we ran Intel's graph builder, HFSort and
index assignment on those same function objects. We also passed the
published indices through Intel's writer to check the final order.

For three functions A, B and C with entry counts 14, 250 and 720,
disabling inlining left two calls from A to B and one from A to C.
HFSort grouped A and B, and the writer emitted **C, A, B**. With inlining
enabled, all three calls disappeared. A shrank from 19 to 13 bytes.
B and C retained 174 and 682 executions respectively. HFSort formed
three separate clusters and the writer emitted **C, B, A**.

Toggling only inlining changed the surviving call arcs or their weights
and offsets in **179 of 192 pairs**, and changed the final function order
in **80 pairs**. The portable reconstruction matched the native writer
in all 408 configurations, which produced all six orders. The comparison
covers direct calls, single-fragment functions and quality-one profiles.
It also includes missing entry counts and functions excluded from the
ordering graph.
[Portable placement](../reference/decoded_function_order.py) · [Native orders and paired inputs](../evidence/intel-1.0.10072.1125/inlined-function-placement.json) · [Replay](../tools/audit_intel_inlined_function_placement.py)

## Reconstruction 547 · Relocated direct calls after inlining and HFSort

The reconstructed writer now emits a closed set of single-fragment
functions with resolved direct calls. It uses their final order and
16-byte function starts to calculate each call displacement and its
section-relative relocation record. In a module ordered C, A, B, calls
at offsets 22 and 27 reached B at 48. The call at offset 32 reached C
at zero. Intel's encoder, fixup resolver and static PE writer produced
the same instruction bytes and relocation fields.

All **192 PE sections** matched byte for byte across six function orders
and two PE alignment configurations. There were 320 forward and 176
backward calls. Inlining removed every call in 28 sections. A separate
assembly of all 576 function bodies also matched the instructions and
their offsets.

On Linux x86-64 we called all three entries with 96 register patterns.
The source, Intel's emitted section, the portable output and the
independently assembled output agreed in **55,296 four-way comparisons**.
The checks covered the arithmetic result, preserved argument registers,
stack balance and five arithmetic flags. The Windows PE section was
read back from Intel's writer before its bytes were executed on the host.
[Portable call layout and relocations](../reference/direct_call_image.py) · [PE bytes, call directions and hardware results](../evidence/intel-1.0.10072.1125/inlined-call-image.json) · [Replay](../tools/audit_intel_inlined_call_image.py)

## Reconstruction 548 · Block placement and branch repair around HFSort

Seven default pass sites now work on the same decoded module. The block
ordering worker reads the physical order left by cleanup and inlining.
On an 11-block caller, keeping a padding block selected ExtTSP. Removing
its NOPs let early CFG cleanup delete that block. With 10 surviving
blocks, the same worker selected precise TSP and produced a different
layout. Both versions followed the original sequence of arithmetic and
calls after branch repair.

HFSort measures call offsets **before branch repair**. In one case the
block order changed from 0, 4, 2, 3 to 0, 2, 3, 4. HFSort recorded a
weighted mean offset of 3 bytes for one call edge. Repair inserted short
jumps from block 0 to block 4 and from block 4 to block 2. Running the
native graph builder again on the repaired instructions measured 5 bytes
for that edge. The published placement used 3.

The native and portable modules matched at **779 pass boundaries in 121
configurations**. The caller ran precise TSP 92 times and ExtTSP 10
times. The remaining controls skipped block ordering or lacked a known
entry count. The final graphs contained 73 short jumps. Remeasurement
covered 102 native graphs, and 18 configurations had a different call
offset after repair. The composed branch tests cover single fragments
with ordinary fallthrough edges.
[Portable block placement and repair](../reference/decoded_block_layout.py) · [Native layouts, measured offsets and reconstructed paths](../evidence/intel-1.0.10072.1125/profiled-block-placement.json) · [Replay](../tools/audit_intel_profiled_block_placement.py)

## Reconstruction 549 · Repaired jumps and calls in the same PE section

The reconstructed emitter now chooses short or near local jumps before
placing functions and binding their direct calls. We fed both kinds of
branch through Intel's fixup queue together, then read the relocated
bytes back from the static PE writer. The original and reconstructed
section bytes and relocation records matched in all **72 images**.
Sixty contained both a local jump and a surviving call.

Intel kept the five-byte near form in four cases where shortening that
one jump would still fit its signed byte displacement. In one case the
jump began at section offset 3 and targeted 133. Shortening it would
also move the target three bytes earlier, leaving a displacement of
125. Intel's block layout test uses the block start and estimated block
size to select the form. Reproducing that test kept the same instruction
and all following offsets.

The 72 images contained 56 short jumps, 96 near jumps and 252 direct
calls. Across 216 entries and 96 input patterns, **20,736 four-way
hardware comparisons** matched on Linux x86-64. The four versions were
the source, Intel's emitted PE section, the portable output and an
assembly that independently resolved the symbols at the selected jump
widths.
[Portable branch sizing and call binding](../reference/direct_call_image.py) · [PE sections, relocation records and hardware results](../evidence/intel-1.0.10072.1125/repaired-call-image.json) · [Replay](../tools/audit_intel_repaired_call_image.py)

## Reconstruction 550 · Which indirect calls share Intel's promotion budget

Intel's default 99% budget applies across the module. The prepass sums
the ranked target counts at each site, sorts the sites, writes a
`DoICP` marker on the selected instructions and queues their functions.
The worker then checks the block count and target frequencies. In a
two-function example the sites contributed 990 and 10 samples. Intel
spent the full budget on the first site, whose block count was 99.
That block failed the minimum of 100. The second function never entered
the work set. Raising the percentage to 100 admitted the second call.

The reconstruction matched the original scanner's ordering, budget,
instruction markers and function sets in **132 constructed modules**.
The native worker read the markers from those same instructions. Across
2,262 profiled-call decisions, the two implementations admitted the same
908 targets. Tests included 257 competing sites, equal-weight ties across
functions, excluded functions, symbol-less targets, and the 0% setting
which bypasses the marker check. The comparison also covers binary32
rounding and the signed conversion at the limit of a 64-bit counter.
[Portable selection](../reference/callsite_selection.py) · [Decisions and witnesses](../evidence/intel-1.0.10072.1125/module-callsite-selection.json) · [Native replay](../tools/audit_intel_module_callsite_selection.py)

## Reconstruction 551 · The marked instructions become guards, calls and fallbacks

The recovered x86 builder and CFG rewrite now operate on the same
decoded function used by the other portable passes. On the Intel side,
the scanner marked the original instructions in memory. The target
builder consumed those instructions, and the original rewrite and
insertion routines updated both the owned block list and the physical
layout. The fixture supplied fresh label identities and the order of
site visits.

All **320 site comparisons across 64 modules** matched, including
unselected calls and calls that used both scratch registers. Intel
rewrote 180 calls into 260 symbolic hot arms, 16 numeric hot arms and
180 indirect fallbacks. Each fallback lost its consumed `CallProfile`.
The source offset and `DoICP` marker survived when present. Generated
instructions also inherited the source flags. In 92 cases the
continuation inherited a successor and its profile from the original
block. The comparison checked instruction operands, block counts,
successor order and edge profiles after each site.
[Portable rewrite](../reference/decoded_call_promotion.py) · [Results and per-site examples](../evidence/intel-1.0.10072.1125/selected-call-rewrites.json) · [Native replay](../tools/audit_intel_selected_call_rewrites.py)

## Reconstruction 552 · Complete promotion and inliner passes on one module

Intel's complete promotion pass at `0x359b60` and its complete inliner
at `0x3657c0` now run successively on the same compiler objects. The
native dispatcher controls both passes, NOP removal and the two CFG
cleanups. The portable dispatcher matches all **588 enabled boundaries
in 124 five-function modules**, including the instruction operands,
both block orders, edge profiles, callee entry counts and clone order.
Seventy-six modules put two profiled calls in one original block.

The full pass exposed behavior outside the isolated rewrite. An
otherwise eligible call can retain `ByTargetOrIndex` when its target
frequencies fail. An admitted prefix also gets `JTIndexRegByTarget`,
including when both scratch registers are occupied. After a successful
rewrite Intel runs liveness on the function. Removing its temporary
annotations leaves an operand delimiter. Surviving indirect call
profiles also contribute edges to the inliner's function schedule.

Intel made 294 rewrites and 316 inline clones across the matrix. In
one default configuration three source calls produced five clones.
Giving the first target an indirect call of its own left three direct
calls to that target in the caller and two clones of the other target.
With promotion disabled the original indirect instructions survived.
The composed inliner currently handles ordinary calls to returning
single-block callees. The output compared here ends at decoded code.
[Portable module pass](../reference/indirect_call_module.py) · [Per-configuration witnesses](../evidence/intel-1.0.10072.1125/dispatched-call-promotion.json) · [Native dispatcher replay](../tools/audit_intel_dispatched_call_promotion.py)

## Reconstruction 553 · Block placement and branch repair after call promotion

Intel's original block-order and branch-fixup passes ran after promotion
and inlining on the same five-function modules. The reconstructed passes
matched the decoded instructions, operands, edge counts, predecessors and
physical order at 872 pass boundaries across 130 modules. The runs
included 314 promoted calls and 348 inline clones. With the default block
placement settings the precise solver ran 544 times and ExtTSP ran 76
times. In one six-block function the precise solver moved the surviving
indirect fallback to the end. In a sixteen-block caller ExtTSP left one
of the three indirect fallbacks in the middle. Both orders are recorded.

Across the 130 modules, 86 functions changed order. Branch repair reversed
22 of the 484 conditional guards. It rebuilt each of 484 surviving local
jumps, giving the replacement jump a fresh source location and flags of
zero. The chosen layouts required no trailing jump after a conditional.
Sixteen additional controls permuted the physical blocks after Intel's
inliner. The original and reconstructed branch fixups agreed on 71 extra
jumps where neither successor was next and five obsolete jumps removed
because the destination became adjacent.

An x86-64 execution check assembled the repaired conditional branches and
jumps in their measured order. Given each combination of guard outcomes,
2,660 executions across 172 guarded functions visited the blocks predicted
by the pre-layout graph. The check isolates control flow. The call bodies
and target-address comparisons require a separate image execution check.
[Portable branch repair](../reference/guarded_block_layout.py) · [Native pass comparison and hardware check](../tools/audit_intel_guarded_block_layout.py) · [Counts and layout witnesses](../evidence/intel-1.0.10072.1125/guarded-block-layout.json)

## Reconstruction 554 · Executing promoted, inlined and fallback calls in the emitted image

One caller made three indirect calls through a table of function pointers.
Four possible callees each computed `5 * accumulator + target_number`,
so the return value identifies the three targets and their execution
order. In one configuration the first callee called a fifth helper
before returning, making that callee a nonleaf.
With Intel's default 99% promotion budget, a single invocation made a
direct call to that nonleaf, took an indirect fallback at the second
executed site and ran an inlined body at the third. The recorded pointer
table and instruction trace reproduce all three decisions.

Running the original passes on this caller exposed a correction to late
CFG normalization. When Intel forwards a predecessor through an empty
continuation, it also rewrites the symbol on an explicit jump to that
continuation. The earlier reconstruction updated only the edge. The
corrected code matched 78 changed instruction targets across 28 images.
The writer now handles conditional branches followed by a jump and
keeps separate records for translated destinations and original-image
addresses. The absolute-address check uses the presence of the typed
annotation, including a false value as observed in checkpoint 392.
Intel emitted 120 short and 15 near conditional branches.

At 186 pass boundaries the decoded graphs agreed. All 28 static PE
sections matched byte for byte. Intel's runtime relocator matched the
portable output at 56 placements. Instruction tracing on that output
observed 1,328 inlined bodies, 832 direct calls and 3,216 indirect calls.
On Linux x86-64, 25,088 hardware executions matched the expected results
for every combination of the four targets and four initial accumulators.
These executed the original caller and both runtime outputs, plus the
static PE bytes in the position-independent cases. The test covers a
single translated caller with its external targets in the original
image. A production image comparison and composed multiblock inlining
are still open.
[Portable image emitter](../reference/direct_call_image.py) · [Original passes, PE writer and hardware replay](../tools/audit_intel_guarded_caller_image.py) · [Pointer choices, path traces, section bytes and relocations](../evidence/intel-1.0.10072.1125/guarded-caller-image.json)

## Reconstruction 555 · Multiblock callees inside promoted callers

Intel uses two different profile counts when it inlines a branching callee.
At one promoted site the call block had 408 samples and its continuation
had 800. Intel used 408 to scale the copied paths, giving 299 samples to
one arm and 108 to the other. When it resumed at the continuation, it
deducted 800 from the original callee, leaving 700 of its 1,500 entry
samples. The reconstructed inliner matched both updates. Across the
test set, 144 multiblock clones had different call and continuation counts.

Swapping the callee’s stored block order while keeping the physical order
fixed changed which copy Intel allocated and queued first. This corrects
the physical-order claim in checkpoint 5. A callee entry with a backedge
can require a separate block for the caller’s prefix. A detached block
without predecessors was skipped, while both blocks of a disconnected
cycle were copied. The original worker tests for incoming edges even when
the component cannot be reached from the primary entry.

Late CFG cleanup can also change branches outside the block it forwards.
Four native controls started with the same neighboring jump. Each removed
one empty block. Pruning the isolated block alone preserved the jump.
Redirecting a predecessor or detecting a pair of identical successors
invoked branch repair for the function and removed the now-redundant jump.
When both outcomes coincided, Intel kept the arithmetic flag producer and
replaced the conditional with the single remaining transfer.

The decoded states matched at 632 pass boundaries in 92 synthetic
five-function modules. Intel made 626 inline substitutions. For all 350
multiblock substitutions the comparison checked every copied instruction
and edge, the return cursor, the registration order and the original
callee’s debited profile. The 350 sites created 132 continuations and
reused 218. The matrix includes separate returns, a shared return,
entry backedges, nested calls, partial profiles, both traversal orders
and disabled-pass controls. Tail calls and dynamic jump tables still
need a composed comparison.
[Decoded clone](../reference/inline_cfg.py) · [Module inliner](../reference/inline_module.py) · [Original-DLL comparison](../tools/audit_intel_promoted_multiblock_inlining.py) · [Measured profiles and CFG controls](../evidence/intel-1.0.10072.1125/promoted-multiblock-inlining.json)

## Reconstruction 556 · Executing branching inline copies in the emitted PE

One invocation exercised an entry backedge and a nested helper after Intel
copied them into the caller. Starting with zero, the first inlined call
took the even arm and returned one. The next inlined call took the odd
arm, computed ten, ran the copied helper to get 52, and followed the
backedge. The even arm then produced 261. The third call fell back
through the original function pointer and returned 1,307. The recorded
instruction trace locates both bit tests and the nested arithmetic inside
the translated caller. Separate traces visit the same source helpers
through surviving direct calls and indirect fallbacks.

Across 34 synthetic images, the reconstructed caller matched Intel’s
unrelocated code, all 546 local and 182 original-image relocation
records, all 34 static PE sections and 68 runtime bindings. There were
84 multiblock substitutions in the emitted callers. Instruction tracing
followed 4,352 runtime invocations and 2,176 static invocations. The runtime
cases hit both sides of the copied bit test, including 1,407 odd and
1,680 even evaluations. The paths include a shared return, two separate
returns, a disconnected component and a nested call on a backedge.

Linux x86-64 hardware executed 30,464 entries across the unmodified
source, Intel’s relocated caller, the reconstructed caller and the
position-independent static sections. Each caller was tested with all
64 three-pointer combinations and four initial values. Each return
matched an independent arithmetic calculation. The emitted section
contains one translated caller. Its surviving calls still refer to
original targets in this comparison.
[Assembler input, machine traces and hardware replay](../tools/audit_intel_multiblock_caller_image.py) · [PE bytes, counts and nested return witness](../evidence/intel-1.0.10072.1125/multiblock-caller-image.json)

## Reconstruction 557 · The two addresses of a promoted function

A promoted call needs the source function’s address for its pointer
comparison even if Intel also emits a translated copy of that function.
The writer’s instruction scan replaces the comparison operand with a
separately interned symbol. For example, the guard used
`OriginalAddressAt0x140010300`, whose value was the source address
`0x140010300`. The direct CALL at the same site kept its original
function symbol. Intel’s writer had registered that function symbol
against the emitted function’s primary entry.

The original map builder recorded the first physical block and the
first function name for each included function, plus the label of
every physical block. Supplying a second function name did not add a
second primary entry. The scan reused the source-address symbol when
several guards compared against the same address. A RIP-relative
guard also registered a source data record and entered the placement
queue. The absolute immediate bypassed that queue. A present
`NeedOriginalAddress` annotation triggered the absolute rewrite for
both Boolean values. Removing the annotation preserved the input operand.

Across 40 modules and 2,604 decoded instructions, the DLL rewrote 140
absolute and 112 RIP-relative guard operands. Of those 252 guards,
148 referred to functions also registered for emission. All 176
surviving direct CALLs retained their function symbols, including 112
to registered functions. The comparison checks the writer before final
addresses are assigned. It supplies a COFF context, source function
addresses and the set of functions selected for emission.
[Portable guard operand rule](../reference/direct_call_image.py) · [Native writer scan](../tools/audit_intel_guard_writer_symbols.py) · [Symbol names, addresses and counts](../evidence/intel-1.0.10072.1125/guard-writer-symbols.json)

## Reconstruction 558 · Calls between translated functions and original fallbacks

With two callees selected for translation, a caller passed three original
function pointers to Intel’s emitted code. The first two guards matched
and called the translated first callee. On its second visit that callee
called the translated second callee. The third site missed its guard
and called the original second callee through the supplied pointer.
The caller returned 1,307 with either absolute or RIP-relative guards.
When the second callee was omitted from translation, the surviving
direct call inside the first callee reached the original second callee.

The native writer assigned each emitted function’s public symbol the
address of its first physical block. Its branch labels and the guard’s
source-address symbol remained distinct. Across 40 modules containing
96 emitted functions, the reconstruction matched the original writer’s
section bytes, 672 local fixups, 242 original-address fixups and the
extent of every function. The comparison covered 64 direct calls bound
to public symbols, 40 static PE sections and 80 runtime bindings.

Of the calls observed in 5,120 runtime traces, 1,920 went directly from
the caller to a translated callee, 8,960 used an indirect fallback to an
original function, and 228 went directly between translated callees.
Another 2,560 traces checked the position-independent static sections.
On Linux x86-64 hardware, all 35,840 executions returned the expected
arithmetic result across the source, Intel output and reconstruction.
These cases use generated callers, single-fragment functions and ordinary
primary entries. Comparison against a captured application image is open.
[Native and reconstructed module comparison](../tools/audit_intel_guarded_module_image.py) · [Section bytes and call destinations](../evidence/intel-1.0.10072.1125/guarded-module-image.json)

## Reconstruction 559 · How promoted calls change the final function order

Enabling indirect-call promotion changed which function occupied the
first byte of a translated section. In a four-function image with
inlining disabled, the original caller started at offset zero. Its
profile credited three callees with 2,010, 810 and 180 samples.
After promotion, the first two edges had weights of 1,008 and 648.
The third edge disappeared from the graph. HFSort placed that six-byte
callee first and the guarded caller at offset six. An indirect fallback
could still reach the third callee’s original address.

HFSort reads the call instructions that survive promotion, inlining and
block layout. A surviving direct call contributes the execution count of
its block. An indirect call with an attached target profile contributes
each resolved target’s own count at the call’s offset in the current
layout. The fallback created by promotion has had that profile removed.
The reconstruction now uses those inputs at the function-order pass and
checks the writer’s function and block layout against the published indices.

Across 48 HFSort runs, the native and reconstructed call graphs,
clusters, placement offsets and function indices matched. Sixteen paired
runs switched promotion on while holding the other settings fixed.
All 16 changed the graph’s edges or weights and 12 changed the emitted
function order. In all eight paired inlining comparisons the emitted
order also changed. Four controls disabled function reordering.

The 52 resulting PE images contained 184 emitted functions. In 24 images,
the caller’s public entry fell inside the section. All 634 local and 180
source relocations matched. Across the source and both outputs, 48,640
calls returned the expected result on Linux x86-64 hardware. These inputs
use five generated functions and quality-one profiles.
[Function-order model](../reference/decoded_function_order.py) · [Native pass and writer replay](../tools/audit_intel_guarded_function_order.py) · [Paired graphs, PE hashes and observed transfers](../evidence/intel-1.0.10072.1125/guarded-function-order.json)

## Reconstruction 560 · Direct calls to registered entries inside a function

The reconstructed writer now binds a registered secondary symbol to its
own block after layout. In one two-function PE, the caller targeted
source offset six in the callee. Intel registered that target as entry
two. Block reordering put it at output offset two, in the second physical
block. The reconstructed call and Intel’s call both landed there with
a displacement of +3. In another case the target moved from source offset
two to output offset six. That call encoded +7 with the caller first
and −12 with the callee first.

Across 288 PE images, the two writers agreed on all section bytes, all
576 local fixups and all function extents. The comparison covered 96
primary calls and 192 secondary calls. The target moved within the
callee in 128 cases. In 112, the secondary ordinal differed from the
block’s final zero-based layout position. Half the images registered
both interior entries. Each symbol resolved independently when both
were present.

The source functions went through Intel’s decoder, raw profile
attachment, block ordering and HFSort. The portable writer took the
registered symbol and its local block label from the decoded function.
It shared Intel’s fixed-instruction encodings and independently laid
out branches, bound call targets and wrote displacements. The source
and emitted entries agreed in 9,216 paired x86-64 emulations.
[Portable image writer](../reference/direct_call_image.py) · [Dual-entry comparison](../tools/audit_intel_secondary_call_image.py) · [Entry positions and encoded sections](../evidence/intel-1.0.10072.1125/secondary-call-image.json)

## Reconstruction 561 · Which unwind record owns an inlined instruction

Intel selects the plain AMD64 unwind record by the source address of the
function it is emitting. After inlining and block placement, the record
covers that function's final byte range. In one PE, a six-byte helper
preceded the caller. Two arithmetic instructions copied from another
helper landed at RVAs `0x30044` and `0x3004f`. Both belonged to the
caller's published range `[0x30006, 0x30071)`. The separately emitted
copy of a function kept its own range.

The comparison varied the original exception table independently of
promotion, inlining, profile counts and the set of emitted functions.
For eight copied instruction positions, only the callee had a source row.
Those positions had no translated row. For eight others, only the new
owner had a source row. Each fell within that owner's translated range.
Across 64 generated PE images, the reconstruction matched the native
writer's 112 translated rows, 336 exception references and complete
relocated section bytes. The original code stayed executable for the
indirect path. All 8,192 calls through the emitted PE returned the
expected values and followed the expected transfers in x64 emulation.

The native metadata pass consumed the code writer's live output buffer,
function index and final extent records. The input to its exception
registry was a set of plain source records populated from the PE table.
All source headers in this comparison had zero unwind operations.
[Portable unwind writer](../reference/windows_unwind.py) · [Native pass and PE comparison](../tools/audit_intel_guarded_module_unwind.py) · [Directory records and instruction positions](../evidence/intel-1.0.10072.1125/guarded-module-unwind.json)

## Reconstruction 562 · Unwinding nested calls through a reordered PE

Wine's AMD64 unwinder recovered the correct caller stack pointer,
return address and eight nonvolatile integer registers in all 2,896
distinct machine states. The states came from executing the original
and translated functions in eight distinct PE files at two load bases.
In 804 states, `RBX` held a value written by the current function and
the unwinder restored its caller's value from the stack. Forty states
occurred inside a third active function.

The source caller and its branching helper each reserved outgoing
argument space. One pair of prologues allocated 40 and 104 bytes.
The other saved `RBX` and allocated 32 and 96 bytes. Sixteen combinations
of profile counts, promotion, inlining and frame shape produced the
eight files. The generated code and its source retained the same
prologue instruction boundaries in these cases. The helper had two
returns and could call another function before restoring its frame.

The replay supplied one loaded image in Wine's module tree.
`RtlLookupFunctionEntry` found the table in the PE headers and selected
the record for each executed PC. The checks reached every instruction
in every published function range, covering 1,096 positions across the
loads and 4,352 ordinary executions. At range boundaries, 224 of 528
lookups correctly returned no entry. The reference caller state came
from the actual call or entry to each function. This exercised Wine 10
in x64 emulation. Microsoft Windows exception dispatch remains open.
[Intel PE output](../evidence/intel-1.0.10072.1125/guarded-stack-frames.json) · [Independent lookup and unwind replay](../tools/check_guarded_stack_unwind.py) · [Per-image unwind results](../evidence/intel-1.0.10072.1125/wine-guarded-stack-unwind.json)

## Reconstruction 563 · How the vectorizer chooses a value for each unrolled part

Intel first looks for a packed value in the requested part of the
unrolled loop. If only the first scalar lane is available for that part,
it uses that lane before looking at any packed value from part zero.
Only when both lookups miss does it retry part zero. In a fixed
one-lane plan, an external comparison first requested at part three
was cached at part zero. A subsequent request for part one reused it.
An explicit scalar request returned the comparison's original value.

On an eight-lane plan with the first scalar lane present, Intel selected
a broadcast when the value was uniform or the last lane was missing.
With all eight lanes present for a nonuniform value, it selected lane
assembly and used lane seven as the insertion anchor. A scalable minimum
width of one still took the materialization path. Fixed width one
cached the scalar directly.

The portable selector matched 668 vector queries on twelve Intel plans.
An additional 96 direct scalar queries checked the returned values and
cache contents. The selected helper naturally used eight lanes and one
part. The other widths, parts and lane populations were controls built
with Intel's own cache setters. For the original external comparison,
all twelve plans selected a broadcast in `vector.ph`. The emitted
broadcast instruction remains unverified on that path.
[Operand selection](../reference/vector_plan_operands.py) · [Original lookup and cache replay](../tools/audit_intel_vectorizer_operand_selection.py) · [Results by operand source](../evidence/intel-1.0.10072.1125/vectorizer-operand-selection.json)

## Reconstruction 564 · Which vector-plan results are uniform across lanes

Intel classified the external comparison as uniform in all twelve selected
plans. All 240 other observed results varied by lane, including the
complement and join of the branch masks. Having a uniform input was
insufficient to make either of those two operations uniform.

A replicated recipe carries its own uniform flag. A widened address
calculation is uniform when every operand is uniform. Intel checked
nested address calculations recursively and stopped at the first varying
operand. The three uniform operations among the 256 instruction opcode
bytes were `ResumePhi` (75), `ComputeReductionResult` (80) and
`ExtractFromEnd` (81). The recipe IDs, opcode names and classification
rules match the corresponding LLVM 19.1.7 source.

The reconstructed classifier now feeds the operand selector. In 108
controlled queries with all eight scalar lanes populated, Intel selected
48 broadcasts from lane zero and 60 per-lane assemblies anchored at lane
seven. Moving the varying input from first to last in a nested address
calculation changed the number of values Intel examined from two to
fifteen. The independent control over the supplied lane values and
recipe types verified that the decision follows the defining recipe.
[Portable classifier](../reference/vector_plan_operands.py) · [Intel replay](../tools/audit_intel_vectorizer_uniformity.py) · [Observed classifications and decisions](../evidence/intel-1.0.10072.1125/vectorizer-uniformity.json) · [LLVM uniformity rule](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/llvm/lib/Transforms/Vectorize/VPlan.h#L3808) · [LLVM instruction predicates](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/llvm/lib/Transforms/Vectorize/VPlanRecipes.cpp#L682)

## Reconstruction 565 · Emitting and placing a vector broadcast

Intel's VPlan returned the original scalar at fixed width one. For every
other tested width, its LLVM builder inserted the scalar into lane zero of
a poison vector, using a 64-bit zero index. It then shuffled from lane
zero with one zero mask entry per minimum lane. Scalable width one took
the shuffle path. The mask also remained correct at fixed widths 17 and
32, beyond the builder's 16-entry inline buffer.

An external function argument with a mapped IR preheader produced
`broadcast.splatinsert` and `broadcast.splat` immediately before the
preheader branch. With a pending preheader mapping, the same pair appeared
before the body return. A value with a defining recipe also used the body.
The original builder restored its previous insertion point in every case.
For constant inputs it folded both operations. Reading all the guaranteed
lanes recovered the original scalar, including floating-point negative
zero and the tested NaN payloads.

The replay used the original DLL's LLVM context, typed functions,
arguments, terminators, folders and insertion routines. Across 972
controls it observed 231 emitted instruction pairs, 660 folded broadcasts
and 81 scalar identities. All 648 repeat lookups returned the same cached
value without emitting more instructions. The 5,820 constant-lane reads
covered five integer widths, float and double. The functions and their
plan-to-IR block mappings were supplied for this experiment. Checkpoint
526 identifies a machine block in the corresponding standalone-comparison
helper. A published helper remains the evidence needed to attribute these
IR instructions to that particular path.
[Portable broadcast recipe](../reference/vector_plan_operands.py) · [Original builder and placement replay](../tools/audit_intel_vectorizer_broadcast.py) · [Comparison results](../evidence/intel-1.0.10072.1125/vectorizer-broadcast.json) · [LLVM broadcast builder](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/llvm/lib/IR/IRBuilder.cpp#L1199)

## Reconstruction 566 · Packing distinct scalar lanes and preserving their order

For a fixed-width part with different values in its scalar lanes, Intel
first cached a poison vector. It then inserted the scalar for each lane
using a 32-bit index, starting at zero, and cached every intermediate
vector. With uniform lanes, or with only lane zero available at widths
above one, Intel used the 64-bit lane-zero insert and shuffle from
checkpoint 565. Reversing which unrolled part was requested first
preserved each part's own values and instruction order.

Intel placed the sequence immediately after the selected scalar
instruction. When that instruction was a PHI, Intel placed the sequence
after **all leading PHIs**, including an unrelated trailing PHI. Both
cases restored the builder to its previous block and instruction.
The test used real function arguments, predecessor edges and PHI incoming
values. It compared the original DLL's operand chains, instruction lists
and each update to the packed-value cache against the reconstruction.

Across 672 typed functions, 336 parts assembled distinct lanes, 952
broadcast and 56 reused a scalar at fixed width one. All 4,144 cache
writes matched. All 1,344 repeat queries returned the previous result,
and all 672 queries for an unpopulated part reused part zero. The
archived instruction graphs retain each scalar's input argument and both
parts' outputs for an independent compiler replay.
[Portable packing and placement](../reference/vector_plan_operands.py) · [Native lane and PHI replay](../tools/audit_intel_vectorizer_lane_packing.py) · [Results and decoded instruction graphs](../evidence/intel-1.0.10072.1125/vectorizer-lane-packing.json)

## Reconstruction 567 · Independent execution of both packed parts

LLVM 19.1.7 verified all 672 instruction graphs recorded in checkpoint
566. On x86-64, its JIT compiled the 532 fixed-width graphs. In 6,384
executions, all 101,472 output lanes matched the independently specified
input order for the two unrolled parts. The inputs included distinct
values for neighboring lanes, signed zeros, infinities and NaNs with
different payloads. The comparison used raw bits for all seven scalar
types.

The replay transcribed the native instruction order, PHI inputs, insert
indices and shuffle masks from the archive. The harness added loads and
stores to observe both parts. The 140 scalable graphs passed LLVM's IR
verifier. Hardware execution covered the fixed-width graphs.
[Independent LLVM and x86-64 replay](../tools/check_vector_lane_graphs.py) · [Results by type](../evidence/intel-1.0.10072.1125/host-vector-lane-graphs.json)

## Reconstruction 568 · Widening arithmetic with an implicit EAX destination

Three x86 instructions have an immediate as their only encoded operand
and read and write EAX implicitly. Intel's widening worker recognizes
exactly `ADD32i32`, `AND32i32` and `OR32i32` at its implicit-result
check. The portable emitter now reproduces their eight-lane add, AND and
OR for a locally defined accumulator followed by `JNE`. Intel broadcasts
the immediate into the first source of the packed instruction and places
the accumulator in the second. The explicit-register add and AND from
checkpoint 543 use the opposite operand order.

The automatic caller selection also depended on its induction register.
When the loop used RAX as its counter and the helper defined EAX, the
counter-use check declined all three callers before requesting a clone.
With the counter in RSI or R13, Intel published the packed helper and
redirected the three vector-loop calls. The original scalar encodings
used opcodes `05`, `25` and `0d`, respectively, followed by the
four-byte immediate.

The implicit-result classifier matched across all 19,817 opcode IDs.
The portable emitter matched all 90 instructions across 18 published
helpers. On x86-64, 1,008 paired runs checked the scalar arithmetic,
the branch decision, all 8,064 packed lanes and both edge masks.
Equality branches and incoming accumulators remain outside this result.
[Portable arithmetic emitter](../reference/vector_integer_recipes.py) · [Original classifier, publication and CPU replay](../tools/audit_intel_vectorizer_accumulators.py) · [Opcode IDs, instruction bytes and lane results](../evidence/intel-1.0.10072.1125/vectorizer-accumulators.json)

## Reconstruction 569 · Which instructions stay inside a protected call site

In a reordered caller starting at RVA `0x30006`, the first call site's
protected code occupied two disjoint ranges, `[0x30006, 0x3001b)` and
`[0x3003c, 0x30053)`. Intel emitted a scope row for each range.
When two source scopes shared a landing block, Intel used that block's
combined membership for both actions. An unconditional handler kept the
literal action value 1. The filter and cleanup routines received their
placed RVAs.

The portable reconstruction matched all 120 rows from 16 calls to the
Intel SEH writer. Four guarded PE callers from checkpoint 562 supplied
the instruction bytes, block boundaries and stack prologues. The test
supplied source scopes for the three call sites, both ordinary and GS
handler records, and both separate and shared landing blocks. Each caller
had 14 blocks, ranging from 4 to 27 bytes. An independent walk of the
calls and their inlined arithmetic checked the protected actions at all
1,936 byte positions across the cases. The earlier 128 writer cases also
compared the portable rows for single and split functions.

The replay linked each emitted record into the PE exception directory
and ran the caller at two load addresses. Wine returned the expected
personality and a pointer to the complete scope table at 912 caller
positions. It withheld the personality at the other 128 positions, all
in prologues or epilogues. The scope table selected both actions in 272
shared-landing states. All 4,736 unwound states restored the observed
caller across 4,096 ordinary executions. This measures Wine's handler
lookup. Execution of the language handler and Microsoft Windows dispatch
are separate comparisons.
[Portable scope placement](../reference/seh_scopes.py) · [Intel scope tables and block extents](../evidence/intel-1.0.10072.1125/guarded-seh-scopes.json) · [Wine handler and frame results](../evidence/intel-1.0.10072.1125/wine-guarded-seh-unwind.json)

## Reconstruction 570 · How one return changes admission for a standalone integer comparison

When both returns from the helper preserved the flags from its original
`CMP`, Intel used that comparison as the function's exit definition
for EFLAGS. The helper's own conditional branch consumed it. EFLAGS is
outside the vectorizer's five accepted return registers, so the caller
returned normally at the loop-output check. It requested zero clones in
all eight such cases.

Writing fresh flags on either return was sufficient to change that
decision. Intel merged the two distinct exit definitions into a phi.
The branch still used the original comparison. The merged value had no
terminal consumers. All 24 such callers passed admission and requested
one clone, including all 16 callers that refreshed flags on just one
return. Each reached an eight-lane plan. At the first opposite-edge
mask, the plan requested a broadcast of the original comparison.
Publication of a helper body for this internal integer branch remains open.

The portable exit summary matched all 388 register entries per helper,
12,416 entries in total, including the native phi's source order.
The portable use walk and output check matched all 80 native EFLAGS
queries. The 32 cases covered `CMP32rr` and `CMP64rr`, equality and
inequality, both caller exit directions and four placements of the
final flag writes. One arm doubled the returned float. All 1,152 native
x86-64 calls to the original encoded scalar helpers returned the expected
value, including inputs equal only in their low 32 bits.
[Portable exit summaries](../reference/vector_exit_values.py) · [Intel admission and source execution replay](../tools/audit_intel_vectorizer_branch_exits.py) · [Per-case decisions and scalar bytes](../evidence/intel-1.0.10072.1125/vectorizer-branch-exits.json)

## Reconstruction 571 · A scalar entry guard survives vectorization of the loop

Intel kept an integer comparison at the caller's entry while it vectorized
the loop behind it. All 16 callers published a 39-instruction packed helper.
Each redirected three calls in the vector loop and kept the three calls in
the scalar fallback. That decision held when the profile took the bypass
4,000 times in 40,000 entries and when it took it 39,999 times. For each
guard the two profiles produced identical caller bytes.

The guard tested either the loop bound or a separate argument, in 32 or
64 bits, using equality or signed less-than-or-equal. Intel preserved the
comparison and repaired the branch displacement as the caller grew. In
the 32-bit equality case, for example, `83 fa 00` still compared EDX with
zero. Its `74 58` branch to offset 95 became `74 6a` to offset 113.

Across 2,512 executions of original and transformed callers on x86-64,
all 1,144 bypasses returned zero and left the complete input and output
buffers untouched. All 1,368 entries returned the requested loop bound.
The output matched the arithmetic and previously measured store coverage
for each body. Inputs included 136 zero-length calls and 616 bypasses
with nonzero high words. This establishes the scalar guard through final
machine execution. The helper in these callers used its previously
verified floating-point branch. A standalone integer comparison
*inside* the helper still needs a published machine-body trace.
[Intel entry-guard replay](../tools/audit_intel_vectorizer_entry_guard.py) · [Caller bytes, branch targets and hardware results](../evidence/intel-1.0.10072.1125/vectorizer-entry-guard.json)

## Reconstruction 572 · Predicting hot/cold splits from decoded instructions

The reconstruction now predicts the default splitter's two size measurements
from the decoded caller. It repairs fallthroughs at fragment boundaries,
widens jumps that cross sections and recomputes same-section displacements
after each change in width. It uses the encoded sizes of fixed instructions,
the sampled block counts and the physical order produced by the earlier
passes. Measured hot and cold byte totals are outputs of the calculation.

On a caller with a long exit, Intel measured 168 hot bytes before splitting
and 43 hot plus 130 cold afterward. Adding block alignment raised both hot
measurements by four bytes. On the smaller caller, a proposed 43 hot bytes
tied an original 44 after two-byte rounding and Intel rolled it back.
One extra byte in the original was enough to keep the split.

The portable result matched 44 retained splits, 12 rollbacks, two
unchanged layouts and two profile rejections across 60 callers. All 114
measurements, 514 block ranges and 112 cross-section branch relocations
matched Intel's assembler. Sixteen cases enabled block alignment. The
cases covered a surviving conditional arm and its conditional-move
replacement. Fixed instruction widths came from the pinned x86 encoder.
[Portable split decision and measurement](../reference/decoded_split.py) · [Original splitter replay](../tools/audit_intel_decoded_cold_split.py) · [Sizes, branches and final fragments](../evidence/intel-1.0.10072.1125/decoded-cold-split.json)

## Reconstruction 573 · Carrying a retained split into function ordering

The shared function-ordering code previously counted every decoded byte.
After Intel split one caller and callee, that calculation gave 40 and 19
bytes. Intel's HFSort graph used 27 and 14. With the default graph
settings a split function's size includes blocks with known, positive
counts. The call walk visits only the primary fragment. In a separate
three-function case, six samples on a seven-byte cold block raised the
caller's graph size from 21 to 28. Its direct call added no edge, and the
primary fragment's call offsets stayed the same.

The reconstruction matched all 32 retained splits in 16 two-function
modules. It reproduced the executable instructions passed to the graph
builder, both node sizes, the normalized call edge, the clusters and
the writer's function order. A call count of 99,999 against 999,990
callee entries hit the merge threshold of 0.1 exactly. The caller went
first. Raising the callee count to 999,991 put the callee first. Eight
modules called the callee's registered secondary entry. Eighteen additional
graphs checked cold calls and known, zero and unknown block counts.
[Fragment-aware HFSort input](../reference/decoded_function_order.py) · [Split and placement replay](../tools/audit_intel_decoded_split_order.py) · [Call offsets, sizes and writer orders](../evidence/intel-1.0.10072.1125/decoded-split-order.json)

## Reconstruction 574 · Writing and executing complete hot/cold code sections

The portable writer now places the hot fragments of the caller and callee
in HFSort order, then their cold fragments. Once those locations are
known it chooses the final branch widths, inserts alignment padding and
binds the calls. In one caller, the splitter measured a five-byte jump
to the cold exit in a separate object section. The final writer placed
the exit at offset 42 and reached it from offset 25 with `eb 0f`.

All 34 emitted code sections matched Intel byte for byte before relocation
and again after the original PE writer applied the relocations. The
comparison covered all 136 fragment extents, 16 calls, 136 short jumps
and 20 near jumps. Sixteen modules retained a direct call, including
eight calls to the callee's secondary entry. Eighteen had inlined the
callee into the caller. The reconstruction took fixed instruction bytes
and the selected block alignment requests from the pinned Intel backend.

On x86-64, the original source and the independently placed bytes agreed
in 19,584 paired executions, evenly divided among the caller, primary
callee and secondary callee entries. The replay checked the complete
observed register and floating-point state, the return stack depth and
the expected accumulator for both branch directions.
[Portable split-section writer](../reference/split_call_image.py) · [Native writer and hardware comparison](../tools/audit_intel_decoded_split_image.py) · [Per-image bytes, positions and relocations](../evidence/intel-1.0.10072.1125/decoded-split-image.json)

## Reconstruction 575 · Rebuilding complete split sections with upstream LLVM

Starting with saved decoded instructions and profiles, the reconstruction
reproduced all 46 original Intel x86-64 code sections byte for byte, both
before and after relocation. A separate interpreter ran the splitter,
function ordering and section writer using upstream LLVM 19.1.7 for the
fixed instructions. The two backends agreed on all 388 register slots.
The sections used 24 distinct fixed encodings across 15 opcodes. The
captured inputs still supply block eligibility, registered call entries
and the final block alignment requests.

Across the 92 functions Intel retained 84 splits and rolled back eight.
On rollback it restores the fragment numbers immediately, but leaves
the branch instructions from the last trial in place when HFSort sizes
the function. In one caller the original hot range measured 41 bytes.
The rejected split measured 43 hot bytes and 10 cold bytes, and HFSort
recorded a 43-byte caller. The reconstruction matched each measurement,
the resulting function sizes and order, and the final repaired bytes.
On x86-64 the source and resulting code agreed in 26,496 paired
executions, with 8,832 pairs each at the caller, primary callee and
secondary callee entries.
[Portable replay](../reference/llvm_split_replay.py) · [Upstream LLVM encoder](../tools/encode_llvm19_x86.cpp) · [Native comparison and hardware replay](../tools/audit_intel_decoded_split_encoder.py) · [Decoded inputs and results](../evidence/intel-1.0.10072.1125/decoded-split-encoder.json)

## Reconstruction 576 · Raw PE instructions through Intel's x86 shortener and encoder

Upstream LLVM decoded 6,907 raw bytes from the packaged fill and copy
routines and four relative switch sequences. Intel's XED decoder agreed
on all 1,531 instruction boundaries and 95 direct branch targets at two
image bases. The comparison also checked 28 RIP-relative references and
the operands of all 22 indirect jumps. For all 59 opcodes represented,
the Intel and upstream encoders produced the same instruction bytes and
resolved direct branches to the same destinations. Intel's shortener
selected a one-byte displacement opcode for 22 near jumps and 10 near
conditional branches before final layout.

The encoders shortened 30 source alignment NOPs by 69 bytes in total.
For a comparison at the original addresses, the reconstructed padding
writer restored all 30 lengths. It reproduced 27 of the source byte
sequences exactly. At the other three sites, the compiler had used one
11-, 13- or 15-byte NOP. The writer produced two NOPs of the same total
length using feature words `(2, 0)`. Every instruction outside these
three padding regions matched the packaged bytes after restoring layout.

On x86-64 the packaged and rebuilt routines ran at different linked
addresses. Return pointers and complete destination buffers agreed in
1,665 fill pairs and 4,075 copy pairs. Separate emulation at two image
bases verified 21,476 switch dispatches over 11,480 calls. This comparison
uses the six known source extents, the original data and switch-table
destinations. It preserves source positions for the execution checks.
Checkpoint 580 identifies these fill and copy bodies as the intermediate
choices in the library’s CPU dispatch.
[Source decoder and branch fields](../reference/llvm_x86_decode.py) · [Intel comparison](../tools/audit_intel_packaged_mc_replay.py) · [Hardware buffer checks](../tools/check_packaged_memory.c) · [Per-range hashes, targets and padding differences](../evidence/intel-1.0.10072.1125/packaged-mc-replay.json)

## Reconstruction 577 · From raw switch bytes and measured traffic to Intel's final section

The reconstruction located the case table from the guard, RIP-relative
address load, signed indexed load, register addition and jump. It read
the eight signed offsets from the PE data section and found the reachable
blocks in all three compiler-generated switches. Two used 32-bit indices
with different instruction schedules. One used a 64-bit index. A separate
interpreter received only the function bytes and address, the mapped data
section, and the profile counts and quality. It reproduced the block
order, resolved guard, padding, and all eight placed table entries.

All 69 resulting 112-byte sections matched the original Intel writer
when its layout pass received the dispatch successors in table-slot order.
Checkpoint 578 follows the original CFG builder and corrects three of
these layouts.
The 23 profiles per binary produced 16 block orders. When cases 0 and 7
each received 32 calls, case 0 followed the dispatch. Adding one call
to case 7 moved it to that position in all three builds. When the default
return dominated a full-quality profile, Intel reversed the guard and
placed the return on its fallthrough path. The six partial-quality
comparisons kept the source block order. All tables started at output
offset 80.

The profiles came from 4,944 executions of the source functions. On
x86-64 the source and reconstructed sections agreed with the arithmetic
result in 5,175 paired calls, including indices with nonzero upper bits.
The verified path covers bounded switches with signed four-byte
table-relative entries. The function extent and mapped data section are
inputs to the replay.
[Raw switch reader and layout](../reference/raw_pic_layout.py) · [Original Intel writer and hardware comparisons](../tools/audit_intel_raw_pic_layout.py) · [Raw inputs, profiles, complete sections and PE hashes](../evidence/intel-1.0.10072.1125/raw-pic-layout.json)

## Reconstruction 578 · How switch edges reach Intel’s block-ordering cutoff

Intel’s table binder preserves every case slot, including slots that
share a destination. Its CFG builder sorts the taken branches by source
instruction offset and then destination offset, removes identical pairs,
and appends the remaining edges in that order. Across 18 compiled
Windows functions the original DLL ran 18 sorts, made 444 comparisons,
and appended 141 edges. When a case shared the default return, both the
guard and the indirect jump still had an edge to that return.

Replaying all 69 checkpoint 577 sections with the observed CFG order
changed three. In each one, all 64 calls took the default return, so the
dispatch and every case body were cold. The first case placed after the
dispatch changed from case 7 at source offset 48 to case 5 at offset 104.
The other 66 sections were byte-identical to the previous results.

The default solver uses Precise TSP through ten decoded blocks, including
ten, and ExtTSP starting at eleven. An eight-slot switch with eight
distinct case bodies and a separate default had eleven blocks. Sharing
the last case with the first, or sharing case 5 with the default, reduced
it to ten. All eight signed table entries survived in both shared cases.
Of 324 runs at Intel’s default threshold, 225 selected Precise TSP, 63
selected ExtTSP, and 36 partial-quality profiles kept the source order.
In 225 further runs only the threshold changed. Switching solvers changed
the block order and final bytes in 216 of those pairs.

All 549 final sections matched Intel’s writer byte for byte, including
the guard displacement, padding, and every table entry. Profiles came
from 39,048 executions of the source functions. The source and rebuilt
code then returned the expected result in all 41,175 paired x86-64 calls.
These comparisons use compiler-produced functions with known extents
and signed four-byte table-relative entries.
[Original CFG builder comparison](../tools/intel_switch_cfg.py) · [Reconstructed reader and layout](../reference/raw_pic_layout.py) · [Threshold and historical section checks](../tools/audit_intel_raw_pic_threshold.py) · [All profiles, solver selections and emitted bytes](../evidence/intel-1.0.10072.1125/raw-pic-threshold.json)

## Reconstruction 579 · From a sampled instruction in a stripped PE to its optimized switch

Intel’s exception-based discovery routine read the complete runtime
function directory of the original `ibtpgo64.dll`. It consumed 91,464
records, including 28,683 chained records, and produced 62,781 function
ranges. The reconstruction matched every start and end address across
all executable sections at two load addresses. The dispatches, default
targets and case destinations from four previously examined switches
all resolved to their recorded owners. Neither the fill nor the copy
routine overlaps an indexed range. Recovering those two leaf functions
still requires another source of boundaries.

The comparison then started at the entry points of 16 stripped Windows
images and sampled instructions inside the switch each entry called
with a tail jump. Each image contained a separate function on either
side of the switch. The test linked ordinary or chained unwind records
against the GCC-generated code. With a chained record, a sample in the
second fragment resolved to the beginning of the whole switch. The
standalone replay received the PE, its load address, the sampled
instruction and the absolute block and edge counts. It located both
the function and its relative case table from those inputs.

The original Intel passes produced 76 output sections with 26 distinct
byte sequences. All 304 replays, covering two sampled instructions
and two load addresses per image, matched the complete sections.
All 5,700 paired x86-64 executions returned the expected value.
In 128 controls, samples in alignment padding, an unlisted leaf, a
data table or an image with the exception directory removed had no
exception-derived owner. The 36 earlier chained-record controls also
matched, including the gap and embedded-parent cases.
[Source range lookup and profile replay](../reference/pe_switch_profile.py) · [Original Intel and hardware comparison](../tools/audit_intel_pe_switch_profile.py) · [Complete index hashes, sampled addresses and emitted sections](../evidence/intel-1.0.10072.1125/pe-switch-profile.json)

## Reconstruction 580 · CPU selection for the library’s fill and copy routines

The pinned DLL has three implementations apiece for byte fill and byte
copy. On the first call to either library entry, its resolver reads a
shared CPU feature word. A zero word triggers CPU detection. With an
initialized word, Intel chooses the full implementation when all bits
of `0x9d9fee` are set, the intermediate implementation when all bits of
`0x6e` are set, and the baseline otherwise. Each entry caches its own
chosen address. A later call uses that address even if the feature
word has since changed.

The intermediate choices are the two leaf routines examined in
checkpoints 488, 489 and 576. Intel’s resolvers take their addresses
with RIP-relative `LEA` instructions. Across the DLL’s executable sections, no
five-byte relative call targets either entry. The baseline and full
choices have separate bodies for each operation.

Intel’s original dispatchers and the reconstruction agreed on 262,144
selections, covering every combination of the 17 relevant feature bits
for each operation. Per operation, 126,976 combinations selected the
baseline, 4,095 selected the intermediate body, and one selected the
full body. There were 24 further controls for cache reuse and independence.
Four virtual CPUs ran the original feature initializer with single-threaded
critical-section callbacks. Each initialized the word once and selected
the intermediate pair.

All six original bodies also executed on x86-64 hardware through their
cached library entries. Each body returned the expected pointer and
left the expected bytes in the full destination buffer in 1,376 calls.
The 8,256 checks covered 32 destination alignments and byte lengths from
zero to 524,289, including either side of the 8,192-, 16,384-, 65,536-,
131,072- and 524,288-byte boundaries. The copy buffers were disjoint.
[Reconstructed CPU selection](../reference/memory_dispatch.py) · [Original resolver comparison](../tools/audit_intel_memory_dispatch.py) · [Hardware buffer checks](../tools/check_memory_dispatch.c) · [Target addresses, feature words, cache controls and results](../evidence/intel-1.0.10072.1125/memory-dispatch.json)

## Reconstruction 581 · From CPUID and OS register state to the selected memory implementation

The original initializer produced feature word `0x7fcec79ffffff` from
CPUID and XCR0 read on the workspace’s Intel Xeon Platinum 8573C.
Its 17 memory-dispatch bits selected the full fill and copy bodies.
Keeping the CPU bits fixed and clearing either XMM or YMM state in
XCR0 switched both operations to the intermediate bodies.

The reconstruction now computes those 17 bits from the recorded Intel
CPUID inputs. The initializer requires FXSAVE/FXRSTOR support before
recording eight features in the SSE and scalar group. It records F16C,
AVX, FMA and AVX2 separately after checking OSXSAVE and both state
bits. BMI1 and BMI2 contribute one shared bit only when both are
present. Extended CPUID supplies the LZCNT bit.

All 5,704 changed-input controls matched the original initializer on
every dispatch bit and on both selected function addresses. They include
448 single-bit changes, 4,096 combinations of the legacy and scalar
inputs, 128 combinations of AVX and OS state, eight BMI and LZCNT
combinations, and 1,024 mixed cases. These comparisons preserve the
measured Intel vendor, processor signature and available CPUID leaves.
[Recovered feature mapping](../reference/memory_dispatch.py) · [Recorded workspace CPUID and XCR0](../tools/fixtures/xeon-8573c-memory-cpuid.json) · [Original initializer replay](../tools/audit_intel_memory_cpu_features.py) · [Changed bits, selected implementations and counts](../evidence/intel-1.0.10072.1125/memory-cpu-features.json)

## Reconstruction 582 · Where the standalone integer branch loses its broadcast insertion point

The original vectorizer's machine path and its LLVM IR builder gave
different results for an eight-lane broadcast. In all 48 admitted machine
helpers, Intel recorded its generated 14-instruction preheader as the
plan's `vector.ph`. The broadcast routine looked there for an LLVM
terminator. At the corresponding location in this machine block it read
the successor-profile count, one. It passed an empty instruction pointer
to the insertion-point setter. The output slot still held its initial
value at that call. The replay stops there. The portable model now
represents a mapped preheader with no IR terminator explicitly.

Computing both comparison operands inside the helper made no difference
to placement. The trace followed each operand back to a distinct local
register move in 24 of the admitted cases. The other 24 used incoming
registers. The 16 helpers that preserved the comparison's flags on both
returns took the earlier scalar exit. The cases covered 32- and 64-bit
comparisons, equality and inequality, and both caller exit directions.

In a separate control the same DLL built typed LLVM integer comparisons.
It inserted the broadcast before the preheader branch when mapped, or
before the body return when the mapping was pending. All 40 graphs
restored the builder's original position and reused their first broadcast.
Across all ten LLVM integer predicates, the transcribed graphs returned
the expected eight mask bits on all 2,000 x86-64 calls. A published
machine helper for a preexisting internal integer comparison would require
evidence of another lowering path.
[Portable placement decision](../reference/vector_plan_operands.py) · [Original machine and IR builder replay](../tools/audit_intel_vectorizer_compare_placement.py) · [Per-case evidence](../evidence/intel-1.0.10072.1125/vectorizer-compare-placement.json)

## Reconstruction 583 · When reordered exception scopes change handler decisions

The pinned Intel DLL contains an AMD64 C exception handler. Its own PE
exception directory points directly to that routine in 75 function
records with 91 scope rows. The replay followed seven of its unconditional
handlers to the Windows unwind call. A filter from the DLL also returned
different decisions for two supplied exception codes, selecting its
recorded landing address for one and continuing the search for the other.

Running that handler on the supplied source scopes and on Intel's output
revealed an observable consequence of sharing a landing block. All 896
source/output pairs with separate landing blocks agreed. With shared
landings, 224 of 896 pairs changed. On one call site the emitted table
ran a cleanup that the source table skipped. On another it invoked a
filter that the source table skipped. In 96 pairs the disposition or
landing changed. In 128 the difference was confined to callbacks. These
figures describe the four guarded caller fixtures at two load addresses.

The portable scope walker matched the original handler on all 18,089
invocations. In 768 target unwinds, a destination in another protected
range with the same action and landing suppressed cleanup. All 1,056
resumptions after cleanup continued past the completed action. The
comparison covers the C scope rows of both plain and GS records.
It observes accepted transfers at the call to `RtlUnwindEx`. Execution of
the GS wrapper and Windows exception dispatch remain separate checks.
[Portable scope walker](../reference/seh_dispatch.py) · [Original C handler and writer output replay](../tools/audit_intel_guarded_seh_dispatch.py) · [Source/output decisions and witnesses](../evidence/intel-1.0.10072.1125/guarded-seh-dispatch.json)

## Reconstruction 584 · A repeated filter in one of the packaged DLL’s functions

The DLL contains 92 runtime-function records with the C scope layout.
Seventy-five name the C handler directly, 16 use its C++ delegate and
one uses its GS delegate. Their 111 scope rows cover functions containing
5,377 decoded instructions. Keeping source order reproduced the original
runtime-function row, unwind header, personality address and scope table
byte for byte in all 92 records.

The writer processed all 6,294 entry-preserving arrangements of the
intervals bounded by scope endpoints and landing targets. It emitted
6,288 tables. Six arrangements reached its assertion that protected
ranges must be nested or disjoint. The output was still empty in all
six. The portable writer now reports the same pair of overlapping
ranges in each case.

One function, at RVA `0x1710934`, accounts for all changes to the
order or number of active rows. In 36 arrangements a cleanup row
separated two copies of the same filter. During exception search the
original C handler skipped the cleanup, called the filter, and called
it again after it declined. The source called it once. The packaged
filter executed its thread-data write on each call. Both versions
continued the search. Across 5,616 paired target-unwind checks on the
78 layouts with changed rows, the first cleanup decision always matched.

The layouts were supplied to the writer. Whether Intel's default
block-ordering pass selects an affected arrangement from a profile
remains open. The filter ran with modeled Windows thread services.
[Portable nesting check](../reference/seh_scopes.py) · [Packaged writer and filter replay](../tools/audit_intel_packaged_seh_layout.py) · [Per-function counts, layout hashes and witnesses](../evidence/intel-1.0.10072.1125/packaged-seh-layout.json)

## Reconstruction 585 · Which layouts the default solver selects for the packaged C-scope function

Intel's default block-ordering callback selected three distinct layouts for
the function at RVA `0x1710934` across five modeled branch profiles. All
three placed the same exception filter twice over at least two blocks. The
quality-0.75 control kept source order and reproduced the four source rows.

The input was the complete 574-byte packaged function. Intel's decoder,
LLVM 19 and Capstone agreed on all 138 instruction boundaries. Intel's
partitioner and CFG finalizer produced 19 blocks and 27 ordinary edges from
the branch and exception labels. The original encoder estimated 573 bytes.
It omitted one redundant prefix on the opening push. The portable solver
matched every observed size, block count, edge count and installed order.

Each profile assigned 1,048,576 visits to the primary entry. At decisions
where both successors could reach a normal return, the indicated share took
the branch and the rest fell through. The landing pad received zero visits.
The table counts transfers between blocks that became adjacent in memory.

| Taken share | Adjacent transfers in source order | Adjacent transfers in selected order | Scope rows | Source instructions covered by a repeated filter |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 12,582,912 | 13,631,488 | 6 | 18 |
| 12.5% | 9,257,640 | 10,306,216 | 6 | 18 |
| 50% | 3,735,552 | 4,784,128 | 6 | 18 |
| 87.5% | 805,608 | 3,952,384 | 9 | 18 |
| 100% | 0 | 4,194,304 | 7 | 14 |

The original scope writer and the portable writer agreed on every output
row. For this comparison each block retained its source width in the new
order. The audit checked the action sequence at every byte. The counts were
supplied to an admitted function. A production profile for this function and
its final linked layout remain unverified.
[Native callback and scope writer replay](../tools/audit_intel_packaged_profiled_scopes.py) · [Full graph, counts and selected orders](../evidence/intel-1.0.10072.1125/packaged-profiled-scopes.json)

## Reconstruction 586 · Reordering Intel’s numerical scoring routine from measured calls

The packaged ExtTSP solver called its distance-scoring routine 756 times
while computing the five layouts in checkpoint 585. Instruction tracing
recorded the input registers, returned double and block transitions on every
call. The solver supplied 235 distinct argument combinations. Every call
visited the same seven of the routine's 11 blocks.

Given those measured counts, Intel's default block-ordering pass put all
seven blocks consecutively. Its branch-repair pass removed two unconditional
jumps from that path. Replaying the 756 calls counted 1,512 unconditional
jumps in the original code and zero in the reordered code. The entire
function occupied 146 bytes in both layouts, including its cold arithmetic
and return paths.

The routine reads the double constant 1.0 through a RIP-relative address.
The portable writer now binds this operand for six scalar integer and
floating-point load forms. It matched Intel's fixup bytes with the literal
on either side of the instruction for all six. For the complete function,
the six local branches and the relocated load produced the same bytes as
Intel's encoder and branch writer at both tested placements.

On x86-64 hardware, the packaged and reconstructed functions returned
identical double-precision bits for all 756 recorded calls and 280 additional
cases, including out-of-range distances and unsigned values above
`INT64_MAX`. The hardware runner used the Windows x64 calling convention.
[Portable image writer](../reference/direct_call_image.py) · [Trace, native fixup and hardware comparison](../tools/audit_intel_profiled_distance_score.py) · [Measured counts and output hashes](../evidence/intel-1.0.10072.1125/profiled-distance-score.json)

## Reconstruction 587 · Profile-selected tail paths and jumps between functions

The packaged jump scorer at RVA `0x86b6f0` returned directly on 1,338 of
2,094 measured calls. Its other 756 calls ended with a jump to the distance
scorer at `0x86b650`. The original solver supplied the arguments during
the five checkpoint 585 workloads. Tracing checked every returned double
against the scoring formula and all four argument registers at every
transfer to the distance scorer.

Intel, LLVM 19 and Capstone agreed on all 45 instruction boundaries in the
182-byte caller. Given the child entry and the two tail annotations, Intel’s
CFG finalizer produced seven blocks. For each set of measured counts, its
default PreciseTSP solver put the more frequently used distance path
immediately after the direction test. The portable solver matched all five
orders. Branch repair preserved both inter-function jumps in every order.

| Taken share in the input workload | Caller entries | Direct returns | Forward-distance tail calls | Backward-distance tail calls |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 184 | 166 | 0 | 18 |
| 12.5% | 539 | 355 | 129 | 55 |
| 50% | 639 | 409 | 178 | 52 |
| 87.5% | 704 | 385 | 144 | 175 |
| 100% | 28 | 23 | 0 | 5 |

The single-fragment section writer now chooses branch widths across
function boundaries, including registered secondary entries. Intel’s
writer selected a two-byte tail jump for a target 127 bytes ahead of the
block start and a five-byte jump at 128. For backward targets it measured
from the current block end. A target in the original image can also take the
short form when the section placement is known. Intel recorded those short
jumps in the layout relocation table. It recorded five-byte jumps to
original code in the original-image relocation table.

Across 100 controlled placements, 94 completed native fixup resolution.
All 60 short jumps and 34 near jumps matched the portable instruction bytes,
destination address and relocation row. For the other six, the short
jump’s target preceded the section relocation base. The audit observed
entry to Intel’s own address-range diagnostic and stopped there. The
reference reports that placement condition. These are writer fixtures.
Checkpoint 588 follows the packaged caller and child through linked emission.
[Section writer](../reference/direct_call_image.py) · [Packaged caller trace and native writer replay](../tools/audit_intel_profiled_tail_layout.py) · [Workloads, branch encodings and relocation records](../evidence/intel-1.0.10072.1125/profiled-tail-layout.json)

## Reconstruction 588 · Executing the linked scoring pair in its measured layouts

Both complete scoring functions now pass through Intel’s branch repair,
section placement and relocation writer together. The portable section
matched the native writer before relocation and matched its resolved
instruction bytes at the tested placements. All four layouts had 11
control-flow relocations and nine references to scoring data.

| Function order supplied to the writer | Section size in either measured caller layout | Tail jumps to the child |
| --- | ---: | --- |
| Caller, then distance scorer | 322 bytes | Both short. The final two-byte jump reaches the next instruction, the child entry. |
| Distance scorer, then caller | 328 bytes | Both five-byte jumps reach the earlier child entry. |

On x86-64 hardware, the packaged pair and all four reconstructed layouts
returned identical double-precision bits for the 2,094 recorded input
tuples and 324 boundary cases. A second run gave all six direction and
branch weights distinct values and changed both distance limits. This
changed the expected result on every recorded input. All five versions
again agreed on every result, including 324 cases around the new limits.
The two runs made 24,180 hardware evaluations.

The harness used the Windows x64 calling convention and read-only copies
of the eight scoring options and the literal 1.0. Intel’s default block
pass supplied the two caller orders and the child’s order. The function
order was supplied to the writer to exercise transfers in both directions.
[Paired native and portable writers](../tools/audit_intel_linked_scoring_pair.py) · [Hardware runner](../tools/check_linked_scoring_pair.c) · [Section hashes, tail instructions and hardware results](../evidence/intel-1.0.10072.1125/linked-scoring-pair.json)

## Reconstruction 589 · Tail calls in the default function-order graph

Intel’s default function-order pass placed the caller first and its distance
scorer second for all five measured workloads. This selects the 322-byte
layout exercised on hardware in checkpoint 588. The pass ran on the two
admitted, unsplit functions after block ordering and before branch repair.
At that point Intel measured the caller at 182 bytes and the child at 146.

The portable call graph had omitted both tagged direct jumps. Intel combined
their block counts into one caller-to-child edge and used the weighted
average of the two instruction offsets. Its edge weights were 18, 184, 230,
319 and 5 across the five workloads. In each case these transfers accounted
for every observed child entry. HFSort grouped the two functions into one
cluster. The reconstruction now matches Intel’s graph, clusters, assigned
indices and final writer order.

One control cleared the two tail annotations while retaining both jump
instructions and their destination symbols. Intel then formed two clusters.
For the measured counts the caller still came first. To expose the effect
on placement, five further profiles gave the child just enough additional
visits along its measured path to exceed the caller’s sample density. With
the tail edge present, Intel still selected the 322-byte caller-first layout
in all five. Clearing the annotations selected the 328-byte child-first
layout in all five. The complete comparison covers 20 combinations.

The child-density controls are modeled. The five original profiles came from
executing the packaged solver. The comparison covers function ordering when
both tail sites reach that pass. Checkpoint 590 follows them through the
earlier inliner.
[Call-graph reconstruction](../reference/decoded_function_order.py) · [Original graph builder, HFSort and writer replay](../tools/audit_intel_profiled_tail_order.py) · [Measured and modeled placement results](../evidence/intel-1.0.10072.1125/profiled-tail-order.json)

## Reconstruction 590 · Inlining the packaged distance scorer at measured tail sites

Intel’s default inliner copied the entire 11-block distance scorer at
each caller tail site with a nonzero execution count. Each copy replaced
a five-byte jump, added ten blocks to the caller and kept both of the
scorer’s returns. Intel charged all 756 observed transfers to the
copies. The separate scorer kept its code and had zero remaining entries
in all five profiles.

| Solver input in eighths | Visits at caller +0x82 | Visits at caller +0xb1 | First site copied | Caller blocks after inlining | Caller size estimate |
| ---: | ---: | ---: | --- | ---: | ---: |
| 0 | 0 | 18 | +0xb1 | 17 | 323 bytes |
| 1 | 129 | 55 | +0x82 | 27 | 464 bytes |
| 4 | 178 | 52 | +0x82 | 27 | 464 bytes |
| 7 | 144 | 175 | +0xb1 | 27 | 464 bytes |
| 8 | 0 | 5 | +0xb1 | 17 | 323 bytes |

The reconstruction now recognizes tagged direct tail jumps in the inliner
and preserves the callee returns when copying at those sites. All ten
comparisons matched Intel’s block scheduling, candidate sizes, clone order,
instructions, branch targets, edge profiles, predecessors and remaining
entry counts. Five controls cleared the tail annotation on both jumps.
Intel then left both sites in place and charged zero entries.

The size estimates come from the inliner before branch repair and hot/cold
splitting. The input consists of two admitted functions decoded from the
pinned Intel DLL. The profiles came from replaying its layout solver.
[Decoded inliner](../reference/inline_module.py) · [Multiblock copying](../reference/inline_cfg.py) · [Native and portable replay](../tools/audit_intel_packaged_tail_inlining.py) · [Per-workload results and graph hashes](../evidence/intel-1.0.10072.1125/packaged-tail-inlining.json)

## Reconstruction 591 · Hot and cold code after tail inlining

Intel’s block-order pass selected ExtTSP for all ten post-inline graphs.
Its splitter then kept a separate cold section for the caller in each of
the five profiles. The scorer’s remaining entry count was zero, so the
splitter skipped its measurements. The caller with two copies changed
layout when the second tail site became the hotter one.

| Solver input in eighths | Caller bytes before splitting | Hot bytes | Cold bytes | Cold blocks |
| --- | ---: | ---: | ---: | ---: |
| 0 and 8 | 349 | 193 | 156 | 6 |
| 1 and 4 | 508 | 323 | 185 | 9 |
| 7 | 504 | 319 | 185 | 9 |

For the two single-copy profiles, the surviving tail jump crossed from
the caller’s cold section to the separate scorer. The reconstructed
split measurement now reserves a four-byte displacement for an unresolved
external branch and records its symbol. In the split trials Intel emitted
eight other relocations between hot and cold blocks in each of those
profiles. The double-copy profiles had thirteen cross-section relocations
and no surviving transfer to the scorer.

The comparison matched all 4,436 bytes across the ten original and
proposed measurements, all 230 block ranges and the field position and
target symbol of all 59 relocations. These are the splitter’s trial
sections. The test carries the inliner output directly through the
block-order and split workers. The default misprediction and false
dependency workers occupy intervening pass sites in the full dispatcher.
[Fragment measurement](../reference/decoded_split.py) · [Native and portable section comparison](../tools/audit_intel_packaged_inline_split.py) · [Section hashes, block ranges and relocation targets](../evidence/intel-1.0.10072.1125/packaged-inline-split.json)

## Reconstruction 592 · Branch conversion and dependency breaking on the inlined graphs

Intel’s misprediction worker visited all 170 post-inline blocks across
the five profiles, including 67 conditional branches. The highest
measured block count was 704, below its default minimum of 1,000.
The worker selected zero regions. After block ordering, Intel’s
false-dependency pass built the natural-loop forests for all ten
function visits and found zero loop roots. Its dependency-rewrite worker
therefore had no loop to process. With both intervening passes included,
the splitter reproduced every byte and relocation in checkpoint 591.

Four modeled controls tested the caller’s entry branch at +0x0d. The
controls scaled the measured flow at every block and edge and assigned
mispredictions to that branch’s taken edge. With 140,800 entries, Intel
declined 9,999 misses and admitted 10,000. With 200,640 entries, it
declined 10,031 misses and admitted 10,032, exactly five percent.
Both admitted cases reached the region finder. The two paths had no
common in-function join, so the worker installed zero conversions.

The five original profiles used observed execution counts. Their input
miss counts were zero. The four threshold controls use explicitly
modeled miss counts. The comparison follows the pinned DLL from inlining
through split measurement on the same decoded objects.
[Default workers and threshold controls](../tools/audit_intel_packaged_inline_passes.py) · [Per-function decisions and trial section hashes](../evidence/intel-1.0.10072.1125/packaged-inline-passes.json)

## Reconstruction 593 · Final function order after inlining and splitting

Intel’s default function-order pass saw zero caller-to-scorer edges in all
five profiles. In three profiles the inliner had consumed both tail sites.
In the other two, the remaining site at caller +0x82 had zero visits and
lay in the cold fragment, outside the call walk. The graph still contained
the separate 146-byte scorer with zero samples. HFSort formed one cluster
containing the caller alone and the writer placed the scorer second.

| Solver input in eighths | Caller size in the HFSort graph | Writer’s physical block groups |
| --- | ---: | --- |
| 0 and 8 | 173 bytes | 11 hot caller blocks, 11 scorer blocks, 6 cold caller blocks |
| 1, 4 and 7 | 291 bytes | 18 hot caller blocks, 11 scorer blocks, 9 cold caller blocks |

The reconstructed graph, clusters, assigned indices and complete block
sequence matched the original pass and writer. The graph sizes are
instruction estimates for sampled blocks. Checkpoint 591 records the
split assembler’s separate measurements after branch relaxation. This
checkpoint establishes the physical block order that final writer
relocations must use.
[Native placement and writer replay](../tools/audit_intel_packaged_split_placement.py) · [Graph nodes, indices and emitted fragment groups](../evidence/intel-1.0.10072.1125/packaged-split-placement.json)

## Reconstruction 594 · Executing the linked hot and cold fragments

The portable writer reproduced Intel’s complete code section for all five
post-inline profiles. Three distinct sections resulted. The writer
interleaved the scorer between the caller’s hot and cold fragments,
resolved all branches and relocated references to the original scoring
options and floating-point constant. The reconstructed split writer now
handles tagged transfers between functions and original data references
inside cloned blocks.

| Solver input in eighths | Hot caller | Separate scorer | Cold caller | Linked bytes | Data fixups |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 and 8 | 193 | 146 | 156 | 495 | 10 |
| 1 and 4 | 323 | 146 | 185 | 654 | 11 |
| 7 | 323 | 146 | 185 | 654 | 11 |

The seventh-eighths profile produced a different 654-byte section. In
hot block 3 its unsigned-below branch grew from two bytes in the split
trial to six in the final linked section. This accounts for the four
extra hot bytes relative to checkpoint 591. For the two single-copy
profiles, the surviving five-byte tail jump at section offset 411
reached the scorer at offset 193.

The packaged pair and all five reconstructed layouts returned identical
double-precision bits on x86-64 hardware using the Windows x64 calling
convention. Each layout ran the 2,094 recorded inputs and 324 boundary
inputs with the default options. A second run changed all six direction
and branch weights and both distance limits. Every recorded input then
had a different expected result, and all six layouts agreed again.
The two runs made 29,016 evaluations.

The comparison supplied both numerical routines to the inliner. It covers
final branch repair, CFG cleanup, alignment, writer bytes, relocation fields
and executed results for their selected layouts. Checkpoints 595–597 trace
which of those routines Intel actually selects from the original section.
[Split writer](../reference/split_call_image.py) · [Native writer and hardware comparison](../tools/audit_intel_linked_inline_fragments.py) · [Section hashes, branch widths, relocations and hardware results](../evidence/intel-1.0.10072.1125/linked-inline-fragments.json)

## Reconstruction 595 · Which scoring functions the section scanner discovers

Intel’s default section scan nominated the scoring caller at RVA
`0x86b6f0`. Its one direct call came from `0x86d523`. Both tail jumps
to the distance scorer at `0x86b650` entered Intel’s branch-target
index, but the scorer stayed out of the function-candidate set. Both
jumps belonged to the same caller. Neither scoring routine has a PE
exception-table entry.

The scan covered 12,751 contiguous original bytes and 3,420 instructions.
At two load addresses, the reconstructed pass matched all 14 candidate
starts and all 366 distinct direct targets. The five solver profiles
contained 26,979 observed taken direct transfers in this region,
including all 2,094 calls to the caller and all 756 tails. Each profile
gave the same candidate set.

| Change to the scanned copy | Distance scorer nominated |
| --- | --- |
| Original code and any of the five measured profiles | No |
| Change one five-byte tail jump into a direct call | Yes, during the first scan |
| Redirect a jump from another function to the scorer with a profile attached | Yes, during the shared-target pass |
| Same extra jump with no profile attached | No |

Intel promotes a shared jump target when at least two distinct source
owners differ from the target’s current owner. It repeats the test after
adding candidates. A control needed two rounds to discover both new
starts. All 28 original and reconstructed scans agreed. This is the
candidate list handed to the decoder. Checkpoint 594 still establishes
the emitted result when the inliner receives both routines.
[Reconstructed scanner rules](../reference/direct_function_discovery.py) · [Original scanner replay](../tools/audit_intel_leaf_candidate_discovery.py) · [Candidate sets and measured transfers](../evidence/intel-1.0.10072.1125/leaf-candidate-discovery.json)

## Reconstruction 596 · Which candidates become decoded functions

Intel’s decoder accepted the scoring caller in all five profiles. Its
candidate window extended 192 bytes to the next function start. The
decoder registered 182 bytes in seven blocks, ending at the second
tail jump. The ten bytes of alignment padding stayed outside the
function. Both tail instructions retained their original target and
measured counts. Following those instructions added no separate entry
for the scorer.

The comparison began at the section scan and kept Intel’s original
translator frame alive through the incoming-address test, recursive
decoding and function-index insertion. An exact PE exception-table
entry supplied the upper bound where available. For the unlisted
caller Intel used the next candidate. Of 14 candidates, 11 reached
the function index in each unmodified profile.

The additional jump from checkpoint 595 gave Intel a separate
160-byte window for the scorer. The decoder registered 146 bytes in
11 blocks, preserving both returns and dropping 14 bytes of padding.
This raised the number of decoded functions to 12. The caller’s
bytes, block boundaries and Counts were identical in both cases.

At two load addresses the reconstruction matched 290 candidate-window
decisions and 230 function insertions. For both scoring functions it
also matched every decoded instruction boundary, direct target and
initial block Count. These Counts precede expansion of the profile’s
fallthrough ranges.
[Candidate-window reconstruction](../reference/direct_function_discovery.py) · [Original scanner and decoder](../tools/audit_intel_leaf_decode_windows.py) · [Admitted functions, extents and Counts](../evidence/intel-1.0.10072.1125/leaf-decode-windows.json)

## Reconstruction 597 · Which scoring functions survive the default frequency filter

With the original section bytes, Intel kept the caller in all five solver
profiles. Its distance scorer had no separate function entry when the
frequency filter ran. Redirecting a jump from a second function to the
scorer gave the filter both routines to consider. It kept the scorer in
three profiles. Intel tests whether the largest block count in the function
strictly exceeds the default of 20. In these two routines that count
equalled the independently measured number of entries.

| Solver input in eighths | Caller entries | Distance scorer entries | Scorer kept with the extra jump |
| ---: | ---: | ---: | --- |
| 0 | 184 | 18 | No |
| 1 | 539 | 184 | Yes |
| 4 | 639 | 230 | Yes |
| 7 | 704 | 319 | Yes |
| 8 | 28 | 5 | No |

The five executions yielded 5,423 fallthrough intervals between successive
taken transfers in the scoring pair. With only taken branches attached,
the caller’s internal edges lacked 3,127 traversals across the five
profiles. Adding the measured intervals recovered all 3,127. With both
functions decoded, the same intervals also recovered 3,024 traversals in
the scorer. Every internal edge count and every block count in the decoded
scoring routines then matched independent instruction-level observations.

Across 40 replays at two load addresses, the reconstruction matched every
range write, successor count, block maximum and retained function in the
scanned section. Only the scoring pair had fallthrough intervals recorded.
The naturally retained functions, including the wrapper that calls the
scoring caller, form the input for the next default-pass comparison.
[Range expansion and block counts](../reference/decoded_profile_counts.py) · [Original decoder and filter replay](../tools/audit_intel_leaf_profile_filter.py) · [Measured intervals and retained functions](../evidence/intel-1.0.10072.1125/leaf-profile-filter.json)

## Reconstruction 598 · Direct calls into the scoring chain across the complete DLL

The only direct transfers into the distance scorer anywhere in the packaged
DLL are the two tail jumps from its caller. The caller itself has one direct
call site, in the solver wrapper at RVA `0x86d460`. No external direct
transfer entered the interior of either scoring routine.

The byte search covered all 24,450,799 bytes in the DLL’s three executable
sections. It found 28 possible encodings targeting either scoring body or
the wrapper entry. Intel’s decoder identified 17 as instructions and placed
the other 11 inside different instructions. Nine of the 17 were branches
within their own scoring routine. Intel’s section scanner agreed on every
instruction start in the 14,939-byte span containing all 28 candidates.
Across the five profiles and two load addresses it nominated the caller and
wrapper each time and gave the distance scorer no separate entry.

Five distinct functions contain direct calls to the wrapper. Three of
those sites lie beyond the region used in checkpoint 597. They account
for 378 of the 432 wrapper entries across the five original solver
executions. Instruction tracing matched every entry to its call site.

| Solver input in eighths | Wrapper entries | Calls made to the scoring caller | Tail jumps to the scorer |
| ---: | ---: | ---: | ---: |
| 0 | 59 | 184 | 18 |
| 1 | 111 | 539 | 184 |
| 4 | 117 | 639 | 230 |
| 7 | 128 | 704 | 319 |
| 8 | 17 | 28 | 5 |

The eight-eighths case explains how the wrapper survived the earlier
frequency check. Seventeen invocations executed its inner call instruction
28 times, above the default threshold of 20.

In separate controls the original decoder preserved the signed displacement
of `LOOPNE`, `LOOPE` and `LOOP` as an immediate. Intel’s scanner omitted
their destinations from its branch-target index and recorded the
destination of `JRCXZ` and its address-size-prefixed form `JECXZ`.
Both load addresses gave the same results.
[Whole-section opcode search](../reference/amd64_direct_references.py) · [Native scanner and instruction tracing](../tools/audit_intel_image_scoring_references.py) · [Decoded candidates, owners and counts](../evidence/intel-1.0.10072.1125/image-scoring-references.json)

## Reconstruction 599 · How Intel counts the solver wrapper’s loop

Intel decoded the 255-byte wrapper into 18 blocks and 27 internal edges.
With all five call sites and the measured fallthrough intervals, every
block count and all 10,322 internal edge traversals matched independent
instruction tracing across the five workloads. The ordinary call to the
scoring routine at wrapper offset `+0xc3` retained its measured count.

| Solver input in eighths | Wrapper entries | Executions of the call | Highest block count | Offset of hottest block |
| ---: | ---: | ---: | ---: | --- |
| 0 | 59 | 184 | 197 | `+0x20` |
| 1 | 111 | 539 | 539 | `+0xa0` |
| 4 | 117 | 639 | 639 | `+0xa0` |
| 7 | 128 | 704 | 704 | `+0xa0` |
| 8 | 17 | 28 | 34 | `+0x86` and `+0xd5` |

Removing the three call records from outside the earlier scan reduced the
initial entry counts to 13, 13, 13, 11 and 4. Intel recovered the full
counts in every case by expanding intervals inside the wrapper. Removing
the intervals as well left all five entry counts at their reduced values.
With the call records present and the intervals absent, entry counts
remained accurate, while the internal edges lacked 6,512 traversals.

All 40 runs at two load addresses carried the original function index
through exception-boundary reconciliation, the default exclusion pass and
the check for branch targets inside a possible entry thunk. Each workload
kept both the wrapper and its scoring caller through those stages. The
separate distance scorer was absent throughout. The input contained
measured intervals for these three routines and observed direct transfers
from the 14,939-byte section span in checkpoint 598.
[Native wrapper replay](../tools/audit_intel_wrapper_profile.py) · [Counts before and after range expansion](../evidence/intel-1.0.10072.1125/wrapper-profile.json)

## Reconstruction 600 · Why the default inliner keeps the wrapper’s call

Intel retained the ordinary call at RVA `0x86d523` in all five measured
profiles. Its 182-byte callee reads `[rsp+0x28]` in three places, at RVAs
`0x86b6ff`, `0x86b745` and `0x86b777`. Any one of the three reads
was sufficient for Intel to restrict this callee to tail-call sites.
The restriction held from 28 to 704 executions of the ordinary call.

Each control changed a subset of the three reads to `[r8+0x28]`. All
eight versions had the same instruction lengths, control flow and profile
inputs. Intel kept the call in all 35 comparisons with a stack read
remaining. With all three reads changed, it inlined the callee in all
five profiles and charged 184, 539, 639, 704 and 28 calls respectively.
The substitutions tested the compiler decision using counts measured on
the original DLL.

Before inlining, Intel removed padding and forwarded four empty blocks
in the wrapper, leaving 14. In the five positive controls it expanded
the wrapper to 21 blocks. The two external tail jumps in the copied body
became ordinary calls to the distance scorer. Both returned to the
wrapper’s continuation. Its candidate size estimate grew from 240 to
415 bytes. The inliner reported 177 bytes of growth at the call site,
and its refreshed estimate also accounted for two discarded returns.

The reconstruction previously skipped multiblock callees containing a
tail transfer. It now copies these bodies and applies the recovered
conversions to the nested transfers. Across all 40 comparisons it
matched Intel’s instructions, symbols, ordered incoming and outgoing
edges, profile counts, clone decisions and all 880 queue removals.
The replay supplied the two functions retained in checkpoint 599 and
kept the distance scorer external. Scheduling with the other retained
functions remains open.
[Native inliner comparison](../tools/audit_intel_wrapper_inlining.py) · [All eight controls and five measured profiles](../evidence/intel-1.0.10072.1125/wrapper-inlining.json) · [Recovered clone behavior](../reference/inline_cfg.py)

## Reconstruction 601 · Inlining across the retained solver region

The larger call graph left the wrapper’s decision intact. Across the five
profiles, Intel retained nine distinct functions in the 14,939-byte region.
Together their bodies contain 1,997 instructions in 7,813 bytes.
Intel’s inliner marked every original body as tail-call-only. All 12
distinct call sites between retained functions used ordinary calls, so
the default pass kept every one.

| Solver input in eighths | Functions retained | Call sites between them | Clones in the original | Executions charged in the stack-read control |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 7 | 6 | 0 | 184 |
| 1 | 9 | 12 | 0 | 539 |
| 4 | 9 | 12 | 0 | 639 |
| 7 | 9 | 12 | 0 | 704 |
| 8 | 4 | 1 | 0 | 28 |

Changing the same three reads as in checkpoint 600 produced exactly one
clone in each module, at the wrapper’s call to the scoring function.
The reconstruction matched Intel’s candidate estimates before and after
inlining, function visitation order, clone locations and charges, and
3,138 block visits across the originals and controls.

The two original decoders expose different views of six cold bytes.
The profile decoder leaves gaps at six interior `INT3` instructions.
When BOLT partitions the original bytes, it gives each of those traps
its own block and omits the fallthrough edge out of it. The preceding
call blocks have zero counts in every applicable profile. The replay
assigns zero to the six extra blocks and to their incoming edges. The
largest module has 356 profile blocks and 362 BOLT blocks before cleanup.

This comparison includes every function retained from the scanned region
using checkpoint 599’s input. It preserves external call targets as
symbols and uses BOLT’s observed edge insertion order when populating
the inliner. Default block placement and emission for these complete
sets remain open.
[Whole-region inliner replay](../tools/audit_intel_retained_module_inlining.py) · [Candidate tables, call sites, profiles and output graph hashes](../evidence/intel-1.0.10072.1125/retained-module-inlining.json)

## Reconstruction 602 · Default block placement on the complete retained region

Intel reordered blocks in 37 of the 38 function visits across the five
profiles from checkpoint 601. The reconstruction matched every block in
all 38 installed orders. The wrapper at RVA `0x86d460` illustrates the
effect of the profile. At seven eighths it kept its original 14-block
order. At each of the other four settings it moved eight blocks.

| Solver input in eighths | Functions reordered / retained | Blocks moved to a different position | Weighted adjacent edges before | Weighted adjacent edges after |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 7 / 7 | 305 | 938 | 3,228 |
| 1 | 9 / 9 | 319 | 2,105 | 6,242 |
| 4 | 9 / 9 | 318 | 2,346 | 6,556 |
| 7 | 8 / 9 | 311 | 2,501 | 6,409 |
| 8 | 4 / 4 | 162 | 220 | 660 |

The last two columns sum the measured traversals on edges whose
destination immediately follows their source in physical order.
Across these inputs the total rose from 8,110 to 23,095, with 1,415 of
1,549 block positions changed. Intel used PreciseTSP for all 11 visits
with at most ten blocks and ExtTSP for the other 27. The largest
function, at RVA `0x86c0e0`, moved 134 to 137 of its 138 blocks.

The replay starts with the measured transfers and intervals, decodes
the retained functions from the original PE, and repeats cleanup and
inlining. Before placement, Intel’s misprediction worker visited all
1,549 blocks, including 868 ending in conditional branches. The supplied
profiles had zero mispredictions and function maximum block counts of
24 to 704. The worker selected zero regions and left all block graphs
intact. For each ExtTSP invocation the replay also checked the block
sizes, execution counts, edge weights and selected layout against the
portable implementation. On the 138-block function, the replay checked
both operands and the result of all 49 calls to Intel’s chain comparator.
It places the chain beginning with the entry block first, then sorts by
descending execution count per byte. The identifier broke 19 ties between
chains with equal priority and density.
[Original pass replay](../tools/audit_intel_retained_block_placement.py) · [All 38 original orders and edge counts](../evidence/intel-1.0.10072.1125/retained-block-placement.json) · [Reconstructed block placement](../reference/decoded_block_layout.py)

## Reconstruction 603 · When a retained loop reaches dependency analysis

Intel’s false-dependency pass found 74 outer loops and visited 133 loops
in total across the five reordered modules from checkpoint 602. The
deepest nest had three levels. The reconstruction matched each loop’s
ordered member blocks, children, backedge count, entries and exits.
The highest backedge count in the measured profiles was 499. All five
modules completed the pass with their instructions and layouts intact.

To find where Intel starts looking for a rewrite, the replay multiplied
every function, block and edge count by the same integer after placement.
It kept the original instructions, edges and physical order. For each
profile it ran the largest repetition count below the default 10,000
backedges and the next whole repetition. The table follows the first
loop to reach the threshold in each profile.

| Solver input in eighths | Repetitions below / above threshold | Backedges below / above threshold | Intel’s decision on the higher count |
| ---: | ---: | ---: | --- |
| 0 | 72 / 73 | 9,936 / 10,074 | Scanned six instructions in the wrapper and entered graph construction |
| 1 | 26 / 27 | 9,880 / 10,260 | Scanned ten instructions and rejected the wrapper’s call |
| 4 | 21 / 22 | 9,828 / 10,296 | Scanned ten instructions and rejected the wrapper’s call |
| 7 | 20 / 21 | 9,980 / 10,479 | Scanned ten instructions and rejected the wrapper’s call |
| 8 | 344 / 345 | 9,976 / 10,005 | Scanned twelve instructions in the function at RVA `0x86b8e0` and entered graph construction |

In all five lower controls Intel skipped the instruction scan. At the
three middle settings the ordinary call at `0x86d523` resolved to the
scoring function at `0x86b6f0`. Its tagged tail exit at `0x86b772`
caused Intel to reject the callee, ending the loop scan before graph
construction. Intel considered children before their parent and allowed
a parent through the profile gate only when every direct child header
had zero executions. The two admitted replays end at graph construction.
[Original dispatcher and call checks](../tools/audit_intel_retained_dependency_loops.py) · [Five measured profiles and ten repetition controls](../evidence/intel-1.0.10072.1125/retained-dependency-loops.json) · [Reconstructed loop selection](../reference/decoded_dependency_loops.py)

## Reconstruction 604 · Cold splitting and emitted bytes across the retained region

Intel split 32 of 38 function visits across the five original profiles.
After block placement and dependency-loop analysis, its default splitter
moved 645 of 1,549 blocks into cold sections. The reconstruction matched
the decision and final fragment of every block.

| Solver input in eighths | Functions split / retained | Blocks placed in cold sections | Hot bytes before | Hot bytes after | Cold bytes after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 7 / 7 | 150 | 7,870 | 5,076 | 2,817 |
| 1 | 7 / 9 | 140 | 8,367 | 5,757 | 2,624 |
| 4 | 7 / 9 | 138 | 8,355 | 5,784 | 2,588 |
| 7 | 7 / 9 | 133 | 8,377 | 6,014 | 2,396 |
| 8 | 4 / 4 | 84 | 4,283 | 2,735 | 1,569 |

Across these layouts, splitting reduced the hot sections by 11,886
bytes, from 37,252 to 25,366. The cold sections contained 11,994 bytes.
The combined size grew by 108 bytes after branch repair and relaxation.
At one, four and seven eighths the scoring function at `0x86b6f0` kept
all 182 bytes together. At zero and eight eighths it split into 113 hot
and 77 cold bytes. The division is a consequence of the measured profile
and physical block order with the same original function bytes.

Intel measured all 38 initial layouts and 32 split alternatives. The
reconstruction reproduced every byte in the 102 trial sections, all
3,059 block ranges and the section, offset and target of all 1,730
relocations for direct calls and branches. The trial inputs preserved
the source displacements for 26 RIP-relative data operands in four of
the nine functions. Those operands reference 18 distinct addresses in
the original PE. Binding them at their final locations is a separate
part of the module writer comparison.
[Original cold-split replay](../tools/audit_intel_retained_cold_split.py) · [Trial section hashes, block ranges and relocation targets](../evidence/intel-1.0.10072.1125/retained-cold-split.json) · [Reconstructed split decision](../reference/decoded_split.py)

## Reconstruction 605 · Function order after the retained modules split

Intel’s HFSort placed the wrapper at `0x86d460` immediately before its
scoring callee at `0x86b6f0` in all five profiles. On the first four
inputs, these two functions followed `0x86d080` and `0x86d560` in the
same cluster. On the last input only four functions survived admission.
The wrapper and callee formed the leading cluster by themselves.

| Solver input in eighths | Retained functions | Call sites between functions | Sites in cold fragments | Edges between function pairs | HFSort clusters |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 7 | 6 | 0 | 6 | 2 |
| 1 | 9 | 12 | 1 | 10 | 2 |
| 4 | 9 | 12 | 1 | 10 | 2 |
| 7 | 9 | 12 | 0 | 10 | 2 |
| 8 | 4 | 1 | 0 | 1 | 3 |

The reconstruction matched the original graph’s node sizes and counts,
edge weights, probabilities and weighted call offsets. Only the primary
fragment contributed calls. At one and four eighths the zero-count call
at `0x86da85` was in a cold fragment. At seven eighths it contributed
48 executions to the same edge as two other call sites. Intel assigned
that edge a weight of 110.

The comparison follows the original splits through HFSort, index
assignment and the writer’s enumeration of blocks. The reconstructed
order matched all 1,549 block positions in the 70 emitted fragment
groups. Intel emitted each function’s primary fragment in function
order, then revisited that order for the cold fragments. The listed
positions precede final alignment, branch shortening and address binding.
[Function ordering and writer replay](../tools/audit_intel_retained_function_order.py) · [Call sites, graph weights, clusters and physical block orders](../evidence/intel-1.0.10072.1125/retained-function-order.json)

## Reconstruction 606 · Preserving original data addresses when instructions move

Intel’s disassembler identified 26 RIP-relative data references among the
1,997 instructions in the nine retained functions. They reached 18 distinct
addresses. Twenty instructions referenced writable data and six referenced
read-only data. The reconstruction agreed on every reference and on the
remaining 1,971 instructions.

The writer previously rejected one aligned SIMD load (`MOVDQA`) and two
double-precision comparisons (`COMISD`). It now locates the displacement
in the decoded memory operand and computes the distance from that field
to the end of the emitted instruction. Intel’s resolver produced the same
effective address in all 104 retained-site trials, using two PE load bases
and two supplied symbol layouts. One layout placed a symbol at the target.
The other used the PE section’s starting symbol and an offset.

| Packaged instruction | Source RVA | Displacement starts at byte | Bytes from field to next instruction |
| --- | ---: | ---: | ---: |
| Aligned SIMD load | `0x86d0e0` | 5 | 4 |
| Double-precision comparison | `0x86d1ea` | 4 | 4 |
| Byte test with trailing constant | `0x1478` | 2 | 5 |
| 64-bit store with trailing constant | `0x8505` | 3 | 8 |

The test and store come from two other functions in the same DLL. Four
constructed vector instructions also exercise additional encoding forms.
For all 32 instructions Intel’s encoder and fixup backend produced the
same relocated bytes as the reconstruction at two placements. Every data
target remained reachable at its original address and each trailing
constant retained its value. The two placements isolate the instruction
writer. Final linked bytes for the five complete retained modules remain
open.
[Original disassembler, resolver and encoder replay](../tools/audit_intel_retained_data_references.py) · [Instruction bytes, native fixup kinds and targets](../evidence/intel-1.0.10072.1125/retained-data-references.json) · [Reconstructed displacement handling](../reference/rip_relative.py)

## Reconstruction 607 · Final branch repair and hot-block alignment

Intel requested 16-byte alignment for 194 block positions across the
five retained profiles. Those positions correspond to 47 distinct source
blocks in two functions, `0x86c0e0` and `0x86d080`. All 194 were in
primary fragments. The reconstruction matched each requested boundary
and padding limit, and the existing fields on every other block.

| Solver input in eighths | Functions | Blocks | Conditional branches inverted since block placement | Instructions checked for TPAUSE | Alignment requests |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 7 | 332 | 80 | 1,916 | 46 |
| 1 | 9 | 347 | 90 | 2,044 | 45 |
| 4 | 9 | 347 | 91 | 2,045 | 45 |
| 7 | 9 | 347 | 92 | 2,049 | 45 |
| 8 | 4 | 176 | 36 | 1,090 | 13 |

The alignment decision uses the block’s execution count and the edge
from its immediate predecessor in physical order. At the defaults, a
candidate must exceed ten times the function entry count, with an entry
count of one used for zero. If the predecessor contains instructions and
supplies a counted edge to the candidate, the candidate must also have
at least ten times that edge’s count. At zero eighths, the five-byte
block at `0x86d17e` had 182 executions against one function entry.
Intel requested a 16-byte boundary with a five-byte padding limit.
Padding limits across all selected blocks ranged from three to 15 bytes.
The final section writer decides how much padding to emit.

Compared with the instruction lists entering the splitter, 919 blocks
had changed branch sequences and 389 conditionals had inverted. By the
time Intel called final branch repair, the split stage had already made
those changes. Final repair made zero further instruction changes, CFG
normalization removed zero blocks, and the wait worker checked 9,144
instructions with zero TPAUSE replacements. All five modules retained
the fragment order recorded at checkpoint 605.
[Native pass replay](../tools/audit_intel_retained_final_layout.py) · [Per-function graphs and alignment decisions](../evidence/intel-1.0.10072.1125/retained-final-layout.json) · [Reconstructed block alignment](../reference/decoded_block_layout.py)

## Reconstruction 608 · Complete linked code sections for the retained modules

The reconstruction matched every byte Intel emitted for the five
retained modules at two code placements, RVAs `0x700000` and
`0x3000000`. The five sections total 38,430 bytes at each placement.
The replay starts with Intel’s post-alignment machine instructions and
follows its x86 encoder, layout iterations, padding, and fixup writer.
The portable path independently builds the sections from the decoded
functions and their measured profiles.

| Solver input in eighths | Linked bytes | Padding bytes | Local fixups | Fixups into original image | Layout iterations |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 8,140 | 297 | 296 | 112 | 3 |
| 1 | 8,635 | 291 | 319 | 112 | 2 |
| 4 | 8,631 | 296 | 320 | 112 | 2 |
| 7 | 8,659 | 302 | 324 | 112 | 2 |
| 8 | 4,365 | 81 | 141 | 69 | 2 |

Of the 194 alignment requests, 164 positions acquired padding, 11
already lay on their requested boundary, and 19 kept an unaligned
position without adding padding. In total the writer inserted 1,267
bytes and made 867 branch-width changes per set of five layouts. The
two placements gave the same block positions and branch widths.

At each placement disassembly verified 1,357 local branches, 43 local
calls, 399 calls and ten jumps to original code, and 108 references to
original data. All 1,917 fixup fields and their effective destinations
matched. The receipt contains a hash for each fully relocated section,
plus every block position, padding count and local or original fixup.
This comparison covers the linked code section. Windows unwind records
and the enclosing PE require their own comparison.
[Original encoder and module writer replay](../tools/audit_intel_retained_linked_sections.py) · [Final section hashes, block positions and fixups](../evidence/intel-1.0.10072.1125/retained-linked-sections.json)

## Reconstruction 609 · Executing the five linked layouts across workloads

All five linked code sections executed through Intel’s ExtTSP solver in
the x86-64 emulator. Each layout ran on all five profile inputs and
eleven independent boundary inputs, at both checkpoint 608 placements.
All 160 runs returned the original block order and made the same chain
merges as the packaged DLL. In 150 runs the input differed from the one
used to produce that layout.

| Layout profile in eighths | Retained blocks exercised / present | Retained-block visits on five profile inputs | Visits on eleven boundary inputs |
| ---: | ---: | ---: | ---: |
| 0 | 260 / 332 | 59,778 | 5,805 |
| 1 | 274 / 347 | 61,512 | 6,020 |
| 4 | 274 / 347 | 61,512 | 6,020 |
| 7 | 274 / 347 | 61,512 | 6,020 |
| 8 | 116 / 176 | 23,164 | 3,113 |

The counts in the table are for one placement. The other placement
produced the same traces. Across both, all 588,912 retained-block
visits matched in order. The 940 chain merges also matched on the
participating chains and their node order. With the chain split
threshold set to three, the boundary graph returned `0, 2, 1, 3`.
With the threshold set to two, it returned `0, 2, 3, 1`. A gain equal
to Intel’s epsilon triggered zero scored merges, and the next larger
representable value triggered one.

The execution comparison directs callers to the translated primary
entries inside the CPU model. It observes the original address ranges
to verify that execution stays in the translated bodies for the
retained functions. The original driver and external helpers run in
the same model for both sides. These runs exercise normal control
flow. Windows exception dispatch and stack unwinding on the five
linked layouts remain open.
[Execution replay](../tools/audit_intel_retained_execution.py) · [Inputs, merge sequences, visited blocks and trace hashes](../evidence/intel-1.0.10072.1125/retained-execution.json)

## Reconstruction 610 · Which source unwind records reach Intel’s writer

Intel’s exception reader traversed all 91,464 runtime-function entries
for each of the five retained solver modules at two source load addresses.
Across the nine distinct functions it indexed seven ordinary unwind
objects and one stack-cookie (GS) object. The numerical leaf at RVA
`0x86b6f0` has no source row and received no metadata entry. The numbers
of indexed functions for profiles 0, 1, 4, 7 and 8 were 6, 8, 8, 8 and 3.

Four functions have 12 secondary source ranges. Eight of those ranges
carry register saves of their own, totaling 22 general-purpose and 14
XMM save operations. At RVA `0x86d714` the record adds saves for R14 and
R15 and chains back to the range at `0x86d5e6`, which in turn chains to
the primary entry at `0x86d560`. Intel collected all five secondary
ranges of that function during its scan. It then indexed the lifted
object under the primary start and released the temporary vector of
secondary records. The indexed object points to the primary unwind header.

The original reader tried FH3 and C structured exception handling on
that primary record. FH3 rejected its magic number and the C reader
rejected its first scope address. The GS reader accepted it, identified
the handler at RVA `0x44fb68`, and copied three 32-bit words beginning
with the cookie offset `0xc8`. The last two words also occupy the first
eight bytes of the physically adjacent chained record.

The replay supplies the retained function starts and models the C++
runtime transfer to Intel’s catch continuation when a reader rejects a
candidate. The DLL performs the validation, object construction,
address indexing and release of the temporary records. Writer output
and stack restoration on these five layouts are separate measurements.
[Native intake replay](../tools/audit_intel_retained_unwind_intake.py) · [Source operations, reader decisions and indexed functions](../evidence/intel-1.0.10072.1125/retained-unwind-intake.json)

## Reconstruction 611 · Windows unwind output for the five linked layouts

Intel’s writer consumed the actual objects indexed in checkpoint 610.
At each of the two code placements it emitted 33 hot runtime-function
records and 30 cold records across the five modules. The reconstruction
matched all 1,532 bytes of metadata, six alignment bytes, 193 reference
positions and all per-function bounds at each placement.

For each hot range the writer copied the primary unwind header and its
operations. For each cold range it emitted a version-one chained record
with zero operations and embedded the output hot runtime-function
triple immediately after it. The 36 additional register saves in the
four functions’ secondary source ranges are absent from these output
operations. The leaf produced no entry.

The comparison also varied the supplied GS handler symbol. Binding it
to the source handler at RVA `0x44fb68` triggered Intel’s diagnostic
that the symbol precedes the output section. The writer continued, and
rebasing its 32-bit field recovered the source handler RVA at both
placements. A supplied address above the section produced that address
with zero diagnostics. These two bindings exercise the writer’s response
to a resolved symbol. Checkpoints 613 and 614 identify the symbol Intel
creates on first use and verify the RVA the writer emits for it.
[Fragment writer](../reference/windows_unwind.py) · [Original writer and append loop](../tools/audit_intel_retained_unwind_emission.py) · [Emitted bytes, references and runtime-function rows](../evidence/intel-1.0.10072.1125/retained-unwind-emission.json)

## Reconstruction 612 · Restoring the caller after a deferred register save

Wine’s AMD64 unwinder restored the caller’s full checked state at all
15 sampled source stops in the solver function at RVA `0x86d460`.
Across the five translated layouts, two placements and five solver
inputs, 50 of 150 stops restored the full state. At the other 100
the unwinder returned the callee’s current RDI. The return address,
stack pointer, seven other nonvolatile general registers and ten
nonvolatile XMM registers agreed with the recorded caller in all 150.

The source saves RDI at `0x86d4e1` into `[rsp + 0x40]` and reuses it
inside the loop. Its secondary unwind record describes that save.
Checkpoint 611’s hot record for the translated function contains the
primary operations alone. Before the save, all 50 translated stops
matched. At the loop body and immediately before the register restore,
each sampled with a changed RDI, all 100 differed. On the half-taken
profile and input, the caller held `0x4201b00` and the loop held
`0x4202ca8`. The emitted metadata returned `0x4202ca8`.

For a control, the same captured states were unwound with the source
RDI save chained to the emitted hot record over the sampled interval.
All 150 controls recovered the caller. The CPU replay redirected the
chosen solver function and recorded its actual register and stack bytes
at all three stops. Wine 10 performed function lookup and virtual
unwinding. This result covers those instructions and these emitted
tables. Windows exception delivery and the other secondary save ranges
remain open.
[Machine-state capture and Wine replay](../tools/audit_intel_retained_stack_unwind.py) · [Captured frames](../evidence/intel-1.0.10072.1125/retained-stack-unwind.json) · [Lookup, unwind and control results](../evidence/intel-1.0.10072.1125/wine-retained-stack-unwind.json)

## Reconstruction 613 · How the writer prepares a GS handler on first use

Four retained solver profiles include the function at RVA `0x86d560`.
Its GS handler, RVA `0x44fb68`, is outside each profile’s retained
function set. With exception handling enabled and the handler cache
empty, Intel’s post-pass writer bound its unwind record to a new local
label, `ET`.
The generated block contains one `JMP64m` instruction that reads a
pointer relative to RIP. Its operand refers to a second label, `ETDATA`.
Intel also appended a kind-3 record to the same function. The original
data-lowering pass turned that live record into an eight-byte data block
labeled `ETDATA`. Its operand refers to `EHSymbol`, whose value Intel
set to the source image base plus `0x44fb68`.

The original writer called the preparation method from RVA `0x1512ce`.
It added the jump to both of its output lists and recorded its ordinal.
Lowering added the data block to both lists after the jump. A second
walk recovered the same `ET` from the cache after the test cleared the
consumer’s binding. It added no blocks or data records. In a separate
control, registering the original handler as a compiler function before
the first lookup suppressed creation of both auxiliary blocks.

The comparison covered five retained sets, two source bases and both
values of the static-translation setting. The 16 runs containing the GS
function produced this pair. The other four runs made no preparation
call. Disabling exception handling skipped the function walk in all
20 runs. The harness supplied temporary label storage, heap services
and zero or three preceding block slots. On first use, the symbol
consumed by checkpoint 611’s unwind writer is the local jump label.
Checkpoint 614 follows that label through physical placement.
[Original preparation and lowering](../tools/audit_intel_retained_handler_preparation.py) · [Per-profile calls, symbols and output ordinals](../evidence/intel-1.0.10072.1125/retained-handler-preparation.json)

## Reconstruction 614 · Where the GS jump lands and how static output rewrites it

The final static unwind record points to the local jump. On the
half-taken profile, its RVA is `0x7021b7` at the near placement and
`0x30021b7` at the farther placement. In both cases Intel’s static
relocator rewrote the six-byte indirect jump into a five-byte direct
jump followed by a NOP. The runtime relocator kept the indirect jump
and wrote the original handler’s absolute address into its eight-byte
pointer slot. A one-instruction CPU replay of each form reached the
packaged handler at RVA `0x44fb68` in all 16 comparisons.

| Profile in eighths | Ordinary code bytes | Local jump offset | Pointer offset | Padding after jump |
| --- | ---: | ---: | ---: | ---: |
| 0 | 8,140 | 8,140 | 8,152 | 6 |
| 1 | 8,635 | 8,635 | 8,648 | 7 |
| 4 | 8,631 | 8,631 | 8,640 | 3 |
| 7 | 8,659 | 8,659 | 8,672 | 7 |
| 8 | 4,365 | — | — | — |

Intel’s block writer kept the final cold range of source function
`0x86c0e0` open across this jump and its padding. It closed that range
at the aligned pointer slot. The four cold ranges consequently grew by
12, 13, 9 and 13 bytes, respectively. The slot itself starts the data
region. Checkpoint 611 measured the cold extent with an already-resolved
handler symbol. These are the extents when Intel prepares that symbol
on first use.

The replay freshly linked the ordinary code for all five profiles at
both placements, then resumed the original append loop with those bytes
and the active cold range. Intel’s encoder, reference classifier, block
writer, fixup resolver and unwind writer used the same live labels. The
portable reconstruction matched the generated bytes and both relocation
rows. Intel’s final static relocation walk checked 435 unwind RVAs per
placement across the four profiles containing the handler. The CPU
comparison ends on arrival at the handler. Windows exception dispatch
through the completed image remains open.
[Portable handler layout](../reference/windows_unwind.py) · [Original writer and relocation replay](../tools/audit_intel_retained_handler_layout.py) · [Per-profile bounds, bytes and CPU destinations](../evidence/intel-1.0.10072.1125/retained-handler-layout.json)

## Reconstruction 615 · Unwinding at the local GS jump and at its destination

Wine’s AMD64 unwinder recovered the dispatch caller in all 32 observations
at Intel’s original handler entry. Moving the observation back one
instruction to Intel’s generated jump changed every result. At that PC,
the lookup selected the last cold fragment of solver function
`0x86c0e0`. Its chained hot record described a solver stack frame while
the actual return address on the stack belonged to Wine’s dispatch wrapper.

| Where Wine sampled the same caller | Static placement | Runtime placement |
| --- | ---: | ---: |
| At the local jump, incorrect caller restored | 16 of 16 | 16 of 16 |
| After the jump, exact caller restored | 16 of 16 | 16 of 16 |

The test executed the real search and unwind wrapper calls on all four
handler-bearing layouts at both addresses. It compared RIP, RSP, the eight
preserved integer registers and XMM6–XMM15 against their values at each
call. At the local jump the restored stack pointer was 264 bytes too high,
the return address differed and all eight integer registers differed. All
ten vector registers agreed. A single CPU instruction then reached
`0x44fb68` with the original stack and registers intact. At that entry
Wine found the packaged handler’s own row and restored all 20 values.

For static output Wine searched an in-memory PE exception directory.
For runtime output Wine registered Intel’s section-relative rows through
`RtlAddFunctionTable` using heap storage supplied by the fixture.
The aligned pointer slot lay outside the last cold row in
all 16 images. The 48 queries at padding instructions are recorded
separately because the jump does not execute them. These measurements
use Wine 10. Microsoft Windows exception delivery remains unverified.
[Original images and Wine replay](../tools/check_retained_handler_unwind.py) · [Caller states, table rows and counts](../evidence/intel-1.0.10072.1125/wine-retained-handler-unwind.json)

## Reconstruction 616 · Running the original GS handler on live solver frames

Intel’s stack-cookie handler completed its normal validation and
returned `ExceptionContinueSearch` in all 510 calls. The source solver
accounted for 30 calls. Its translated hot and cold code accounted for
480, evenly divided between static and runtime relocation.

The solver produced 15 distinct frames across five workloads and three
instruction positions. Every translated layout reproduced the source
stack bytes, live nonvolatile registers and recorded caller at those
positions. Wine looked up each PC and returned the establisher frame,
handler and language data for each of the two dispatch phases. Its
search and unwind wrappers then executed Intel’s handler, the packaged
cookie check and their normal returns. The replay supplied the exception
record and dispatcher fields and left the captured solver frames intact.

| Source instruction position | Original caller restored | Translated caller restored |
| --- | ---: | ---: |
| `0x86d5de`, hot body before the deferred saves | 10 of 10 | 160 of 160 |
| `0x86d632`, cold code after the saves | 10 of 10 | 160 of 160 |
| `0x86d840`, cold code with changed registers | 10 of 10 | 0 of 160 |

At the third position the translated unwind records recovered the correct
stack and return address but left R12–R15 and XMM6–XMM9 different from the
recorded caller. The source child unwind record restored all eight. This
also explains how a handler can validate the interrupted frame while the
unwinder returns different register values to its caller. These counts
cover Wine 10’s user-mode machinery with constructed dispatcher inputs.
Exception delivery on Microsoft Windows remains open.
[Solver-frame capture and handler execution](../tools/check_retained_gs_dispatch.py) · [Per-workload frames, return values and register comparisons](../evidence/intel-1.0.10072.1125/wine-retained-gs-dispatch.json)

## Reconstruction 617 · Branches executed after profile-guided layout

On its own training workload, the eight-eighths layout cut the number
of taken branches in the retained functions from 556 to 300. The other
four layouts increased taken branches on their own workloads by 23–33%.
The same pattern held when each layout ran all five workloads. Only the
eight-eighths layout reduced the count, in all five comparisons.

| Training and execution input in eighths | Source taken branches | Translated taken branches | Change | Change in executed instructions |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 2,918 | 3,892 | +974 | +1,304 |
| 1 | 5,889 | 7,230 | +1,341 | +1,736 |
| 4 | 6,182 | 7,593 | +1,411 | +1,724 |
| 7 | 6,309 | 7,842 | +1,533 | +1,219 |
| 8 | 556 | 300 | −256 | +101 |

The count includes taken conditional branches and executed jumps.
Calls and returns were counted separately and agreed in every paired
run. For example, on the half-taken training input the translated
layout executed 1,226 extra direct jumps and took 185 additional
conditional branches. The eight-eighths layout executed 15 fewer
direct jumps and took 241 fewer conditional branches on its own input.
Each comparison covers the functions retained by that training profile.

The replay observed the next instruction after every branch in the
emulated solver. Both placements agreed on all 25 workload comparisons
and reproduced the earlier block-trace hashes and solver results.
An independent check using the x86 flags at each conditional branch
agreed on all 1,300 compared counter values. The receipt also records
executed instruction bytes and transfers across 64-byte and 4-KiB boundaries.
[Native linked-code replay](../tools/audit_intel_retained_branch_traffic.py) · [Full workload matrix, instruction counts and transfer distances](../evidence/intel-1.0.10072.1125/retained-branch-traffic.json)

## Reconstruction 618 · Why frequently used paths acquired unconditional jumps

The profiles used for checkpoints 599–617 contained direct transfers
across the solver region and fallthrough intervals for three scoring
routines. That scope affected which paths Intel considered cold. In
the half-taken workload, the solver visited block `0x86d145` 312 times
but the profile delivered zero visits to the splitter. Intel placed the
block in a cold fragment. Its final branch repair inserted a direct jump
from `0x86d134` to reach it. The workload took that jump 312 times.

| Training input in eighths | New direct-jump traversals | Removed traversals | New traversals across hot/cold boundary | Visits to blocks profiled as zero and placed cold |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1,627 | 860 | 1,049 | 1,046 |
| 1 | 2,598 | 1,424 | 1,689 | 1,636 |
| 4 | 2,658 | 1,432 | 1,730 | 1,681 |
| 7 | 2,706 | 1,336 | 1,602 | 1,711 |
| 8 | 102 | 117 | 67 | 78 |

The comparison matched jumps by logical source block and destination
before subtracting the execution counts. Every added traversal used a
jump emitted by branch repair. On the half-taken workload, 1,602 of the
2,658 added traversals followed a conditional instruction in the same
block. Of the 54 cold blocks actually reached on that workload, every
one had a zero profile count. Both placements reproduced the same edge
counts. These results describe Intel’s decisions under the recorded
three-routine interval coverage. Wider profile coverage changes the
input to those decisions.
[Per-edge comparison with the final native code](../tools/audit_intel_retained_jump_origins.py) · [Profile counts, actual visits and all added and removed edges](../evidence/intel-1.0.10072.1125/retained-jump-origins.json)

## Reconstruction 619 · Restoring the missing profile coverage

The three-routine interval input assigned zero executions to 273
block/profile pairs that the solver visited 7,806 times. Collecting
intervals across all ten studied routines, restarting them after calls
outside those routines, and including the observed transfers back in
removed every such zero from Intel’s retained profiles.

| Training input in eighths | Visits assigned zero with the archived input | With ten-routine intervals | With all interval starts | With incoming transfers included |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1,324 | 159 | 1 | 0 |
| 1 | 2,103 | 242 | 1 | 0 |
| 4 | 2,179 | 257 | 1 | 0 |
| 7 | 2,103 | 340 | 1 | 0 |
| 8 | 97 | 73 | 1 | 0 |

The replay varied only the data supplied to Intel’s importer. Adding
return records while retaining the original interval list left the
false-zero counts unchanged. On the half-taken workload, the resulting
full profile gave block `0x86d145` all 312 visits and `0x86d219` all
286. On the eight-eighths input the original frequency filter retained
six functions, including `0x86d080` and `0x86d560`. The archived
input retained four.

Seven nonzero block counts across the five workloads still differ from
the executed counts. For example, two predecessor edges reached the
terminal block `0x86dc21` 18 and 22 times. Intel recorded the larger
incoming count, 22, for the block. The solver actually entered it 40
times. All 25 remaining edge-count differences were continuations after
a call. The evidence includes the native importer’s block and successor
records for each retained function. The underlying runs used the packaged
solver in the CPU emulator.
[Original importer and interval measurement](../tools/audit_intel_retained_profile_coverage.py) · [Five input controls and complete retained graphs](../evidence/intel-1.0.10072.1125/retained-profile-coverage.json)

## Reconstruction 620 · What the corrected profiles change in the final code

With the wider profiles, all five learned layouts executed fewer taken
branches and fewer instructions than their retained source functions on
all five workloads. No workload entered a cold block in its own trained
layout. On the half-taken workload, the same nine functions went from
6,182 taken branches in the source to 7,593 under the restricted profile
and 4,290 under the corrected profile.

| Training and execution input in eighths | Retained functions | Source taken branches | Corrected layout taken branches | Change | Change in executed instructions |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 7 | 2,918 | 1,691 | −42.0% | −969 |
| 1 | 9 | 5,889 | 3,965 | −32.7% | −1,544 |
| 4 | 9 | 6,182 | 4,290 | −30.6% | −1,593 |
| 7 | 9 | 6,309 | 4,576 | −27.5% | −1,554 |
| 8 | 6 | 798 | 363 | −54.5% | −239 |

The first four profiles retained the same functions as checkpoint 617.
The fifth retained two additional functions, so its source baseline is
798 taken branches across six functions. Each row compares the same
function set on both sides. For the half-taken workload, the direct-jump
count fell from 1,662 to 996 and taken conditionals fell from 4,520 to
3,294.

The native and portable paths agreed through block placement, cold
splitting, HFSort, final branch repair, alignment and the fully relocated
section bytes. All 50 placed-code executions reproduced their source
block traces and solver results. Replaying the restricted input through
the same code also reproduced the complete checkpoint 608 receipt
byte for byte. The measurements count instructions in the emulated
Intel solver workload.
[Native compilation and execution with the corrected profiles](../tools/audit_intel_retained_covered_layouts.py) · [Per-workload counts, retained functions and linked-code hashes](../evidence/intel-1.0.10072.1125/retained-covered-layouts.json)

## Reconstruction 621 · From serialized branch records to the retained graph

Intel’s section reader and compiler reproduced the five graphs used in
checkpoint 620 from binary profile records. The earlier replay populated
the interval vector in the test harness. This time Intel allocated it
while reading the profile. The compiler received that same allocation
and read all 1,326 interval rows across the five workloads.

| Training input in eighths | Branch rows | Interval rows read | Retained functions | Blocks | Successor edges |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 307 | 227 | 7 | 341 | 510 |
| 1 | 336 | 288 | 9 | 356 | 526 |
| 4 | 339 | 293 | 9 | 356 | 526 |
| 7 | 351 | 295 | 9 | 356 | 526 |
| 8 | 307 | 223 | 6 | 293 | 440 |

The original reader built both the source and destination address maps
from 1,640 serialized branch rows. The compiler read the intervals at
RVAs `0x186a98`, `0x186a9b` and `0x186aa6`. Every retained block
and successor, including its weight, matched the earlier import. The
fixture supplies the selected module base and section bounds. Its counts
come from executions of the packaged solver in the CPU emulator, with a
zero misprediction word on every branch.
[Reader-to-compiler replay](../tools/audit_intel_retained_serialized_profiles.py) · [Per-profile hashes and graph comparisons](../evidence/intel-1.0.10072.1125/retained-serialized-profiles.json)

## Reconstruction 622 · From the shipped trace agent to the compiler

Intel’s packaged trace agent accepted all five solver profiles with a
module descriptor for the DLL that contains the solver. It encoded each
one as a GetTrace response. The original client accepted every response,
and the DLL matched its module descriptor against the CodeView record
in the complete, unmodified PE file.

The reconstructed profile writer records the module basename, PDB GUID,
age and both branch-data vectors. The agent preserved all 2,966 branch
and interval rows when it rebuilt the nested profile. Intel’s section
reader then read directly from the returned message. Its compiler
reproduced the block and successor counts from checkpoint 621 in all
five cases.

The pinned PE has GUID `d9553713-39c9-288c-4c4c-44205044422e` and
age 1. Changing only the age to zero produced a response that both
the agent and client accepted. The DLL rejected it when it read the
image identity. The replay uses in-memory message transport, supplies
the loaded-module lookup and file mapping, and selects the solver’s
section span.
[Single-module profile writer](../reference/branch_profile_writer.py) · [Agent, client and importer replay](../tools/audit_intel_retained_profile_exchange.py) · [Message hashes and identity results](../evidence/intel-1.0.10072.1125/retained-profile-exchange.json)

## Reconstruction 623 · Which PE sections contribute branch samples

Intel’s profile loader selects sections marked as code and executable
with the writable bit clear. The readable bit has no effect. Of the
14 sections in the pinned DLL, it selected `.text`, `data` and
`text`, in PE header order. It used each section’s virtual size.
For `data` that was 240 bytes, even though the file reserves 512.
The loader admitted a sample at byte 239 and excluded one at byte 240
when the other endpoint was outside the selected sections.

The outer loop scans the profile once per selected section, accumulating
into the same output object. A branch whose endpoints lie in two
different selected sections therefore contributes **twice**. In the
controlled profile, 11 executions and three misses became 22 and six
in both branch maps. The reader also appended the matching interval
twice. A branch with both endpoints in the same selected section
contributed once.

The native header reader and section loop agreed with the reconstruction
at two load addresses. Sixteen flag combinations and seven pairs of
endpoints isolate the selection and counting rules. The cross-section
counts are controlled inputs. The section flags and sizes come from
Intel’s DLL.
[Portable multi-section profile reader](../reference/profile_records.py) · [Original PE loader and outer loop](../tools/audit_intel_profile_section_selection.py) · [Section flags, boundaries and counts](../evidence/intel-1.0.10072.1125/profile-section-selection.json)

## Reconstruction 624 · A cross-section call changes the frequency decision

The packaged DLL has five direct calls from its small `text` section
to the same entry in `.text` at RVA `0x75e0`. That entry calls
`0x13b0` in its own section. Executing these original instructions
in the emulator gave the same number of observed calls at both levels.
With 11 calls to each, Intel’s importer assigned entry counts of 22
and 11. Its default frequency filter admitted the first candidate and
excluded the second.

| Calls observed at each level | Cross-section entry count | Frequency decision | Same-section entry count | Frequency decision |
| ---: | ---: | --- | ---: | --- |
| 10 | 20 | Excluded | 10 | Excluded |
| 11 | 22 | Admitted | 11 | Excluded |
| 20 | 40 | Admitted | 20 | Excluded |
| 21 | 42 | Admitted | 21 | Admitted |

Each call reached its encoded target and pushed the expected return
address. The four workloads executed 124 call instructions in
total. A header-only control omitted the outer callers’ section from
selection and replayed the identical profiles. Both candidates then
crossed the strict threshold of 20 at 21 calls.

The replay supplies the two candidate entries to the frequency pass.
It establishes the effect of section multiplicity on that decision.
Whether the discovery pass supplies these entries in a full translation
is a separate measurement.
[Call execution and native frequency filter](../tools/audit_intel_cross_section_frequency.py) · [Eight decisions for each candidate](../evidence/intel-1.0.10072.1125/cross-section-frequency.json)

## Reconstruction 625 · Which function owns the cross-section samples

Intel’s discovery pass and decoder assign the two calls from checkpoint
624 to different kinds of entry. The same-section target at RVA
`0x13b0` gets its own function. The cross-section target at `0x75e0`
becomes a basic block inside the function starting at `0x75cd`.
At 11 calls, that block’s count of 22 admits its owner through the
frequency filter. A subsequent filter removes the owner.

| Calls at each level | Functions passing the frequency filter | Functions retained after the later filters |
| ---: | --- | --- |
| 10 | None | None |
| 11 | `0x75cd` | None |
| 20 | `0x75cd` | None |
| 21 | `0x13b0`, `0x75cd` | `0x13b0` |

The original scanner ran on all 233 bytes of the outer callers’
section and the first 26,112 bytes of the main code section. In
the latter it decoded 7,513 instructions and found 39 candidates.
Two windows reached the decode worker. The first produced one function.
The window from `0x7580` to `0x7600` produced three, starting at
`0x7580`, `0x75c0` and `0x75cd`. The audit now reads the function
index after each worker call so it accounts for every entry.

An independent search covered all 24,450,799 bytes of eligible code.
Intel’s instruction decoder confirmed five cross-section calls and one
same-section jump to `0x75e0`, and two same-section calls to `0x13b0`.
The PE exception table supplies a 102-byte extent for `0x13b0`.
The nearest entries leave `0x75e0` uncovered. The candidate and filter
decisions in the table use the measured profiles on the stated scan spans.
[Native discovery and per-window registration](../tools/audit_intel_cross_section_discovery.py) · [Reference sites, block owners and filter decisions](../evidence/intel-1.0.10072.1125/cross-section-discovery.json)

## Reconstruction 626 · Why the hot function is removed

The call at `0x75ea` sets a flag on its decoded owner, `0x75cd`.
That owner has no exact start in the PE exception index. After the
frequency filter admits it, Intel’s boundary pass reads the call flag
and sets the exclusion byte at DLL RVA `0x18369f`. The next pass reads
that byte and removes the function. The same sequence ran with 11 and
21 calls at two module load addresses.

The callee at `0x13b0` contains two calls and sets the same flag.
At 21 calls it reaches the boundary pass. Its 102-byte decoded extent
ends at `0x1416`, exactly where the PE exception record ends. Intel
keeps this function. The other two decoded functions in the window
contain zero calls and enter the frequency filter with their call flags
clear. The trace records all three source instructions that write the
flag, both owners, and the exclusion bytes each filter reads.

The portable function-boundary pass now reproduces Intel’s size and
exclusion decisions, including its two-record minimum for examining a
previously unflagged function. It matched all 1,706 archived native
boundary controls, covering overlapping ranges, exact and missing
starts, existing flags, and the instruction bytes at an exception end.
[Portable boundary pass](../reference/function_boundaries.py) · [Native call and exclusion trace](../evidence/intel-1.0.10072.1125/decoded-call-boundaries.json) · [Boundary controls](../tools/audit_intel_function_boundary_reconciliation.py)

## Reconstruction 627 · Cross-section hotness survives selection in another Windows PE

A separately linked Windows x64 program calls a function in another
code section, which calls a leaf in its own section. Both calls execute
once per program entry. A second, unexecuted call in the main section
lets Intel discover the outer callee. Its decoded extent matches the
PE exception record. With 11 actual calls its hottest block counts 22
and the function survives both the frequency and boundary filters.

| Program entries | Outer function retained | Seven-byte leaf retained | Eight-byte leaf retained |
| ---: | --- | --- | --- |
| 10 | No | No | No |
| 11 | Yes | No | No |
| 20 | Yes | No | No |
| 21 | Yes | No | Yes |

The leaf differs by one NOP between builds. Intel discovers both
starts and sends both windows to its decoder. Only the eight-byte
window produces a leaf function. Its hottest block count equals the
number of actual calls. The original decoder reads each complete code
section in a separate frame using the same profile. The section with
the program entry yields an empty function index and takes the native
early exit before frequency filtering.

The two PEs were assembled for this comparison with distinct CodeView
identities and AMD64 unwind records. Across two load addresses all 248
program executions returned the expected integer with the stack restored.
Every profile contains four observed transfers and four fallthrough
intervals. Intel’s shipped agent returned each profile and its DLL
matched the corresponding PE, read its exception extents and consumed
the returned records. The measurement ends at function selection.
[Windows assembly fixture](../tools/fixtures/cross_section_calls.S) · [Execution and original compiler replay](../tools/audit_intel_independent_pe_selection.py) · [Profiles, code windows and retained functions](../evidence/intel-1.0.10072.1125/independent-pe-selection.json)

## Reconstruction 628 · Eight bytes of decode window can retain a four-byte function

Intel compares the available window length with eight at DLL RVA
`0x1a371b`. The proposed end can come from a PE exception record or
the next candidate boundary. Before checking the length, Intel clips
the end to the first indexed failure position inside the window. A
failure at the start leaves zero bytes. A failure at the proposed end
leaves the window intact. The portable rule matched the original branch
on 240 comparisons at two load addresses.

Changing only the optional leaf exception record among the inputs used
for code selection explains the difference in checkpoint 627. In the
four-byte build, the exact record gives the decoder four bytes. Without
the record, the section boundary gives it eight bytes. It then decodes
the same four-byte function, stops at the return, assigns the measured
count of 21, and retains the function. All executable bytes match within
each pair of PEs.

| Actual leaf body | Window with exact record | Retained | Window without leaf record | Retained |
| ---: | ---: | --- | ---: | --- |
| 4 bytes | 4 | No | 8 | Yes |
| 7 bytes | 7 | No | 8 | Yes |
| 8 bytes | 8 | Yes | 8 | Yes |

All six PE variants returned the expected integers at both load addresses.
The audit observes the window presented to the worker, its effective end,
entry into the decoder body, registered function size and final selection.
The failure-position matrix supplies the index contents directly.
[Portable decode-window rule](../reference/direct_function_discovery.py) · [Original cutoff and PE comparison](../tools/audit_intel_decoder_window_length.py) · [Window lengths and final selection](../evidence/intel-1.0.10072.1125/decoder-window-length.json)

## Reconstruction 629 · A measured profile changes the emitted call

The two profiles from checkpoint 627 produce different machine code
for the same caller. At 11 calls, the caller is eligible and the leaf
stays in the source PE. Intel’s inliner preserves the call. Its writer
emits a relocation to the original leaf at RVA `0x1020`. At 21 calls,
both functions are eligible. The native inliner copies the leaf’s
`lea eax, [rcx + 7]` into the caller and removes the call. The caller
shrinks from 14 bytes to 12.

| Observed calls | Hottest caller block | Calls in the emitted caller | Instructions executed per invocation |
| ---: | ---: | ---: | ---: |
| 11 | 22 | 1 | 10 |
| 21 | 42 | 0 | 4 |

Those execution counts start at the caller and include the callee
when it is invoked. In the first case the source leaf executes four
padding NOPs and returns. In the second case the caller executes its
stack adjustment, the copied arithmetic, the matching stack adjustment
and one return. The decoded call instruction carries 21 observations.
The native and portable inliners both charge the clone against the
caller block’s count of 42. The two writers agreed on the bytes, function
extents and relocation records at both output placements. The comparison
uses source order and byte alignment to isolate the call decision.

An x86-64 Linux host called the emitted bytes using the Windows x64
calling convention. At both placements the source and translated
callers returned the expected 32-bit value for all 263 integer inputs,
including values that wrap through zero. This gives 2,104 return-value
checks across the eight entries. The instruction counts come from a
separate execution trace.
[Profile, native inliner and writer comparison](../tools/audit_intel_independent_pe_inlining.py) · [Host return-value check](../tools/fixtures/check_cross_section_calls.c) · [Emitted bytes, relocation targets and execution traces](../evidence/intel-1.0.10072.1125/independent-pe-inlining.json)

## Reconstruction 630 · Vectorization behind a computed integer guard

Intel published the same eight-lane helper for all 16 profiles of a
caller that computes both sides of its entry test. The caller adds a
runtime argument to the loop length, subtracts the same argument from
the length, then compares the results. The source used 32-bit or 64-bit
arithmetic and one of four branches, `JB`, `JL`, `JE` or `JNE`.
For each combination, increasing the profiled bypasses from 4,000 to
39,999 out of 40,000 entries left the emitted caller and helper bytes
identical. The three vector-loop calls targeted the published helper.

Intel retained all 17 bytes of the entry computation. It moved the
bypass target from caller offset 107 to 125 and kept the loop-entry
fallthrough at offset 19. On x86-64 hardware all 3,724 executions agreed
with independent modular arithmetic on the branch decision and return
value. All 1,700 bypasses left both buffers untouched. Of the 2,024
entries, 696 ran full eight-element groups in the transformed caller.
Those groups retained the destination bytes as in checkpoint 531.
The scalar iterations wrote the calculated values. The test includes
166 input and guard combinations where signed and unsigned ordering
differ, and 74 where a nonzero argument makes both sides equal after
wraparound. These comparisons govern entry to the loop. The helper
itself contains the floating-point branch from checkpoint 528.
[Native compiler and hardware replay](../tools/audit_intel_vectorizer_computed_guard.py) · [Caller bytes, branch targets and per-guard results](../evidence/intel-1.0.10072.1125/vectorizer-computed-guard.json)

## Reconstruction 631 · The vectorizer selects two of 18 compiled caller graphs

Six independently linked Windows x64 test images establish how the
original collector treats compiler-generated loops. Each image contains
a SAXPY loop, a loop that calls one numerical helper three times per
element, and a positive control. GCC compiled the control's calls,
register allocation, byte store and loop control. Inline assembly fixed
its arithmetic instruction forms so that one opcode could be varied
in isolation. Intel's decoder, LLVM and Capstone agreed on instruction
boundaries and direct branch and call targets.

| Compiled loop | Intel's selection at 40,000 supplied entries |
| --- | --- |
| SAXPY | Passed over in all six builds, including GCC's own packed loop at `-O3` |
| Three calls with ordinary C arithmetic | With 16 helper loads, all three calls passed the callee check. The loop lacked nine required opcode groups. |
| Control with the full arithmetic signature | Selected at both compiler settings when the helper read 16 constants. With zero, 15 or 17 reads, the first callee check declined it. |
| Full control with one divide replaced by multiply | All three initial callee checks passed. The missing divide group prevented selection. |

In the divide control, one byte of executable code changed, from `5e`
to `59` at RVA `0x11b7`. The only other changed byte in the entire PE
was in its checksum. For each admitted loop the collector checked the
callee three more times and recovered the 16 consecutive constant
addresses from the linked image on every check. The reconstructed
collector matched Intel's selected blocks, opcode histograms and call
check order on all 18 graphs. All 144 executions of the source kernels
matched independent numerical results, including untouched output tails
and zero-length inputs. This measurement ends at candidate selection.
[Compiler input](../tools/fixtures/vectorizer_kernels.c) · [Native collector and source execution](../tools/audit_intel_compiled_vectorizer_admission.py) · [PE hashes, differing byte and selection results](../evidence/intel-1.0.10072.1125/compiled-vectorizer-admission.json)

## Reconstruction 632 · Why the two selected PE loops stay scalar

The original vectorizer lifted the caller and helper from both selected
images in checkpoint 631. It then removed each loop at its first load,
`vmovss xmm0, [rbx]`. The memory-base check follows both values of RBX
that can reach this instruction. On the first iteration the pointer comes
from `mov rbx, rdx` before the loop. On subsequent iterations it comes
from `add rbx, 4` inside the loop. That loop-local definition made the
check return zero. The vectorizer finished the filter with no loops left.

| Compiler setting | Pointer initialization RVA | Load RVA | Pointer increment RVA |
| --- | ---: | ---: | ---: |
| Scalar compilation at `-O2` | `0x1172` | `0x1180` | `0x11bd` |
| Compiler vectorization enabled at `-O3` | `0x1242` | `0x1250` | `0x128d` |

A portable backward walk over the decoded source recovered both defining
instructions in each image, including the later instruction reached across
the backedge. Its invariant-base decision matched the original filter.
The single-byte multiply control took the earlier selection exit and
lifted zero functions. The three replays used the same supplied profile,
with 4,000 zero-trip calls and 36,000 three-trip calls.
[Portable reaching-definition walk](../reference/vector_memory_bases.py) · [Native pass and independent source walk](../tools/audit_intel_compiled_vectorizer_filter.py) · [Per-image filter decisions and defining instructions](../evidence/intel-1.0.10072.1125/compiled-vectorizer-filter.json)

## Reconstruction 633 · Integer branch masks for all 16 conditions

Intel published 128 packed helpers for four 32-bit source operations,
covering all 16 x86 branch conditions and both a local and an incoming
operand. The source operations were add-immediate, AND-immediate and
single-bit logical shifts in either direction. For each operation and
input source the 16 scalar helpers differed at exactly one byte, the
conditional branch opcode. Intel emitted two distinct packed bodies.

| Scalar condition | Published eight-lane mask |
| --- | --- |
| `JE` | Intel compared each arithmetic result with zero. Every lane contained all ones for true or zero for false. |
| Other 15 conditions | The arithmetic result itself became the mask. All 15 conditions produced identical packed helper bytes for a fixed operation and input source. |

For example, adding one to a local two produces a lane value of three
for both `JO` and `JNO`, although those scalar branches take opposite
paths. Intel complemented the bits for the other edge and ORed the two
edges at the join. Across 7,168 scalar and packed execution pairs, the
hardware confirmed the scalar condition flags, the actual branch and all
57,344 packed mask lanes. All 3,584 equality lanes matched the scalar
predicate as a Boolean mask. Among the other 53,760 lanes, 6,848 matched
that Boolean mask and 40,920 had a mixture of set and clear bits.

The reconstructed emitter matched all 416 observed recipe instructions
and their operands. Each caller retained its scalar calls and redirected
three vector-loop calls, for 384 redirected sites. This result covers
the four explicit arithmetic producers. A standalone register-to-register
comparison inside the helper follows the separate path in checkpoint 582.
[Portable mask emitter](../reference/vector_integer_recipes.py) · [Native compilation and hardware oracle](../tools/audit_intel_vectorizer_integer_conditions.py) · [Emitted helper bytes and per-condition results](../evidence/intel-1.0.10072.1125/vectorizer-integer-conditions.json)

## Reconstruction 634 · An invariant base carries a compiled loop through all four filters

Two matched Windows x64 assembly loops called the same C helper from
checkpoint 631. Both passed the initial opcode and callee checks. One
loaded through `[rbx]` and advanced RBX by four bytes. Intel rejected it
at the memory-base check. The other loaded through `[rbx + r12*4]` and
advanced the element index R12. Intel accepted its three input references
and its output store through `[rdi + r12]`. The reaching definitions
for both base registers were moves before the loop.

| Native filter | Advancing pointer | Fixed base and index |
| --- | --- | --- |
| Memory bases | Returned 0 and removed the loop | Returned 1 |
| Counter uses | | Returned 1 |
| Loop outputs | | Returned 1 |
| Loop-carried PHIs | | Returned 0 and retained the loop |

The last filter tests for a reason to discard the loop. Its zero result
allowed the indexed version to proceed to lowering. Both callers used
the same output addressing, arithmetic sequence, three calls per
iteration and loop bound. The linked helper and its constant table
matched the earlier image byte for byte. On x86-64 hardware the two
source functions produced the independently calculated byte outputs for
every length from zero through 40, for 82 calls in total.
[Matched loop source](../tools/fixtures/vectorizer_address_forms.S) · [Original filter replay](../tools/audit_intel_indexed_vectorizer_filter.py) · [Machine operands, return values and loop bytes](../evidence/intel-1.0.10072.1125/indexed-vectorizer-filter.json)

## Reconstruction 635 · A compiled caller passes dependence analysis and its helper fails to lower

Using the same linked PE as checkpoint 634, Intel calculated the indexed
loop's backedge count as the unsigned 32-bit value in ESI extended to 64
bits, minus one. The caller tests for zero before entering the loop.
The supplied profile represented 40,000 caller entries, 108,000 loop
iterations and 324,000 calls to the helper.

The original dependence checker made 1,080 comparisons. They cover all
120 pairs of distinct constant references in the helper and all nine
ways to choose the call sites for a pair. Every comparison took the
symbolic-address return and reported zero. The enclosing loop-access
check returned success. The replay uses the DLL's relocated comparison
method and executes the original initializer for its 100-entry limit on
stored dependence details.

Intel then requested one working clone, `VectorFUNCat0x1001`. Its
four-block graph had an entry instruction that initialized the loop
counter and an instruction that incremented it. The increment still
read the entry value. The merge representing the counter on subsequent
iterations had zero uses, and neither of Intel's two recurrence checks
matched. Nested lowering returned zero with an unknown backedge count
and never wrote a packed body to its output slot. At that return the
caller and original helper still had their initial instructions and
edges. This reproduces the checkpoint 229 failure on a separately
compiled helper with arithmetic and 16 real constant references.
[Original lowering replay](../tools/audit_intel_indexed_vectorizer_lowering.py) · [PE identity, native return and counter evidence](../evidence/intel-1.0.10072.1125/indexed-vectorizer-lowering.json)

## Reconstruction 636 · Which memory dependences the vectorizer accepts

The pinned DLL has eight possible results for a single memory-dependence
comparison. Its loop-access checker maps each to one of three severities
and retains the highest severity seen. A completed scan accepts severity
zero.

| Comparison result | Severity | Effect |
| --- | --- | --- |
| 0 | 0 | Continues and adds no record. |
| 3 or 6 | 0 | Continues and can record the two instruction indexes and the dependence kind. |
| 1 | 1 | Rejects the loop at this check. |
| 2, 4, 5 or 7 | 2 | Rejects the loop at this check. |

The default limit of 100 applies to the number of stored records. Intel
retained 99 records for a sequence of accepted dependences. On the
100th it cleared the entire list and kept scanning. When the 101st
comparison reported kind 1, the checker rejected the loop immediately.
While detail collection is active, it can continue after a rejecting
result and record later comparisons. This also explains why 1,080
comparisons of kind zero in checkpoint 635 left the loop eligible.

The portable collector and the original machine code agreed on 5,978
batches and 22,432 individual outcomes, including 3,767 early stops.
The comparison checked the order and contents of the stored records,
the exact stopping position and the final return. Each input supplied
the per-pair classification at the return from the address comparator.
[Reconstructed dependence scan](../reference/vector_memory_dependencies.py) · [Original checker replay](../tools/audit_intel_vectorizer_dependence_results.py) · [Classification table and threshold cases](../evidence/intel-1.0.10072.1125/vectorizer-dependence-results.json)

## Reconstruction 637 · Intel widens a second loop in a linked Windows PE

Two Windows x64 functions ran the same numerical loop, then read the
input floats a second time. Both returned the count. One also stored
the last float after the read loop. Intel's collector selected both
loop heads in both functions. It kept the numerical loop scalar at
the advancing-pointer check and retained all three calls to the
original C helper.

| Second loop | Original pass result | Emitted caller |
| --- | --- | --- |
| Only the count was used afterward | Passed all four checks. Intel used the caller's own counter and emitted a 32-byte `vmovdqu` load with a scalar remainder. | 13 blocks, 275 bytes |
| The final float was also stored | The loop failed the output-use check. | 7 blocks, 163 bytes |

The original vectorizer returned normally for both functions and
requested no helper clones. The writer placed each caller on both
sides of the original helper. For the scalar control the final bytes
matched the input PE after accounting for the three relocated call
displacements.

The two source entries and four emitted entries ran on x86-64
hardware at every length from zero through 65 and four input
alignments. All 1,584 calls returned the correct count, wrote the
expected output bytes and preserved the input. The test also captured
all eight lanes of YMM0 immediately on return. At eight elements the
read was scalar. At 16 through 64 in multiples of eight, 56 runs of
the widened code left the last eight distinct input values in YMM0.
The remaining positive lengths ended on a scalar load. These callers
use a modeled profile and deliberately include Intel's selection
signature in the first loop.
[Linked source](../tools/fixtures/vectorizer_sequential_reads.S) · [Original pass, writer and hardware comparisons](../tools/audit_intel_compiled_sibling_loads.py) · [Both placements and register results](../evidence/intel-1.0.10072.1125/compiled-sibling-loads.json)

## Reconstruction 638 · Rebuilding complete callers from their scalar input

The portable emitter now constructs the guard, packed loop, register
saves and restores, and scalar remainder for an admitted unit-stride
float read. It takes the original scalar graph and the physical register
assignment as input. It preserves the original loop for the remainder
and appends six blocks. The guard runs the scalar path for eight or fewer
elements. For larger counts the generated code rounds down to a multiple
of eight and resumes scalar reads when elements remain.

Four separately linked Windows PEs varied the input pointer between RSI
and R13 and the iteration bound between R10 and R11. Each PE contained
both output-use cases from checkpoint 637. With an RSI input pointer
Intel used RDI for the index at which scalar execution resumes. With
an R13 input pointer it used RSI. The replay supplies these measured
assignments and checks the actual save order before emission.

| Input pointer | Bound | Widened caller | Caller that stores the last float |
| --- | --- | ---: | ---: |
| RSI | R10 or R11 | 275 bytes | 163 bytes |
| R13 | R10 or R11 | 281 bytes | 167 bytes |

The reconstruction matched Intel on all 80 block counts and their
outgoing edge profiles. The portable writer and upstream LLVM encoder
reproduced all 3,544 bytes across 16 placements, including branches
and calls back to the original C helper. On hardware, all 6,336 calls
to the source and rebuilt entries matched the expected return values,
memory and register contents. In 224 runs the last eight floats were
still visible in YMM0. The choice of physical registers precedes this
emitter and remains a separate reconstruction step.
[Portable graph transformation](../reference/vector_read_loop.py) · [Native and portable comparison](../tools/audit_intel_compiled_read_reconstruction.py) · [Register assignments, profiles and code hashes](../evidence/intel-1.0.10072.1125/compiled-read-reconstruction.json)

## Reconstruction 639 · How the vectorizer chooses physical registers

The original allocator at `0x850db0` tries the physical registers in
class order. Its first pass rejects roots in the current virtual
register's first exclusion set. If every candidate fails, it restarts
at the beginning with the second exclusion set. Both passes reject a
register already assigned to an interfering neighbor. For the linked
integer loops the class starts with RAX, RCX, RDX, RSI and RDI.

This explains the difference at checkpoint 638. RAX, RCX and RDX are
unavailable for the resume index. When the input pointer occupies RSI,
the allocator selects RDI. Moving the pointer to R13 frees RSI. Pressure
also separates two values that used the same register in all four earlier
PEs. Reading eight general-purpose registers after the loop puts the
division remainder in RBX and the resume index in R14.

| Registers read after the loop | Choices on the first pass | Choices on the second pass | Resume index |
| ---: | ---: | ---: | --- |
| 0, with input in RSI | 6 | 0 | RDI |
| 8, with input in RSI | 6 | 0 | R14 |
| 13, with input in RSI | 5 | 1 | RCX |
| 14, with input in RSI | 3 | 3 | RDI |
| 15, with input in RSI | 1 | 5 | R8 |
| 0, with input in R13 | 6 | 0 | RSI |

The replay linked 17 distinct PEs. It read the interference graph before
allocation, took the native virtual order and class descriptors as inputs,
and used its own earlier assignments for each subsequent choice. It
matched all 102 assignments, all 832 candidate visits and the resulting
register map when the allocator returned. Nine assignments used the
second pass. This measures register selection up to the return to
lowering. Generation of the interference graph, ordering of the
virtuals and code emission under the added pressure are separate stages.
[Portable register choice](../reference/vector_register_coloring.py) · [Native comparison](../tools/audit_intel_vector_register_coloring.py) · [Inputs and assignments](../evidence/intel-1.0.10072.1125/vector-register-coloring.json)

## Reconstruction 640 · Register choices through complete caller emission

Checkpoint 638 used the same physical register for the division remainder
and the scalar resume index. Those assignments happened to coincide in
its four inputs. With more registers live after the loop, Intel assigns
the two values independently. The emitter now takes separate assignments
for the divisor, remainder, rounded bound and resume index. The division
defines the remainder, the subtraction reads it, and the multiply
defines the index that scalar execution uses after the packed loop.

The replay runs the reconstructed choices from checkpoint 639 into the
emitter. It reads the live-register save plan when Intel hands it to the
push/pop builder. It obtains the 32-bit aliases and the packed load
destination from the register tables. Eleven of 14 independently linked
callers needed different assignments for the remainder and resume index.

| Input held in RSI | Remainder | Resume index | Saved registers | Emitted bytes |
| --- | --- | --- | ---: | ---: |
| No added reads | RDI | RDI | 4 | 275 |
| Two added reads | RDI | R8 | 5 | 289 |
| Eight added reads | RBX | R14 | 7 | 328 |
| Twelve added reads | R13 | RBP | 11 | 377 |

All 8,928 emitted bytes matched the original across 28 placements above
and below the C helper. All 182 block profiles and their edges matched.
The source and reconstructed callers passed 11,088 hardware calls. In
784 cases the eight floats loaded by the last packed iteration were
observable in YMM0. This emission comparison covers the 14 callers whose
register choices succeeded on the first pass. Checkpoint 639 separately
measures second-pass choices through the allocator's return.
[Corrected emitter](../reference/vector_read_loop.py) · [Allocation, emission and execution comparison](../tools/audit_intel_allocated_read_callers.py) · [PEs, register roles and emitted hashes](../evidence/intel-1.0.10072.1125/allocated-read-callers.json)

## Reconstruction 641 · Live intervals, interference and allocation order

The reconstruction now starts with Intel's live intervals. Two values
interfere when their intervals overlap, including when the end of one
equals the start of the other. For an integer virtual register, overlap
with a physical integer register creates an exclusion. Overlap with
another integer virtual creates a neighbor. The noninteger group uses the
other physical class. After the initial scan Intel copies the exclusion
set for the second allocation pass. A later step can remove entries
from that copy.

The allocator also prioritizes virtuals before choosing physical
registers. The small-group path handles up to 32 virtuals per class.
It first compares the number of live intervals. On ties it compares the
remaining capacity with the number of interfering neighbors. The pinned
x86 build uses a capacity of 16 for that comparison and lists 15
allocatable integer registers. This distinction explains why increasing
pressure from 14 to 15 changes the relative order of virtuals 400 and
404 even though each still has a single live interval.

Across the 17 linked PEs, the native input contained 3,701 intervals.
The reconstruction matched all 238 directed virtual interference edges,
885 initial physical exclusions and the complete processing order of all
102 virtuals. It obtained the candidate classes from the DLL's register
tables. Supplying the refined second exclusion set then reproduced all
102 assignments, including the nine second-pass choices. The refinement
step removed 510 exclusions across the 17 programs. The receipts record
those differences and all source intervals. The linked callers exercised
six integer virtuals apiece. Ordering above 32 values and vector-class
assignments on linked callers require separate comparisons.
[Portable interval and order rules](../reference/vector_register_interference.py) · [Original stages and comparison](../tools/audit_intel_vector_register_interference.py) · [Intervals, graphs and orders](../evidence/intel-1.0.10072.1125/vector-register-interference.json)

## Reconstruction 642 · Register reuse and the final save list under pressure

The reconstruction now calculates the second exclusion set and the
integer saves that checkpoints 640 and 641 supplied from Intel.
It collects the register definitions and register-valued inputs of the
ordinary lifted instructions inside the selected code regions. Intel
relaxes an exclusion when the regions cover the virtual's live intervals
and the selected instructions leave that physical register untouched.
The original value must then survive the region. The save builder
combines those preserved roots with assigned integers requiring a save,
removes duplicates and emits them in register ID order. A register
required for region preservation stays in the list even when it is
exempt from the assignment-based save rule.

Across 17 linked PEs the reconstruction matched all 510 removed
exclusions and all 17 ordered save lists, with 126 register entries.
An independent comparison used 74 combinations of selected regions
with six real live-range records. Intel and the reconstruction agreed
on all 444 results, including 406 cases with uncovered live ranges.

| Extra registers read after the loop | Second-pass choices | Resume index | Saved integers | Emitted bytes |
| ---: | ---: | --- | ---: | ---: |
| 13 | 1 | RCX | 11 | 378 |
| 14 | 3 | RDI | 11 | 380 |
| 15 | 5 | R8 | 11 | 386 |

All three callers completed the original compiler pass. The full replay
allows 16 million emulated compiler instructions. The previous 9 million
limit stopped the 15-register case after register allocation and save
selection. All 11,216 emitted bytes matched at 34 placements. The same
comparison matched 221 block profiles and their edges. All 13,464
hardware calls passed, with 952 observations of the final packed load in
YMM0. The replay takes live intervals, selected region bounds, lifted
instructions and the assignment-exemption set as inputs from the
original compiler. Producing those inputs from a decoded caller and
covering vector registers and spills remain open.
[Portable region and save rules](../reference/vector_register_saves.py) · [Original compiler and hardware comparison](../tools/audit_intel_vector_register_saves.py) · [Inputs, saves and emitted hashes](../evidence/intel-1.0.10072.1125/vector-register-saves.json)

## Reconstruction 643 · First register access changes the generated save list

Intel walks the lifted blocks in binary block-map order. Within an
ordinary instruction it discovers the primary output, implicit outputs
and then register-valued inputs. A physical register first encountered
as an output is exempt from assignment-based saves. An earlier input
consumes that first encounter. The two exemption sets use Intel's
integer register classes and the remaining physical registers. A direct
call with a callee summary contributes its definitions before its reads.

Nine linked Windows callers matched all 252 discovered register records,
29 integer exemptions and 61 other exemptions, covering 669 ordinary
instructions and 27 direct calls. Two additional replays supplied
different summaries for the same linked callee. Intel's discovery
routine and the reconstruction agreed on every register in both cases.
These checks use lifted operands and callee summaries as inputs.

One caller reveals a correctness defect in the pinned build. Adding
`test rax, rax` before the length check makes the allocator save RAX.
The packed loop computes the right exit index in RDI and copies it
to RAX at offset `+0xab`. On the exact-multiple exit, `pop rax` at
`+0xb8` restores the zero saved before the loop. The caller then
stores that zero and returns it. With a first write to EAX, RAX stays exempt and the caller
returns the correct result.

| Input count | Scalar caller | Intel output | Reconstruction |
|---:|---:|---:|---:|
| 8 | 8 | 8 | 8 |
| 16 | 16 | 0 | 0 |
| 17 | 17 | 17 | 17 |
| 64 | 64 | 0 | 0 |

Both placements matched every byte across nine callers, totaling 5,242
bytes. The lower placement executed Intel's bytes and the upper placement
executed the reconstruction. In 7,128 hardware calls, exactly 112 results
differed from the source. All were exact multiples of eight from 16 to 64
in the two first-read variants, at both placements and all four input
alignments. Every checked input buffer, output byte, surrounding sentinel
and vector lane matched. The wrong-count cases stay recorded as failures
of source semantics.
[Register discovery and save rules](../reference/vector_register_saves.py) · [Native discovery and hardware comparison](../tools/audit_intel_vector_register_discovery.py) · [Per-caller results and hashes](../evidence/intel-1.0.10072.1125/vector-register-discovery.json)

## Reconstruction 644 · From the caller graph to register-save regions

The allocator numbers blocks in an order determined by a predecessor
queue. On a loop, it can defer a block, visit its successors and return
to the deferred block after another predecessor clears. The reconstruction
matched each of Intel's 4,759 queue decisions across 1,540 graph cases.
These included all directed three-block graphs under three entry and
successor-order configurations, plus duplicate edges, an exceptional
entry, an unreachable predecessor and a wide join. Intel deferred a block
on 641 visits.

The allocator gives every lifted statement eight position units, including
markers, and leaves eight units between blocks. It first selects the full
vector setup, packed loop, exit join and scalar setup. Later members of
the plan contribute whole blocks. The first member contributes a suffix
starting at its first active virtual-register input, when one exists.
The selector retains repeated or overlapping ranges at this stage.

On six linked read loops the reconstruction derived every one of the
567 statement positions, 66 block bounds and 24 selected ranges from
the caller graph and lifted statements. The six final save lists and
all 3,898 emitted bytes at 12 placements matched Intel. All 4,752 hardware
calls produced the expected output. Seven additional controls passed
different member lists to the original selection routine. They verified
the first-member suffix starting at positions 424 and 592, a full suffix
at 640, the no-suffix case and preservation of repeated members. The
upstream construction of live intervals and the lifting of arbitrary
caller code remain open.
[Block order, numbering and range selection](../reference/vector_register_regions.py) · [Original compiler comparison](../tools/audit_intel_vector_register_regions.py) · [Graph witnesses and caller results](../evidence/intel-1.0.10072.1125/vector-register-regions.json)

## Reconstruction 645 · Building all register live intervals in a lifted caller

The reconstruction now supplies the live intervals to the allocator.
It derives the registers live at function exit from physical definitions
with no visible terminal consumer. It scans the exit blocks first, then
scans other blocks backwards through the numbering order. A change in
the live registers of a successor can trigger another visit. Within a
statement, a read ends at position +1 and a definition begins at +5.
An unused definition extends to +8. Intel retains every distinct interval
emitted during these visits. On the baseline packed loop, the index
therefore has both [613, 616] and [613, 632]. Keeping only the last
interval would lose part of Intel's allocator input.

The nine linked callers include byte, word and dword writes to R11,
a caller with an additional integer output, a caller with an additional
vector output, and cases with eight or fifteen extra live registers.
A byte or word write leaves the previous full-width register live.
A dword write supplies a full definition. An unconsumed final write
to R11 or XMM1 adds R11 or ZMM1, respectively, to the live exit set.

All 1,783 final intervals, 140 block scans and 1,208 active entry
endpoints matched the original. In 86 cases the same register and start
position had more than one interval end. Two controlled summaries for the
same direct callee supplied different register reads and definitions.
The original and the reconstruction agreed on all 189 and 186 intervals
from those controls. On the nine linked callers, the reconstructed
intervals drove register selection, saves and both code placements.
All 5,386 bytes matched and all 7,128 hardware calls produced the source
result. These runs still obtain the lifted statements and their use edges
from Intel. Inputs that expose the stale index are recorded in checkpoint
643.
[Backward interval construction](../reference/vector_register_intervals.py) · [Full native scan comparison](../tools/audit_intel_vector_register_intervals.py) · [Intervals, hardware results and hashes](../evidence/intel-1.0.10072.1125/vector-register-intervals.json)

## Reconstruction 646 · Preserving the committed scalar index at vector exits

The original compiler can save the scalar loop index before vector setup,
compute the correct resume index, then restore the saved value at either
exit. On an exact multiple of eight above eight elements, the caller
returns and stores zero. With a remainder, the scalar loop starts again
at zero and repeats earlier reads. A read of the index before its first
write can change the allocator's save decision and expose this behavior.

The default reconstruction now releases that stack slot with
`lea rsp, [rsp+8]`. This preserves the committed index, the flags and
the order of the other restores. It uses the induction register decoded
from the loop. The audit can still select the original restore sequence
to compare the emitted bytes with Intel's DLL.

| Input length | Intel return and stored count | Corrected return and stored count | Scalar indices read after the packed loop |
| --- | --- | --- | --- |
| 16 | 0 | 16 | Neither version performs a scalar read |
| 17 | 17 | 17 | Intel reads 0 through 16. The corrected loop reads only 16. |

Six separately linked callers exercised RAX, RCX, RDX and R8 indices.
Four callers saved the index, covering three physical registers. The
original restore sequence matched all 3,378 Intel bytes across twelve
placements. The correction changed the eight affected placements. The
other four retained identical bytes.

Hardware runs of the scalar and original translated callers made 4,752
calls and recorded 224 incorrect counts from Intel. All 3,168 calls to
the corrected code passed the return, stored count, memory and SIMD
checks at lengths zero through 65 and four alignments. Separate
instruction traces recorded the load indices for 780 executions. Across
lengths one through 65, each affected Intel loop performed 1,865 scalar
reads after its guard. The corrected loop performed 233. These are
instruction counts for this read-loop form. The caller's lifted graph
still comes from Intel.
[Read-loop lowering](../reference/vector_read_loop.py) · [Hardware and index-trace audit](../tools/audit_intel_vector_index_restore.py) · [Per-caller results and emitted hashes](../evidence/intel-1.0.10072.1125/vector-index-restore.json)

## Reconstruction 647 · Deriving allocator operands from decoded x86 instructions

The reconstruction now obtains its register operands from upstream LLVM
19 and the decoded instruction. All 19,817 opcode descriptors agree with
the Intel DLL on the explicit definition count and the ordered implicit
reads and writes. All 387 physical registers map to the same widest
alias. This includes the mappings from byte and word registers to the
full integer register and from XMM and YMM registers to ZMM registers.

The lift keeps the original destination register and its widest alias.
It preserves repeated register reads and their order, omits absent x86
address registers, and distinguishes a symbol expression from an integer
immediate. Virtual register IDs survive unchanged. On `xchg r10, r11`,
LLVM describes two explicit destinations. Intel records R10 as the
primary definition and puts R11, R10 and R11 into the operand list.
The model reproduced that sequence on both exchanges in a linked caller.
Twenty direct instruction lifts also matched with an annotation marker
and up to two trailing annotations, including the controls with no marker.

Six separately linked callers exercised indexed loads, register
exchanges, carry and condition-code reads, stack instructions, SIMD
arithmetic and up to fifteen additional live registers. The reconstruction
matched all 1,021 operand indices across 484 instructions. They included
756 register reads, 211 immediate operands and 54 symbol expressions.
Those inputs drove register discovery, selection of the preservation
regions and calculation of 1,249 live intervals. All 3,750 emitted bytes
matched at twelve placements. All 4,752 hardware calls passed.

The input registers are now derived independently of Intel's lifted
nodes. The linked comparison still uses Intel's graph to determine
which earlier instruction supplies each register value at joins and
which definitions reach function exit.
[Operand reconstruction](../reference/vector_lift_operands.py) · [Table and linked-caller audit](../tools/audit_intel_vector_lift_operands.py) · [Catalog digests, operand counts and results](../evidence/intel-1.0.10072.1125/vector-lift-operands.json)

## Reconstruction 648 · Linking the first register-value graph from a complete function

Starting with decoded x86, the reconstruction now identifies the
instruction that supplies each ordinary register read in Intel's first
pass through a function. Each physical register begins with a distinct
entry value. An instruction reads those values before replacing its
explicit and implicit destinations. At a join Intel takes the last
available predecessor state in stored order. Two distinct definitions
of the same register create a merge when every predecessor is ready.
The original entry value does not count toward that threshold. Once a
merge exists, its input list includes entry values and repeated
predecessors in their original positions.

The audit compiled and linked three numerical PE images. Five function
comparisons covered four distinct instruction sequences. The 16-load
helper had identical code in two builds. Scalar SAXPY had four blocks.
GCC's AVX2 version had fourteen, including its packed loop and scalar
tail. Across the five comparisons the model matched all 313 register
reads and all 16,296 entries in the blocks' incoming and outgoing
register tables. It also identified all five joins that Intel deferred
until a later pass. The graph was calculated from the decoded
instructions, CFG and LLVM register tables before inspecting Intel's
results.

Five separate join controls matched another 45 register reads. Three
controls created nine merges with 27 ordered inputs. When only one
incoming path supplied a new definition, both predecessor orders
produced zero merges. The comparison ends after the first traversal.
Updating existing uses after a backedge arrives and propagating call
outputs remain open on this independent path.
[Register-value construction](../reference/vector_lift_values.py) · [Compiled and controlled comparisons](../tools/audit_intel_vector_lift_values.py) · [State digests and merge inputs](../evidence/intel-1.0.10072.1125/vector-lift-values.json)

## Reconstruction 649 · Recovering register producers across backedges and deferred joins

The reconstruction now follows the original recovery passes after the
first visit to each block. A deferred join searches all physical
registers for distinct incoming definitions. Once it creates a merge,
later passes refresh registers that were read before their first local
definition somewhere in the function. Earlier reads in the block take
the updated producer. A local definition still supplies the following
reads, and a change that reaches the end of a block triggers another
pass.

On the fourteen-block AVX2 SAXPY function, the first recovery pass
changed the outgoing state of blocks 6, 8 and 11. The second changed
blocks 6, 8, 11, 9, 10 and 7. The third finished with stable outputs.
The model matched Intel on every pass. Across five compiled comparisons,
recovery created 16 additional merges, changed 31 incoming register
values and redirected 18 reads. All 16,296 register-state entries and
all 365 register and merge input slots agreed. For those slots the
audit also checked the reverse links from each producer, including the
removal of former users.

Twelve additional branch and loop controls reproduced a consequence of
Intel's stopping rule. In a diamond, one path supplied the only new RAX
definition. Both paths supplied different RBX definitions. When the join
passed RBX through, its new merge reached the block exit and triggered
another pass that propagated RAX. Adding a local write to RBX made
recovery finish before propagating RAX. Five further controls checked
ready joins with reordered and repeated predecessors. These cases cover
ordinary physical-register instructions. Call snapshots and exported
values still have separate producers.
[Register recovery](../reference/vector_lift_values.py) · [Native sweep and use-list comparison](../tools/audit_intel_vector_recovered_values.py) · [Per-function and control results](../evidence/intel-1.0.10072.1125/vector-recovered-values.json)

## Reconstruction 650 · Recovering the exported register values of complete functions

The independent register graph now feeds the function-exit summary.
The reconstruction takes values from every exit in visitation order.
Identical incoming values pass through unchanged. Different values
create an output merge, including the case where one exit still holds
the entry value. Intel exports a changed RAX, RCX, RDX, ZMM0 or ZMM1.
The comparison checks the identity of every output, the ordered inputs
and type of every exit merge, and the complete export mask at return
from the original lifting routine.

| Compiled function | Exported registers | Exit merges |
| --- | --- | --- |
| Float helper with 15 or 16 loads | ZMM0, ZMM1 | 0 |
| Scalar SAXPY | RAX, ZMM0 | 0 |
| AVX2 SAXPY | RAX, RCX, ZMM0, ZMM1 | 21 |

The scalar and AVX2 functions implement the same C function with a
`void` return type. The extra outputs come from changes to physical
registers that Intel includes in its return mask. Across five compiled
comparisons in three PE images the model matched all 1,940 output
entries, 21 merges, 42 merge inputs and 12 exported-register entries.
Four further controls exercised two independent exit definitions, an
entry value paired with one definition, a definition shared by both
exits, and a function with no exit. In the last case the summary copied
the last visited block's register values.

These results connect decoded x86 to the complete exit summary for the
call-free functions listed above. Applying those summaries across calls
and tracking caller snapshots remain open in the independent register
graph.
[Exit values and export mask](../reference/vector_exit_values.py) · [Full native return comparison](../tools/audit_intel_vector_function_outputs.py) · [Per-register witnesses](../evidence/intel-1.0.10072.1125/vector-function-outputs.json)

## Reconstruction 651 · Register values and snapshots across linked calls

The independent reconstruction now imports a linked callee's exported
values into its caller. It records all 388 register slots just before
each call. The three calls to the float helper share the same two
producers in the callee. Instruction 32 supplies ZMM0 and instruction
30 supplies ZMM1. Inserting a scalar add between the first two calls
changes the ZMM0 value in the second snapshot to the caller's add. The
second call restores the shared callee result, which appears in the
third snapshot.

Intel keeps a snapshot as it stood when the call was first lifted.
The loop's R12 value makes that distinction visible. Each snapshot
contains the preheader's zeroing instruction. After backedge recovery
the loop reads R12 from a merge of the preheader and loop definitions.
All twelve sites retained the original snapshot. The audit also follows
each saved slot back to its original producer's use list.

Two separately linked numerical PE images supplied four callers with
twelve direct call sites. The reconstruction matched all 4,656 saved
register slots, all 4,656 immediate post-call register values, all 354
settled caller register reads and all 1,552 caller exit slots. The
original compiler ran through callee lift, caller lift and summary
construction. These comparisons use a callee present in the module's
lifted-function registry.
[Call effects and saved register state](../reference/vector_lift_values.py) · [Linked-driver comparison](../tools/audit_intel_vector_call_snapshots.py) · [Call-site producers and results](../evidence/intel-1.0.10072.1125/vector-call-snapshots.json)

## Reconstruction 652 · Which call results survive a control-flow join

The original DLL treats an imported call result differently from an
ordinary register write during register recovery. Two paths assigned
different values to RAX and then joined. The join called a function
that returned RAX. An instruction in the same block read that result.
An instruction in the next block read the merge of the two incoming
paths. Both had read the callee result before recovery. Intel imported
the callee's RAX without setting the block's local-write bit for RAX.
Recovery could replace the outgoing value while the local instruction
kept its link to the callee.

| Call and subsequent instructions | RAX read just after the call | RAX read in the next block |
| --- | --- | --- |
| Registered callee returns RAX | Callee's instruction | Incoming paths' merge |
| Registered callee leaves RAX alone | Incoming paths' merge | Incoming paths' merge |
| Unregistered direct target, unmapped symbol or indirect call | Call site's new RAX definition | Same call-site definition |
| Explicit RAX write after the first read | Same result as the corresponding row above | Explicit write |

The independent model now updates block exits using the local-write
mask and redirects a read only if it used the previous incoming value.
Nine diamond graphs and fifteen straight-line callers exercised 39
calls. The model matched all 75 write masks and all 58,200 incoming and
outgoing register slots on each of the initial and settled passes. It
also matched 15,132 snapshot slots, 15,132 immediate post-call slots,
171 settled read links and 9,312 function exit slots. The 24 fallback
calls created 120 distinct definitions. These observations concern the
vectorizer's analysis of the caller.
[Register recovery](../reference/vector_lift_values.py) · [Native comparison](../tools/audit_intel_vector_call_recovery.py) · [Call targets, reads and sweep results](../evidence/intel-1.0.10072.1125/vector-call-recovery.json)

## Reconstruction 653 · Predicting the call-output filter from linked x86

The reconstruction now finds the instructions that consume a helper's
outputs from the decoded caller and callee. It follows register reads
through block and function-exit merges, keeps shared callee results
across call sites, and uses those results to predict Intel's loop-output
decision. Before this checkpoint the call-output comparison supplied
the consumer lists separately.

Nine linked Windows x64 images exercised the same indexed numerical
loop with three calls to a helper that reads sixteen constants. All
nine passed Intel's memory-base and counter-use filters. The original
DLL and the reconstruction made the following decisions.

| Change to the linked code | Result at the loop-output filter |
| --- | --- |
| Original helper | Two used results at each of three calls. The loop survived. |
| Read the returned XMM0 after the loop | Rejected on the outside read, before the first numerical count. |
| Overwrite XMM0 after the loop, then perform the same read | Two used results at each call. The loop survived. |
| Have the helper also write EAX | The unused RAX result added zero to the count. The loop survived. |
| Read that EAX between calls, read RAX after the third call, or read EAX in the helper | Each change produced a count of three at the first call and rejected the loop. |
| Read the returned RAX after the loop | Rejected on the outside read, before the first count. |
| Write and read R10D inside the helper | The used non-return register rejected the loop before the first count. |

The original kept three loops and removed six. At every native query
the reconstructed graph identified exactly the same final consumer
instructions. The 35 call-result queries and 36 ordinary loop-value
queries covered 89 memberships in the returned sets. The evidence
lists the producer, consumer instruction addresses and call counts in
each image. This comparison ends at the filter's decision.
[Register-use graph](../reference/vector_lift_uses.py) · [Linked PE and native filter comparison](../tools/audit_intel_vector_result_consumers.py) · [Per-image decisions and instructions](../evidence/intel-1.0.10072.1125/vector-result-consumers.json)

## Reconstruction 654 · Where the loop-output filter stops

Intel visits the instructions in loop-member order. It checks each
resolved call's outputs and each ordinary instruction with a primary
register destination. It skips recognized counter updates. The
reconstruction now predicts the order of these checks, the counts it
will reach, its stopping instruction and its return value.

Ten linked Windows x64 examples reached the output filter through the
original driver's memory-base and counter-use checks. They had the same
three calls in an indexed loop. Intel accepted five and rejected five.

| Value read after the loop | Original filter behavior |
| --- | --- |
| A register written before the loop's first call | Stopped at the producing move before checking any call. |
| Last integer converted from a float | Completed all three calls at two results each, then stopped at the conversion. |
| Last floating-point quotient | Completed the same three counts, then stopped one instruction earlier at the divide. |
| Integer overwritten before the outside read | Finished the loop and accepted it. |
| Iteration counter, read as R12 or R12D | Accepted both. Repeating the check on the same graph with an empty update set rejected both at the ADD. |
| Condition flags written by the final compare | Accepted. Intel's use walker found the SETcc outside the loop. The compare has no primary register destination, so the filter skipped it. |

The audit compared twenty filter executions, including a second run
on each graph with the update set empty. The reconstruction matched all
228 visits to decoded instructions, all 243 consumer queries in order,
all 44 numerical call counts and every stopping instruction. For these
fixtures the audit located the zero-based, unit-step counter in the
decoded graph and compared it to the update actually supplied by the
driver. The general induction classifier is a separate stage.
[Loop-output check](../reference/vector_loop_outputs.py) · [Native driver and controlled replays](../tools/audit_intel_vector_loop_output_trace.py) · [Ordered checks and outside reads](../evidence/intel-1.0.10072.1125/vector-loop-output-trace.json)

## Reconstruction 655 · Finding the counter update from the decoded loop

The reconstruction can now supply the counter update that checkpoint
654 used as an input. For a merge in the loop header, Intel follows
forwarding values to their distinct defining instructions. It requires
one definition outside the loop and one inside. The initializer must
be an XOR with matching source registers. The update must read the
header merge directly. Intel accepts an increment or one of its
integer ADD opcodes with an integer constant among the lifted operands.
It excludes stores.

Eight linked Windows images varied the initializer or update in the
same indexed loop. In the original driver, clearing R12 or R12D with
XOR supplied a valid initializer. Moving zero to R12D failed. INC,
adding an immediate of one or two, and adding a value from memory
supplied valid updates. The memory address's scale and displacement
provide integer operands for that last check. Adding a register
initialized to one and subtracting negative one both failed.

The independent graph matched all sixteen classifier invocations on
the eight images, including the five update identities the original
driver passed to its next filter. In a separate comparison, the DLL
classified 192 one- and two-block loop variants with 16-, 32- and
64-bit operations. The reconstruction agreed on all 30 acceptances,
all 162 rejections, and all 384 memberships in the sets of defining
instructions. Intel also evaluates how a recognized counter is used
and which update a loop-exit comparison reads.
[Induction recognition](../reference/vector_induction.py) · [Native classifier and driver comparison](../tools/audit_intel_vector_induction_roots.py) · [Linked variants and controlled classifications](../evidence/intel-1.0.10072.1125/vector-induction-roots.json)

## Reconstruction 656 · Which uses of two counters the driver accepts

The counter-use check now starts with all the recognized header
counters and derives their consumers from the decoded register graph.
Intel publishes the entire set of counters and updates only when the
consumer and loop-exit checks succeed. With two recognized counters,
an exit compare can read either update. A copy of either merged
counter before its increment makes the check publish two empty sets.
Copying the updated value after the increment passes.

Fifteen linked variants reached this check through the original driver.
Seven passed and eight failed. Two separate indexed loads of the same
counter passed. Using the counter as store data failed, including when
the same instruction also used it as the index. Intel scans backwards
from the exit branch for an integer CMP. A TEST between a CMP and the
branch left the earlier CMP subject to the check. An unrelated CMP
failed, a CMP reading either update passed, and a TEST without a CMP
required no comparison with an update.

Two additional linked images used the same effective address with R12
as its base and RBX as its index. The driver's earlier memory-base
filter rejected both. Running just the counter-use check on those
graphs showed that the ADD updating R9 may read R12 as an address
base. An ordinary load reading R12 as the base failed. The exemption
therefore applies to any recognized update in the loop.

Across the fifteen driver checks and two isolated checks, the model
matched all seventeen decisions, 29 counter-use queries, 16 compare
operand checks and both sets of published values. The eight successful
checks each published R12, R9 and their two update instructions.
[Counter-use and exit checks](../reference/vector_counter_uses.py) · [Original driver and isolated comparisons](../tools/audit_intel_vector_counter_publication.py) · [Reader identities, compare results and published sets](../evidence/intel-1.0.10072.1125/vector-counter-publication.json)

## Reconstruction 657 · Predicting which selected loops reach lowering

Ten linked x64 Windows images went through the original vectorizer
driver. The reconstruction predicted all 34 filter returns in order,
including the first rejection in each of the six loops Intel removed.
Four loops reached the branch into lowering. The images use an indexed
numerical loop with three calls per iteration to the same helper. All
sixteen loads in the helper use the instruction pointer as their base.
The caller's memory bases were checked against definitions recovered
from its decoded instructions.

Three images stopped before the last filter. A load based on the
loop counter failed the memory-base check. Copying that counter before
its increment failed the counter-use check. Reading a callee result
after the loop failed the output check.

The seven remaining images show what makes a value carried between
iterations disqualify a loop. Intel skips recognized counters and
merges whose incoming values are identical. For the other merges it
requires both a definition in the loop and a consumer in the loop to
reject the candidate. Copying R9 before overwriting it rejected the
loop. Copying R9 after the overwrite passed. A second recognized
counter passed. With two unrecognized accumulators Intel stopped at
R10. Repeating this filter on the same seven graphs with an empty
counter set changed all four survivors into rejections at R12. The
reconstruction matched all 32 definition and consumer queries across
the driver and isolated runs, including the returned value identities.

This comparison also corrected block ownership for fallback call
results in the register-use graph. Replaying checkpoint 652 confirmed
that all 120 such definitions belong to their call's block and carry
the native flags for a terminal, non-entry value. The ten-image
comparison covers the full filter sequence with this RIP-relative
helper. Checkpoint 658 tests how early the default driver rejects a
callee that also loads through an argument pointer.
[Selected-loop filters](../reference/vector_loop_filter.py) · [Loop-carried value check](../reference/vector_carried_values.py) · [Original driver comparison](../tools/audit_intel_vector_carried_filter.py) · [Per-image decisions and query order](../evidence/intel-1.0.10072.1125/vector-carried-filter.json)

## Reconstruction 658 · Where Intel stops screening a numerical helper

The compiled-image comparison in checkpoint 631 used the number of
RIP-relative loads to predict whether a helper qualified. That shortcut
gave the right answers for its six images and would admit other helpers
that Intel rejects. The reconstructed screen now reads the decoded
instructions, control-flow graph, opcode flags and resolved data
references. The call, return, load and store flags from upstream LLVM
19 matched the pinned DLL for all 19,817 opcodes.

| Change to the helper | Original default driver |
| --- | --- |
| Read through a register before, between or after sixteen constant loads | Rejected at the pointer load. The scan had collected zero, eight or sixteen constants respectively. |
| Store a byte, update a byte in memory or push a register after eight loads | Rejected at the writing instruction with eight constants collected. |
| Compute an address with LEA using a register or the instruction pointer | Both helpers qualified and both callers reached lowering. |
| Add an integer load of the first constant after fifteen float loads | Qualified with sixteen entries at fifteen distinct addresses. The caller reached lowering. |
| Add the same integer load after sixteen float loads | Rejected with seventeen entries. |
| Introduce an acyclic branch or a cycle | The three-block branching helper qualified. Its caller failed the later output check. The three-block cyclic helper was rejected before its memory scan. |
| Call a second numerical helper | Rejected during the initial call scan. A seeded replay confirmed that this return preserved the previous list of constants. |

Across seventeen linked Windows images, the reconstruction agreed on
all 47 driver scans and seventeen separate scans initialized with a
previous list. It matched all 1,864 instruction visits in the memory
scan, every stopping instruction and the order and contents of each
returned constant list. Eleven images stopped before any register lift.
Six reached the loop filters. All 22 filter returns matched, with four
callers reaching lowering. This distinguishes the default selection
path from checkpoint 204's isolated check of callee addresses against
caller snapshots. The original six-image and ten-image comparisons
still reproduce their prior reports byte for byte.
[Callee screening](../reference/vector_callee_selection.py) · [Compiled driver comparison](../tools/audit_intel_vector_callee_screen.py) · [Per-image results and constant lists](../evidence/intel-1.0.10072.1125/vector-callee-screen.json)

## Reconstruction 659 · A helper decides whether a second loop widens

Six linked Windows images contained the same two callers. Each caller
has a numerical loop that calls a helper three times, followed by a
separate loop that reads floats. The comparison verified that each
caller's machine code matched across all six images after accounting
for the three relative call displacements. The helper was the variable.

Four helpers qualified. These were the original sixteen-load helper,
two helpers with an extra LEA, and a helper with fifteen float loads
and an integer load that reread the first address. In each case Intel
selected both loops, then dropped the first because its input pointer
advances inside the loop. When the second loop's last float had no
consumer after the loop, Intel widened its read to eight floats and
emitted a 275-byte caller. When the caller stored that float after the
loop, the output check retained scalar execution and the caller was
163 bytes.

The other two helpers added a seventeenth constant load or a load
through the current input pointer. Intel stopped before selecting
either loop. It emitted a 157-byte scalar caller for the unused-result
case and 163 bytes for the stored-result case. The different outcomes
for the 157- and 275-byte versions came from changing the helper alone.

The reconstruction started with the decoded helper and caller. It
matched all 16 candidate entries, all 36 reached filter returns, four
widened loops and 108 blocks with their outgoing profiles. With each
of the twelve callers placed twice, all 4,784 emitted bytes matched.
The source and reconstructed entries ran 9,504 times on an x86-64
host across four alignments and lengths zero through 65. All return
values, output bytes and checked registers matched. In 224 executions
the final eight source floats were still visible together in YMM0.
For the mixed integer and float helper the numerical oracle accounted
for fifteen floating-point additions per call. This emission comparison
used the register assignment already measured for the RSI input and
R10 bound, and verified the native save list. Derived assignments for
other register layouts and general lowering are separate work.
[Selection through emission](../tools/audit_intel_vector_sibling_callee_emission.py) · [Read-loop lowering](../reference/vector_read_loop.py) · [Per-caller decisions, profiles, code hashes and execution results](../evidence/intel-1.0.10072.1125/vector-sibling-callee-emission.json)

## Reconstruction 660 · From virtual read-loop instructions to physical registers

The reconstructed lowering now constructs the complete machine-instruction
graph that Intel hands to register discovery for an admitted indexed
float read. A small loop keeps its scalar path. A larger loop enters a
setup block that computes the largest multiple of eight, followed by an
eight-float read and a scalar tail when needed. Before allocation there
are four new blocks and six integer temporaries. Intel's packed equality
branch initially names the packed block itself. Its first CFG edge
already leads to the join. The final branch repair uses the CFG and
places the encoded jump correctly. The initial 32-bit clear also carries
the RDX operand until rewriting selects EDX.

Six qualifying Windows images varied the input and bound registers
and the registers the caller reads after the loop. Every opcode,
operand, source location, block count and ordered edge weight matched
at allocator entry across 66 blocks and 482 instructions, including
144 generated instructions. The reconstructed allocator chose all
36 physical bindings. With the original caller, RDI held both the
remainder and the scalar resume index. Keeping eight registers live
split those roles between RBX and R14. Keeping twelve live moved them
to R13 and RBP. The corresponding callers were 275, 328 and 377 bytes.
A seventh image changed only the helper and kept both callers scalar.
Each image also included a caller that stored the last scalar result.

Across the fourteen callers and two placements apiece, all 6,738 output
bytes matched Intel. All 11,088 executions matched their expected
return values, output memory and vector lanes on the AVX2 host. The
physical assignments now come from the allocation model. Its
live-interval inputs still use Intel's lifted statement positions and
terminal-use graph. Those inputs are the next dependency to reconstruct.
[Virtual and physical lowering](../reference/vector_read_loop.py) · [Boundary and emission comparison](../tools/audit_intel_vector_virtual_read.py) · [Per-caller register choices and execution results](../evidence/intel-1.0.10072.1125/vector-virtual-read.json)

## Reconstruction 661 · Choosing registers from the decoded caller

The reconstruction now predicts the physical assignment and save list for
an admitted indexed float read before running the original vectorizer. It
uses the decoded scalar caller and helper, the virtual instructions from
checkpoint 660, and the static x86 register classes and instruction
descriptors. The DLL supplies the comparison after the prediction.

Intel preserves the scalar caller's existing merge nodes as it inserts
four blocks. At each of the four edge splits it refreshes the register
state. A fifth refresh sees the completed graph. The five calls see
zero, zero, two, sixteen and twenty-four generated instructions. The
nine widened callers retained all 54 original merge nodes at the same
addresses in their respective runs. The model seeds the new graph from
the settled source values and derives the merge order and the
register-use information consumed by the allocator. Rebuilding the
finished graph as a fresh function gave a different merge count in the
baseline caller.

Across nine widened callers, the comparison matched 117 merge
statements, every block's allocator positions, all 2,027 live intervals,
all 36 preservation regions and all 54 physical choices. With 13, 14
and 15 extra live general-purpose registers, the second register search
supplied one, three and five choices respectively. The resulting
callers were 378, 380 and 386 bytes. The save lists matched in full,
including their order.

Ten linked Windows images included twenty callers and both scalar
controls. At two placements apiece, all 10,256 emitted bytes matched.
All 15,840 host executions passed. This comparison covers the
zero-start, unit-stride indexed float read. All nine widened callers
found physical registers in one of the two searches.
[Source-driven register allocation](../reference/vector_read_allocation.py) · [Native refresh, interval and execution comparison](../tools/audit_intel_vector_read_allocation.py) · [Per-caller results](../evidence/intel-1.0.10072.1125/vector-read-allocation.json)

## Reconstruction 662 · What the allocator records when registers run out

Intel's x86 allocator considered fifteen general-purpose registers and
sixteen SIMD registers in the pinned build. With mutually overlapping
virtual live ranges, fifteen integers and sixteen vectors all received
physical registers. A sixteenth integer or seventeenth vector exhausted
both searches in its class.

For a spill, Intel scans the interfering neighbors for the first unused
nonnegative number. The value subsequently written to the virtual
register record is the **index of the current allocation group**. In
the normal integer-then-vector group order, three overlapping integer
spills found free numbers 0, 1 and 1. All three records held 0. Three
overlapping vector spills each found 0 and each record held 1. Reversing
the groups or inserting an empty group moved the stored numbers with
the group positions. The highest stored group plus one determined the
extent in the allocator state. Identifying any resulting stack address
requires following these fields into the downstream rewrite.

The comparison ran the original allocator from a linked caller and
supplied controlled interference graphs at its entry. Across twelve
cases the model matched all 4,282 physical candidate visits, 310
physical assignments, 41 spill records and 938 neighbor comparisons.
In 33 spill records the number found by the neighbor search differed
from the stored group. The comparison also checked the physical
assignment sets for both classes and the extent after every case.
[Register and spill selection](../reference/vector_register_coloring.py) · [Original allocator comparison](../tools/audit_intel_vector_register_spills.py) · [Class order, searches and spill records](../evidence/intel-1.0.10072.1125/vector-register-spills.json)

## Reconstruction 663 · Choosing a physical register alias by width

The x86 builder scans the input register's overlapping aliases in
ascending register-number order. It selects the first alias whose byte
width equals the requested bit width divided by eight, rounded down.
When the scan exhausts the aliases, the builder returns its input
register. Virtual IDs pass through. This distinguishes two possible
byte choices for RAX. A request for eight bits from RAX selects AH.
The same request from AL selects AL. Starting from XMM3, requests
for 256 and 512 bits select YMM3 and ZMM3.

The upstream LLVM 19 register catalogue matched the original alias sets
and stored widths for all 387 numbered physical registers and the zero
entry. Across 37 requested widths and six additional register-ID
controls, all 14,578 calls matched the original selector. There were
507 cases with more than one matching alias. The read-loop allocator
now takes its physical aliases and widths from LLVM.

Three linked Windows images exercised scalar destinations XMM0, XMM3
and XMM5. For each, one caller consumed the last float after the loop
and a second caller allowed the packed read. The comparison observed
185 calls to the original width selector while compiling the three
widened callers. All 2,830 emitted bytes matched across twelve
placements. All 4,752 hardware executions passed, including 168
observations of eight source floats in the selected YMM register.
[Width selector](../reference/vector_registers.py) · [LLVM catalogue, original compiler and hardware comparison](../tools/audit_intel_vector_register_width.py) · [Alias and caller results](../evidence/intel-1.0.10072.1125/vector-register-width.json)

## Reconstruction 664 · Eight-lane floating-point arithmetic from a scalar loop

Intel widened a scalar indexed float load and the instructions that
used it within the same loop. The reconstruction now follows those
register dependencies through add, multiply, subtract, move, two forms
of fused multiply-add and divide. Both fused instructions read and
overwrite the accumulator in YMM4. Intel records the floating-point
control register MXCSR as an input on the arithmetic instructions.
The encoder checks those implicit reads against LLVM's x86 instruction
descriptions and emits the explicit machine operands.

The comparison used five independently linked Windows images, each with
two callers. Four callers widened. All five callers that stored the final
scalar result after the loop stayed scalar. Adding one input-pointer load
to the earlier helper kept the fifth pair scalar even though its caller
instructions matched those in a widened example. Across twenty placements,
the reconstruction matched all 5,056 emitted bytes. The four widened
callers also matched the original's 18 packed arithmetic and move
instructions and 844 register live intervals.

All 7,920 hardware calls passed for lengths zero through 65 at four
input alignments. The check read back 224 complete eight-lane results
and compared their bits with independently calculated values. In the
fused sequence, 52 of the 260 input positions gave a different final
result when the multiplications and additions were rounded separately.
At length 16 with aligned input, lane 1 of the final vector held
`0x4081c917` for input `0x3f416c0e`. Separate rounding gives
`0x4081c918`.
[Indexed float lowering](../reference/vector_read_loop.py) · [Original compiler and hardware comparison](../tools/audit_intel_vector_float_arithmetic.py) · [Per-caller code matches and floating-point results](../evidence/intel-1.0.10072.1125/vector-float-arithmetic.json)

## Reconstruction 665 · Indexed float operands, broadcasts and SIMD register saves

Intel keeps the memory operand on a multiply when it advances with the
loop index. A four-byte displacement survived widening, so each lane
multiplied its input by the next array element. For a fixed address Intel
loaded one float with `VBROADCASTSS` inside the packed loop and supplied
that register to multiply, add, min, max or fused multiply-add. In a
loop that used the same coefficient twice, Intel emitted two broadcasts
from the same address. The allocator reused register 2 for both.

Reading XMM1 and XMM2 before the loop changed the save list for a
two-broadcast clamp. The allocator assigned the temporaries to ZMM1
and ZMM2, and Intel saved the 256-bit YMM1 and YMM2 aliases. On both
paths into the region, it reserved 32 bytes per register and stored the
full vector with an unaligned move. Both exits reloaded YMM2 then YMM1
and released the stack space. The reconstruction matches these
instructions and the order in which Intel creates register merges. At
the fourth refresh the scalar continuation already had merges for RSP
and RAX. The fifth added the two SIMD merges ahead of them.
Applying a single refresh to the completed graph placed those merges
in a different order. The model now follows both updates and preserves
reads after a local write when the same definition also arrives on the
loop's backedge.

Seven linked Windows images compared a caller eligible for widening
with a caller that stored the last scalar result. All seven pairs
matched Intel's choice. The comparison covered three indexed multiplies,
ten broadcasts, 1,415 live intervals and 7,110 matching machine-code
bytes at 28 placements. All 11,088 hardware calls passed at lengths
zero through 65 and four alignments. They included 392 checks of a
complete eight-lane result. The displaced reads used an extra input
element whose value was included in the independent calculation.
[Float-loop lowering](../reference/vector_read_loop.py) · [Register allocation](../reference/vector_read_allocation.py) · [Original compiler and hardware comparison](../tools/audit_intel_vector_float_memory.py) · [Per-caller operations, saves and results](../evidence/intel-1.0.10072.1125/vector-float-memory.json)

## Reconstruction 666 · Register ordering beyond 32 virtual values

Intel starts each register class in ascending virtual-register order.
Through 32 entries it uses insertion sort. At 33 entries it partitions
around the median of the first, middle and last values. Starting at 42
it samples nine values to choose the pivot. Each partition reduces the
remaining budget to half plus a quarter, with both terms rounded down.
Exhausting that budget on a range larger than 32 selects heapsort.
The reconstruction now uses the same sorting implementation for register
allocation and function layout. Its previous register-specific cutoff
rejected classes larger than 32.

The ordering matters when register pressure is high. For two values with
the same number of live intervals, both tight on available registers, one
can have more interfering neighbors and fewer physical exclusions. The
comparator can then give neither value priority over the other. The pivot
and partition rules determine their positions in the final order.

We replayed the original sorter on 34 integer and SIMD groups whose
priority inputs came from intersecting live intervals. All 1,688 output
positions matched, including 1,646 that moved from their initial positions.
The inputs contained 5,189 pairs with competing priorities. Intel executed
37 partitions, 24 with nine-value pivot sampling. Two separate 65-value
controls started with a zero budget and reached the heap path. A fresh
replay of the earlier HFSort layout audit also reproduced its saved result.
[Register priority](../reference/vector_register_interference.py) · [Shared sort](../reference/msvc_sort.py) · [Original DLL comparison](../tools/audit_intel_vector_register_order.py) · [Per-group orders and observed sort paths](../evidence/intel-1.0.10072.1125/vector-register-order.json)

## Reconstruction 667 · Register reuse in long packed arithmetic loops

Five linked Windows images put 32, 33, 41, 42 or 65 dependent additions
and multiplications in a loop. Each operation reads one of five fixed
coefficient addresses. Intel widened the caller whose final scalar value
was unused in every image. The paired caller stored that value after the
loop and remained scalar in all five. The longest widened caller was
1,245 bytes at the lower placement.

Each coefficient use got a distinct virtual register. The first broadcast
used physical register 1, which then held the running arithmetic result.
All subsequent broadcasts used register 2. The 65-coefficient loop thus
used two physical SIMD registers for 65 broadcast temporaries. Its sort
selected nine values for the pivot, then finished two ranges of 32 by
insertion. All 213 broadcast assignments and 1,584 live intervals agreed
with the source-based reconstruction across the five images.

The comparison matched all 12,880 machine-code bytes at 20 placements.
On an x86-64 host, 7,920 calls to the source and reconstructed Windows
functions passed for lengths zero through 65 across four alignments.
All 280 final-vector comparisons used eight distinct expected lane values
computed with binary32 rounding at each source operation.
[Linked caller comparison](../tools/audit_intel_vector_long_broadcasts.py) · [Assignments, code hashes and hardware results](../evidence/intel-1.0.10072.1125/vector-long-broadcasts.json)

## Reconstruction 668 · Widening bitwise masks mixed with float arithmetic

When a loop uses the bits of a single-precision result, Intel widens
`vandps` to `vpand`, `vorps` to `vpor` and `vxorps` to `vxorps`.
Each emitted operation has three 256-bit vector operands. The arithmetic
producing its inputs retains its own floating-point status operand where
applicable. In a caller combining a coefficient multiply, a doubled input
and three logical operations, Intel kept the AND in YMM3, the XOR in YMM4
and combined them with an OR into YMM5.

Seven independently linked Windows images compared an eligible caller
and one that used the final scalar value. All fourteen widening decisions,
1,407 live intervals and 6,796 emitted bytes at 28 placements matched the
original. All 11,088 hardware calls passed, including 392 complete vector
results. The comparison used the raw bits of each lane. XOR of a value
with itself produced positive zero for all 260 input positions. XOR of a
value with its negation produced `0x80000000` for all 260. The scaled-XOR
case produced 114 subnormal results across the same four alignments.
[Packed operation lowering](../reference/vector_read_loop.py) · [Original compiler and bitwise oracle](../tools/audit_intel_vector_logical_arithmetic.py) · [Per-caller instructions, bytes and hardware results](../evidence/intel-1.0.10072.1125/vector-logical-arithmetic.json)

## Reconstruction 669 · Hoisting register coefficients out of the packed loop

When an input register has a single reaching definition outside the
loop, Intel broadcasts its low float into the corresponding YMM register
during packed-loop setup. Two uses of the same coefficient shared that
broadcast. With two coefficients, Intel emitted broadcasts in first-use
order, YMM5 followed by YMM4, even though the source defined register 4
first. A coefficient loaded in the preceding numerical loop also reached
this path. In the mixed case Intel hoisted the register coefficient and
kept the fixed-address memory broadcast inside the loop.

The register ID in the broadcast depends on the instruction that last
wrote the coefficient. A scalar load produced a YMM5 destination and an
XMM5 source. A 256-bit load produced YMM5 in both operand fields before
encoding. That input had eight distinct values. The reconstructed loop
multiplied every lane by lane zero, including on inputs where using the
other seven lanes would have changed every corresponding product. When
a scalar load overwrote a packed definition, Intel used the newer XMM
source and its coefficient. The reconstruction derives these choices
from the scalar register-value graph.

Across eight linked Windows images, Intel and the reconstruction agreed
on all sixteen widening decisions, nine hoisted broadcasts, 1,675 live
intervals and 7,856 emitted bytes at 32 placements. All 12,672 hardware
calls passed, including 448 comparisons of a complete eight-lane result.
[Register-source selection and hoisting](../reference/vector_read_loop.py) · [Linked caller and hardware comparison](../tools/audit_intel_vector_register_coefficients.py) · [Per-caller broadcasts and execution results](../evidence/intel-1.0.10072.1125/vector-register-coefficients.json)

## Reconstruction 670 · Integer lane operations and shared constant setup

Intel widens a scalar `vmovd` from XMM into a general-purpose register
by copying the eight lanes into a virtual SIMD register. Moving the bits
back to XMM copies them to the corresponding YMM destination. Between
those transfers Intel used packed 32-bit addition, AND and logical shifts.
It kept shift counts in the instructions. For addition and AND it loaded
the 32-bit constant into a general-purpose register, moved it into a SIMD
register and broadcast its low 32 bits during loop setup. Two adds of three
shared a single broadcast in YMM1, recorded under the ZMM1 register ID. An add of minus three materialized
`0xfffffffd`. In a separate caller the sign mask fed a floating-point add
in the same packed loop.

A live integer result changed the widening decision. With the temporary
in EBX, Intel widened a mask followed by an add. With the temporary in
EDX, an existing `testq` after the loop read RDX. Intel rejected the loop
at the output-use check in both callers. The reconstruction follows this
32-bit-to-64-bit register alias when checking the source result.

Nine linked Windows images compared eighteen callers. All eight widening
decisions and ten scalar decisions matched. This covered sixteen packed
bit transfers, ten packed integer operations, six hoisted constants and
1,614 live intervals. All 9,080 emitted bytes matched at 36 placements.
The 14,256 hardware calls included 448 complete eight-lane results. A
right shift by 31 produced the exact word `0x00000001` for 88 negative
inputs and zero for 172 positive inputs. Each image comparison runs in
its own worker process so the emulator releases its native allocations.
[Integer operation lowering](../reference/vector_integer_recipes.py) · [Register assignment](../reference/vector_read_allocation.py) · [Original compiler and hardware comparison](../tools/audit_intel_vector_integer_lanes.py) · [Per-caller instructions, constants, decisions and results](../evidence/intel-1.0.10072.1125/vector-integer-lanes.json)

## Reconstruction 671 · Implicit EAX arithmetic in complete read loops

Intel widened the accumulator forms of 32-bit add, AND and OR inside
an indexed read loop. Their scalar encodings identify EAX implicitly.
The reconstruction now follows the value in EAX from the SIMD-to-integer
transfer through each operation and back to the SIMD result. Intel put
the broadcast constant in the first source of each packed instruction.
A short add with an explicit EAX operand put it in the second source.
Both orders occurred in the same compiled loop.

When an add and an OR both used `0x10101`, Intel broadcast that word
once and reused YMM1 for both operations. A second caller alternated
short adds, a sign mask and an OR. The two short adds shared their
broadcast across the intervening operations.

Changing only the loop index from R11 to R8 exposed the index-restore
behavior from checkpoint 646. Intel saved R8 and its emitted caller
returned zero for an input length of 16. At both placements the
reconstruction reproduced all 387 Intel bytes. The default corrected
restore produced 393 bytes at each placement and returned 16. It
passed the return, stored count, output memory and lane checks across
input lengths zero through 65 at four alignments.

Across six linked Windows images, Intel and the reconstruction widened
six read loops and kept six scalar. All 6,436 emitted bytes matched at
24 placements. The comparison covered nine implicit operations, four
explicit short adds, ten hoisted constants and 1,230 live intervals.
The 9,504 hardware calls included 336 complete eight-lane results. The
two R8-indexed packed placements ran with the corrected restore.

[Loop lowering](../reference/vector_read_loop.py) · [Original compiler and hardware comparison](../tools/audit_intel_vector_accumulator_lanes.py) · [Scalar encodings, allocated operands and per-placement code hashes](../evidence/intel-1.0.10072.1125/vector-accumulator-lanes.json)

## Reconstruction 672 · Register exhaustion in linked arithmetic loops

The Intel compiler widened nine read loops built from ordinary scalar
integer additions. Each distinct addend required a broadcast that
remained live inside the eight-lane loop. Fourteen distinct addends
fit this caller. The fifteenth produced the first SIMD spill record.
Sixteen and eighteen distinct addends produced two and four records.
Reversing sixteen addends moved the spills to the last two constants
in the new order. Eighteen adds of one constant and twenty-eight adds
cycling through fourteen constants both fit.

The reconstruction derived the intervals, register groups and spill
decisions from the decoded Windows images. Across the nine callers
it matched all 2,640 live intervals, 2,574 register candidate visits,
409 physical assignments and nine spill records. All nine records held
group one, the neighbor searches found zero, and the allocator recorded
an extent of two in each of the four affected callers.

After allocation, the original driver read each spill group once while
copying the allocation records. The following operand walk looked up the
assigned physical register for uses and definitions. Five callers
completed that walk. In the four affected callers the trace stopped at
the first definition requiring an unavailable physical register. By that
point the walk had added no instruction rows and made no additional read
of the spill group or its extent. A spill stack address and a reload or
writeback sequence remain unverified.

[Source-derived allocation](../reference/vector_read_allocation.py) · [Original allocator and operand-walk comparison](../tools/audit_intel_vector_constant_pressure.py) · [Per-image allocation and field reads](../evidence/intel-1.0.10072.1125/vector-constant-pressure.json)

## Reconstruction 673 · Register-save frames at the SIMD pressure limit

Intel saved the incoming values of registers that it reused for packed
constants. Each YMM save reserved 32 bytes and stored the entire
register at the stack pointer. Each restore loaded 32 bytes and released
the slot. The two incoming paths used the same save order. Both outgoing
paths restored the registers in reverse order. The packed loop body
performed its indexed read and arithmetic without a stack access.

| Addends in the read loop | SIMD registers saved | Region frame |
| --- | --- | ---: |
| One distinct value, used once or eighteen times | None | 40 bytes |
| Six distinct values | YMM6–YMM7 | 104 bytes |
| Thirteen distinct values | YMM6–YMM14 | 328 bytes |
| Fourteen distinct values, used once or twice apiece | YMM6–YMM15 | 360 bytes |
| Fourteen distinct values with an earlier read of YMM1 and YMM2 | YMM1–YMM2 and YMM6–YMM15 | 424 bytes |

All five frame sizes include five 8-byte integer register saves.
The integer division in packed setup temporarily used another 16 bytes.
With the earlier reads, peak depth was 440 bytes. Each of these callers
had a physical register for every temporary.

Seven linked Windows images produced seven widened and seven scalar
callers. All 15,412 emitted bytes matched across 28 placements. Direct
disassembly checked 172 vector stack stores and 172 loads. On hardware,
the test seeded every lane of YMM6 through YMM15 with a distinct word
and recorded each returned register in a separate output buffer. All
110,880 full-register checks passed across 11,088 calls. Of these,
2,296 checked registers used for constants on inputs ending in a full
packed iteration. All 392 eight-lane arithmetic results also matched.

[Frame and final instruction comparison](../tools/audit_intel_vector_pressure_frames.py) · [Hardware register checks](../tools/audit_intel_compiled_sibling_loads.py) · [Per-image frames, placements and execution results](../evidence/intel-1.0.10072.1125/vector-pressure-frames.json)

## Reconstruction 674 · Which allocation fields determine the register-save frame

In six linked numerical callers, Intel built the save list from two inputs.
It preserved the registers required by the selected region, then added the
physical registers assigned to temporaries unless their first access
exempted them. It chose the stack-width alias for each SIMD register and
sorted the resulting register IDs. The reconstruction predicted all 57
list entries and all 228 saves and restores at the two entries and two exits.

The two fourteen-constant loops each had 49 temporaries and used the same
set of physical registers. Adding an earlier read of YMM1 and YMM2 removed
their exemption, which accounts for the additional 64 bytes
in checkpoint 673. Conversely, on the loop with fourteen live integer
inputs, six temporaries used only RAX, RBP, RCX and RSI. The region required
nine integer registers, including RCX. RAX was exempt. The resulting frame
saved eleven integer registers.

The allocation records were observed from the allocator's return to the
start of their teardown. Intel copied each of the 148 virtual-register
records twice. Each copy read both the physical assignment and the group
field. The operand walk read the original physical assignments 420 times.
The save-list pass read each copied physical assignment once. Across the
296 copies, traced through the return from each copy's destructor, there
were zero reads of the copied group. There were also zero reads of the
allocator's group extent. Every temporary in these six callers had a
physical assignment. The stack destination of a temporary that exhausts
both register searches remains open.

[Original allocation field trace](../tools/audit_intel_vector_frame_inputs.py) · [Reconstructed save selection](../reference/vector_register_saves.py) · [Per-caller field reads, exemptions and saved registers](../evidence/intel-1.0.10072.1125/vector-frame-inputs.json)

## Reconstruction 675 · Widened register copies and independently updated values

Intel widened a 32-bit integer register copy inside a numerical read loop
by assigning the copy its own virtual SIMD register. In a copy-only chain,
the allocator put both values in YMM1 and kept the move from YMM1 to itself.
When the loop added five to the copy and shifted the original to extract
its sign, the two values occupied YMM3 and YMM2. In a third loop, both
values used the same broadcast of three. Another loop copied the result
back before a later add. XOR of the old and new values produced a nonzero
word on all 260 input positions. An exit read of RBX kept the integer
update loop scalar.

Two encodings of a move from XMM0 to XMM3, `c5 f8 28 d8` and
`c5 f8 29 c3`, produced the same packed move from YMM0 to YMM3.
The Intel opcode table distinguished the two encodings of a move from
R11D to EBX. Its 32-to-256-bit lookup returned a packed integer move
for `44 89 db` and zero for `41 8b db`.

Across seven linked Windows images, the original and reconstruction
widened six loops and kept eight scalar. They agreed on 18 packed
register copies, 1,199 live intervals and all 6,932 bytes emitted at
28 placements. All 11,088 hardware calls passed, including 336 complete
eight-lane results.

[Register-copy lowering](../reference/vector_read_loop.py) · [Linked callers and encoding comparison](../tools/audit_intel_vector_register_copies.py) · [Allocated operands and hardware results](../evidence/intel-1.0.10072.1125/vector-register-copies.json)

## Reconstruction 676 · Signed conversion and the rounding source selected by Intel

Intel has a separate x86 builder for signed 32-bit integer-to-float
conversion and scalar rounding. Both scalar opcodes failed the main
membership test. Two further classifiers returned zero, then the caller
passed the resolved arguments, a fresh destination and the vector width
to the method at `0x3a6e00`. At 256 bits it emitted `vcvtdq2ps` for
signed conversion and `vroundps` for rounding. Two other scalar forms
reached the same method. For the reverse integer copy and the shift with
an implicit count of one, the method returned with the output instruction
still empty. Those traces ended before the caller used that output.

The conversion read its second resolved argument. Rounding read the first
argument and the immediate. For scalar `vroundss`, the first register
supplies the upper lanes and the second supplies the number to round.
When they differed, Intel's packed instruction rounded the upper-lane
source. A loop that doubled 0.75 and rounded down returned 1 in the scalar
calculation. Intel's packed loop returned 0 for that lane. Giving both
operands the doubled value restored agreement.

In a signed-conversion loop, XMM5 supplied the scalar instruction's
upper lanes and the integer register supplied the value to convert.
Intel broadcast XMM5 before entering the packed loop even though the
conversion used only the integer input. When execution resumed in the
scalar tail, the subsequent register copy retained three lanes from the
broadcast. All 1,200 upper-lane words across 400 tail exits matched the
preceding numerical computation. Predicting the full words required
rounding after each volatile addition in the helper.

The reconstruction uses the scalar value operand by default and retains
Intel's operand choice for exact replay. Both corrected placements were
303 bytes. The register allocator changed the rounding instruction from
`vroundps ymm2, ymm0, 1` to `vroundps ymm1, ymm1, 1` and updated its
following register copy. The scalar and Intel packed calculations differed
at 141 of 260 input positions. The corrected code passed all 528 hardware
calls, including 56 complete eight-lane results. Across both placements,
244 of those lane checks distinguished the two calculations.

Eleven linked Windows images reached the special builder. Nine continued
through full emission, with nine widened callers and nine scalar controls.
The reconstruction matched all 8,622 bytes at 36 placements and all 1,775
live intervals. The Xeon host executed 14,256 source and exact-replay
calls, including 504 complete eight-lane results. The two independently
allocated corrected placements were checked in addition to that total.

[Conversion and rounding recipes](../reference/vector_special_recipes.py) · [Full callers and source-correct hardware comparison](../tools/audit_intel_vector_special_arithmetic.py) · [Native arguments, instructions, placements and results](../evidence/intel-1.0.10072.1125/vector-special-arithmetic.json)

## Reconstruction 677 · Following a missing register into constant setup

In four linked loops with more simultaneously live constants than Intel
could assign, the first affected instruction moved an integer constant
into a SIMD temporary. This move precedes the broadcast and the packed
addition. The definition walk requested a 32-bit register alias.
The original x86 selector received 65535 and returned 65535. At that
return, the lifted definition held the unassigned value and the machine
instruction still named its original virtual register. The spill group
had supplied neither a physical register nor a stack operand. The
trace ends at that selector return. Intel's final disposition of these
four callers remains open.

For 377 fully assigned definitions, the same walk called the selector
twice, once for the lifted definition and once for the machine operand.
Both results matched the reconstructed width selection and both
destination fields. The four incomplete definitions brought the total
to 758 observed returns. A 32-bit request on an assigned ZMM root kept
that root when its overlapping SIMD registers had no four-byte alias.

The reconstruction now retains the source loop when a register class
runs out. Its two placements for each of the four affected images matched
all 1,856 original scalar bytes after relocating the three helper calls.
The three loops that fit still widened, including 28 additions cycling
through fourteen constants. Their six placements matched all 5,800 bytes
from Intel's writer. Source, scalar fallback and packed callers passed
5,544 hardware calls in total, including 168 complete eight-lane results.

[Source-based lowering](../reference/vector_read_allocation.py) · [Width and output comparison](../tools/audit_intel_vector_pressure_lowering.py) · [Per-image results](../evidence/intel-1.0.10072.1125/vector-pressure-lowering.json)

## Reconstruction 678 · Truncating float-to-integer conversion through complete callers

Intel lowered the scalar `vcvttss2si` to `vcvtps2dq` in four linked
Windows images. The scalar instruction drops the fractional part. The
packed instruction rounds according to MXCSR. With round-to-nearest-even,
for example, converting 1.5 yields integer 1 in a scalar iteration and
integer 2 in an Intel packed iteration. The conversion result survived a
change of register class, an integer addition, and a later conversion back
to float. A fourth loop kept two converted integers live at once and
subtracted their floating-point results.

The reconstruction uses the packed truncating instruction `vcvttps2dq`
by default. Exact replay uses Intel's opcode. For the four widened
callers and their four scalar controls, all 3,984 emitted bytes matched
Intel across 16 placements. Rebuilding each widened caller with
source truncation changed only its conversion opcodes. The two-conversion
caller needed two changes at each placement. The original register
allocation, instruction lengths and all other bytes matched.

All four MXCSR rounding modes ran on the Xeon host. The round-trip case
also used both signed zeros, subnormals, values at the signed 32-bit
limits, infinities and a quiet NaN with masked exceptions. Across the
four-mode comparison, 5,280 scalar calls, 10,560 Intel replay calls and
10,560 corrected calls passed. In 1,315 tested lane positions the two
packed calculations differed. They agreed at every tested position in
round-toward-zero mode. Every call restored the host's original MXCSR.

[Read-loop lowering](../reference/vector_read_loop.py) · [Linked callers and rounding-mode comparison](../tools/audit_intel_vector_truncating_reads.py) · [Machine code and hardware results](../evidence/intel-1.0.10072.1125/vector-truncating-reads.json)

## Reconstruction 679 · Independent calls change inlining and final function order

Two entry points in one linked Windows image reached the same leaf.
One went through the caller at RVA `0x1010`. The other called the leaf at
`0x1020` directly. Across ten workloads, 324 emulated entries supplied
the branch and fallthrough records. The packaged Intel trace agent and
compiler reader exchanged each profile and matched it to the image.

For this image, each entry through the caller contributed two samples
to the caller and one to the leaf. Each independent entry contributed
two to the leaf. The call instruction itself recorded one hit per caller
execution. With eleven caller executions, changing the independent
entries from four to five raised the leaf from 19 to 21 samples. Intel
then admitted the leaf and inlined it at the same eleven-hit call site.

| Caller executions | Independent leaf calls | Leaf samples before inlining | Leaf samples after inlining | First function in output |
| ---: | ---: | ---: | ---: | --- |
| 11 | 4 | 19 | Leaf omitted | Caller, with call to source leaf |
| 11 | 5 | 21 | 0 | Caller |
| 21 | 17 | 55 | 13 | Caller |
| 21 | 18 | 57 | 15 | Leaf |
| 24 | 19 | 62 | 14 | Caller |
| 24 | 20 | 64 | 16 | Caller, equal density |
| 24 | 21 | 66 | 18 | Leaf |

Inlining charged the caller's full block count against the leaf, down
to a minimum of zero. The 12-byte inlined caller and four-byte leaf
then occupied separate HFSort clusters when both had samples. At 21
caller executions the caller had 42 samples, or 3.5 per byte. The extra
independent call raised the leaf from 3.25 to 3.75 samples per byte and
moved its four bytes ahead of the caller in the emitted section. At 24
caller executions and 20 independent calls both functions had four
samples per byte. The lower-address caller came first in this tie.

The reconstruction matched Intel's function indices, code and fixups
at two output addresses for each profile, totaling 316 emitted bytes.
On x86-64 hardware the source and translated entries passed 19,988
return-value checks, including direct entry to the leaf in both orders.

[Windows assembly fixture](../tools/fixtures/independent_leaf_calls.S) · [Pass and writer comparison](../tools/audit_intel_independent_call_placement.py) · [Measured profiles, output bytes and hardware results](../evidence/intel-1.0.10072.1125/independent-call-placement.json)

## Reconstruction 680 · A surviving call changes target and direction at two profile thresholds

The leaf in this Windows image saves its argument to the first Win64
home slot, reloads it, adds seven and returns. Intel classified its
11-byte body as eligible only at a tail call. The ordinary caller kept
its call in all seven profiles. With twelve caller executions and four
independent leaf calls, the leaf's 20 samples left it out of translation.
One more independent call raised the count to 22. The writer then bound
the same call to the translated leaf. The graph kept the resulting
edge weight of 24 divided by 22, even though that ratio exceeds one.

With twelve caller executions, the HFSort call edge used the 24 samples
of the caller block. With 114 independent leaf calls the leaf had 240 samples.
Intel accepted the edge at exactly 10% and put the caller immediately
before the leaf. With 115 independent calls the ratio fell to 24/242.
Intel kept the clusters separate and placed the denser leaf first.
A second pair crossed the same boundary at 42/419 and 42/421. In both
orders the call instruction stayed four bytes into the caller.

The earlier independent-PE comparison had compared a locally bound
call against Intel's unrelocated section. The comparison now verifies
the zero displacement and relocation record at emission, then runs the
original DLL's runtime relocator and checks its patched bytes against
the reconstructed code. The caller-first instruction encoded a forward
displacement of five bytes. Leaf-first encoded a backward displacement
of 21 bytes. Execution reached the recorded target in each layout.

Across 14 placements, the reconstruction matched 340 emitted bytes
and all twelve local and two original-image call relocations. On x86-64
hardware the source and translated entries passed 13,676 return-value
checks and 54,704 checks of the four Win64 argument home slots. Direct
entry into the leaf wrote the argument in its first slot. Entry through
the caller preserved all four slots that the test reserved for it.

[Stack-using Windows fixture](../tools/fixtures/independent_stack_leaf.S) · [Default passes, linking and execution](../tools/audit_intel_surviving_call_placement.py) · [Measured calls, relocation records and home-slot results](../evidence/intel-1.0.10072.1125/surviving-call-placement.json)

## Reconstruction 681 · Code placement and unwind coverage in a saved Windows image

Six measured profiles from checkpoints 679 and 680 now run through the
static PE writer. The original reader indexed the unwind objects from
each input executable. Intel's exception writer consumed those objects
in the physical order selected by HFSort. The reconstruction matched
the code, copied unwind headers, metadata ranges and rebased addresses.

Each linked input had five source functions. Intel preserved their
five directory rows and renamed their section to `.pdata0`. It emitted
the translated code at RVA `0x9000` and the merged exception directory
at `0xa000`. The directory had six rows when only the outer caller was
translated and seven when both caller and leaf were translated. In the
stack-using fixture, shifting the leaf ahead of the caller moved the
leaf's coverage from `0x900e–0x901a` to `0x9000–0x900c`. The caller's
40-byte stack allocation followed the caller in both layouts.

At the end of directory emission, the PE entry point at RVA `0x8000`
still called the original caller and leaf in every image. Entering the
translated caller reached the original leaf, the translated leaf or an
inlined computation according to the profile. Checkpoint 336 covers a
later writer that applies queued branch edits.

All six 5,632-byte files matched the reconstructed file contents.
Reloading them from disk and executing the five source entries and
every translated entry on x86-64 hardware passed 10,520 return checks
and 42,080 checks of Win64 argument home slots. The preserved source
sections include both independent drivers.

[Measured images and directory comparison](../tools/audit_intel_profiled_call_image.py) · [Intel unwind object intake](../tools/audit_intel_retained_unwind_intake.py) · [Image fingerprints, call paths and results](../evidence/intel-1.0.10072.1125/profiled-call-image.json)

## Reconstruction 682 · Following translated calls back to their callers under Wine

Wine 10 loaded the six numerical Windows images from checkpoint 681.
Each file matched its recorded SHA-256. Its five source functions and
one or two translated functions ran directly on the host CPU through
the Win64 calling convention. All 40 entries returned the expected
value on seven inputs, including unsigned wraparound.

For the stack check, x86-64 emulation supplied the instruction pointer,
stack contents and return slots at each step of the recorded calls.
A Win64 test program placed those states on private stacks and called
the loaded `ntdll.dll` functions `RtlLookupFunctionEntry` and
`RtlVirtualUnwind`. Wine recovered the expected caller address, stack
pointer and eight nonvolatile integer registers on all 594 frame
transitions. The 348 starting states covered every instruction in
each image's function table. Sixty starting states had three frames.
The lookup also found the expected row or gap at all 152 range boundaries.

Ten observations started inside an original leaf that had to return to
a translated caller. Eight started inside a translated leaf with a
translated caller, spanning both physical function orders. The inlined
arithmetic returned without adding a leaf frame. These results cover
plain unwind records in Wine on Linux. Exception delivery on Microsoft
Windows remains open.

[Image reconstruction and observed stacks](../tools/audit_intel_profiled_call_unwind.py) · [Win64 lookup, unwind and execution](../tools/fixtures/check_profiled_call_unwind.c) · [Results by profile and file hash](../evidence/intel-1.0.10072.1125/profiled-call-unwind.json)

## Reconstruction 683 · Effective target limits on Intel’s shipped branch counts

Intel sets the default trial limit to three for both indirect calls and
jump tables. For ordinary measured counts, the call rule can select at
most **two** targets. The first must account for at least half of the
candidate count. Once it does, a second that accounts for 30% of the
original total also covers half the remaining count. Those two consume
at least 80%, leaving too little for a third. The jump-table rule can
select three because it requires 5% of the total and 30% of the remainder.

The 32 profiles in Intel’s installer contain 3,689,417 branch records.
Of 2,839,700 source addresses counted across those profiles, 148,638
had multiple observed destinations. The audit supplied each such site's
complete ranked counts to the DLL twice, once for each transfer type.
Intel’s own instructions summed each vector, read the initialized options,
applied the trial limit and selected the prefix. The reconstruction agreed
on all 90,523 distinct weight vectors.

| Targets selected | Call rule | Jump-table rule by destination |
| ---: | ---: | ---: |
| 0 | 37,467 | 12,827 |
| 1 | 69,568 | 21,594 |
| 2 | 41,603 | 74,861 |
| 3 | 0 | 39,356 |

The jump-table rule selected more destinations on 79,181 inputs.
For example, one shipped profile had counts of 183,699, 177,562 and
172,243 at one address. The call rule selected none and the jump-table
rule selected all three. The comparison supplies all sampled destinations
as available candidates after site admission. Identifying which rule Intel
used at a particular application instruction requires its matching binary.

The DLL uses unsigned 64-bit multiplication. Three equal weights of
122,978,293,824,730,344 selected zero call targets. Raising each by one
wrapped the first remaining-count multiplication and selected three.
The largest site total in the shipped comparison was 28,304,112.
All its percentage products fit.

[Native selector and corpus comparison](../tools/audit_package_promotion_thresholds.py) · [Per-profile matrices, inputs and arithmetic controls](../evidence/intel-1.0.10072.1125/package-promotion-thresholds.json)

## Reconstruction 684 · One call can spend another call’s promotion budget

Intel marks calls for promotion in descending order of their resolved
traffic. It spends the module’s 99% budget at that point. A marked call
can subsequently fail its individual frequency threshold. Its share
remains spent when the compiler reaches a later call.

Two source addresses from Intel’s shipped Oblivion Remastered profile
illustrate the effect. The first had three destinations with counts of
183,699, 177,562 and 172,243. The second had one with a count of 5,386.
The test supplied those original records to Intel’s reader and target
matcher. A three-call arithmetic program supplied the decoded instructions.
The interval counts, input code and symbol records stayed fixed. Only the
function-exclusion flags at the first site varied between the four rows.

| First site’s available targets | First site’s resolved traffic | Module budget | Sites marked | Inlined paths at first site | At second site |
| --- | ---: | ---: | --- | ---: | ---: |
| All three | 533,504 | 533,501 | First | 0 | 0 |
| Two less frequent targets | 349,805 | 351,639 | Both | 2 | 1 |
| Two most frequent targets | 361,261 | 362,980 | Both | 2 | 1 |
| Middle target only | 177,562 | 181,118 | Both | 1 | 1 |

With all three available, the first call exceeded the budget by three
counts, then failed the 50% threshold for its hottest target. The second
call remained indirect despite having a single measured destination.
Excluding just the hottest target allowed both calls through. The default
inliner then produced three guarded paths across them. With inlining
disabled, the same guards called the selected helpers directly. Each
unmatched destination still went through the original indirect call.

The reconstruction matched Intel at 52 pass boundaries across eight
variants. The emitted caller bytes and relocations also matched in every
variant. Tracing 64 target combinations per variant covered 1,536 call visits. All
6,656 arithmetic entry executions returned their expected values on the
host CPU. The profile establishes the counts at the two game addresses.
Their original instructions still require the matching game executable.

[Profile attachment, call selection and execution](../tools/audit_package_resolved_call_budget.py) · [Measured inputs and emitted layouts](../evidence/intel-1.0.10072.1125/package-resolved-call-budget.json)

## Reconstruction 685 · How Intel chooses a trace for the loaded images

The shipped trace agent groups catalog rows by trace ID. A trace qualifies
when every row in its group has an identity present among the supplied
images. Intel first prefers the group with the most matching rows. It
breaks a tie using the highest rank in each group. Equal counts and ranks
leave the final choice unspecified. A repeated image in the input adds
no weight. Two stored versions of a trace can contribute two rows even
when both name the same image.

All 32 manifests in the installer contain one version-one trace of rank
one, with a single image. Thirty use a CodeView GUID and age. The other
two bind the full SHA-512 file digest. In each hash case, changing only
the final byte caused a miss. Changing only the age in a CodeView case
also caused a miss. Renaming an image while keeping its identity produced
the same catalog selection. The translator performs a separate basename
and identity check when it reads the selected profile.

The original agent built the query, formatted the identities, bound its
parameters and read the result. Host SQLite ran the emitted SQL in
memory. The comparison covered 1,039 lookups and 2,100 identity bindings,
including both input orders for all 496 pairs of shipped manifests.
Constructed catalogs exercised ranking that the single-image manifests
cannot distinguish. A complete three-row trace of rank one beat a
two-row trace whose highest rank was seven. With only the first two
images present, the two-row trace won.

Each single-image lookup returned the expected installed trace ID. The
audit opened its corresponding cabinet member and passed it to the
original response writer. Intel’s translator accepted all 32 responses.
All 3,689,417 branch rows and 3,271,049 interval rows arrived byte for
byte. This establishes the catalog decision and the profile data it
selects. Identifying an absolute jump table at a measured application
address still requires that build’s executable code.

[Trace selection model](../reference/trace_catalog.py) · [Native query and profile delivery](../tools/audit_package_trace_catalog.py) · [Manifest identities, query hashes and results](../evidence/intel-1.0.10072.1125/package-trace-catalog.json)

## Reconstruction 686 · When Intel keeps a hot switch as a jump table

Intel's shipped settings kept the eight-way absolute jump in a compiled
arithmetic function, including when three destinations met its promotion
thresholds. The comparison passed all 28 reachable instructions, 11
basic blocks and eight table bindings to the original module promotion
pass. The branch counts came from executing the source PE. The DLL
computed the hot-site budget, live registers, ranked targets and guards.

With 99 dispatches the module marked the site, then the worker stopped
at the 100-execution minimum. The 11 calls that took the range check's
default branch did not count toward that minimum. At 100 dispatches,
65 visits to case zero produced one candidate. Counts of 50, 30 and 12
produced three. Moving those counts to cases five, seven and three
moved all three candidates with them. A distribution of 12 or 13 visits
per case produced none.

At the indirect jump Intel's liveness analysis marked all 31 candidate
registers live and EFLAGS dead. It recorded a zero scratch register.
The frequency selection changed the mode to comparison by target. The
shipped `icp-for-jumptable-by-target` setting then stopped the rewrite.
Enabling that option alone reached a second check for
`icp-for-jumptable-by-memory`. Only with both options enabled did Intel
build guards. In the 50/30/12 case, those guards received the measured
edge counts, and the eight-way fallback retained a count of eight.

The optional guards also changed the arithmetic result for some legal
inputs to this function. Intel's encoder emitted
`cmp rax, qword ptr [rip + displacement]` against a slot containing the
case address. The source takes its arguments in ECX and EDX and reaches
the jump without assigning RAX. With case one and value 37, the source
returned 259. The optional guard for case zero returned 48 when RAX
already held that case address. This test binds the generated code,
table and slots at fixed addresses after the promotion pass.

| Settings | Source/output pairs on x86-64 | Different returns |
| --- | ---: | ---: |
| Shipped defaults | 900 | 0 |
| Comparison by target only | 900 | 0 |
| Comparison by memory only | 900 | 0 |
| Both options enabled | 900 | 98 |

The same 3,600 pairs ran under emulation and on the Linux x86-64 host
with the Win64 argument registers. They cover five measured profiles,
all eight cases, two out-of-range indices, two arithmetic values and
nine incoming RAX values. Applying these findings to an address in a
shipped application profile still requires its matching code.

[Reconstructed option checks](../reference/promotion.py) · [Original pass and encoder](../tools/audit_intel_compiled_switch_promotion.py) · [Hardware comparison](../tools/fixtures/check_compiled_switch_returns.S) · [Profile counts, option decisions and returns](../evidence/intel-1.0.10072.1125/compiled-switch-promotion.json)

## Reconstruction 687 · When a hot switch can skip the table read

Intel’s shipped settings promoted hot cases in an eight-way
position-independent switch. With 50, 30 and 12 visits to the three
hottest cases, the emitted code performed eight table reads and eight
indirect jumps across 100 dispatches. The source performed 100 of each.
Moving the same traffic to cases five, seven and three moved the three
comparisons to those indices.

The input was a compiled arithmetic function. Two builds used a 32-bit
index with different instruction schedules. The third used a 64-bit
index. The original DLL classified and bound each table. Its full
module promotion pass received the branch counts measured while
executing each source image. It used RCX for the index guards even
though the final indirect jump used RAX and its scratch-register search
returned zero.

| In-range dispatches | Hottest case counts | Guards | Table reads, default | Table reads, aggressive option off | Indirect jumps in either mode |
| ---: | --- | ---: | ---: | ---: | ---: |
| 99 | 64 | 0 | 99 | 99 | 99 |
| 100 | 12 or 13 per case | 0 | 100 | 100 | 100 |
| 100 | 65 | 1 | 35 | 100 | 35 |
| 100 | 55, 25 | 2 | 20 | 100 | 20 |
| 100 | 50, 30, 12 | 3 | 8 | 100 | 8 |

The DLL enables `icp-jump-tables-always-aggressively-by-index` during
option initialization. With it enabled, Intel moved the table-address
calculation, signed offset load and address addition into the indirect
fallback. The 32-bit index normalization stayed ahead of the guards
under both source schedules. Disabling the option kept the same index
comparisons and left the table fetch ahead of them. After block ordering
and branch repair, all 54 emitted conditional guards fell through to
their selected case on a match.

The reconstruction reproduced the guard instructions and operands,
edge counts and final block orders across 36 configurations. Intel’s
relocation and static PE writers produced identical section bytes.
Tracing 7,644 emitted calls across two load addresses checked each
four-byte table read and each indirect jump. Separately, all 2,700
source/output return comparisons matched on x86-64 hardware, including
indices with the upper 32 bits set.

[Decoded guard reconstruction](../reference/decoded_jump_promotion.py) · [Original pass and emitted-code comparison](../tools/audit_intel_compiled_pic_promotion.py) · [Per-profile decisions, branch layouts and execution counts](../evidence/intel-1.0.10072.1125/compiled-pic-promotion.json)

## Reconstruction 688 · One sample can withdraw a hot switch guard

Intel discards earlier index-guard candidates if a later qualifying
destination is shared by two switch indices. The original pass restarts the scan
in target-address mode. Its shipped option settings then decline the
rewrite, even when the first index alone accounts for half the traffic.

In the compiled switch, cases zero and seven reached the same
arithmetic block. Case one received 50 of 100 dispatches in both
profiles below. Moving one visit from case two to case zero raised the
shared destination from 14 to 15. That met the 30% cutoff on the 50
visits remaining after case one. The index scan stopped at the shared
destination and the target-address scan selected two destinations.

| Visits to shared destination | Installed guards | Table reads | Indirect jumps | Blocks and layout solver |
| ---: | ---: | ---: | ---: | --- |
| 14 | 1 | 50 | 50 | 11, ExtTSP |
| 15 | 0 | 100 | 100 | 10, precise TSP |

With the shared destination first, second or third among qualifying
candidates, the index scan accepted zero, one or two single-index cases
respectively before restarting. When three single-index cases received 40, 25
and 15 visits, they used the full default trial limit. Intel kept all
three guards, even with ten visits to the shared destination in fourth
place. Sending all 60 visits to case zero, all 60 to case seven, or
30 to each gave the same branch profile and byte-identical output
images for each compiler build and option setting.

A second switch sent case five and the range check to the same
default block. Raising out-of-range traffic from zero to 200 raised
that block’s count from one to 201. The dispatch edge to case five
still had one visit, and Intel chose the same three index guards.
Block ordering placed the now-hot default block immediately after the
entry. With 85 actual dispatches to case five, Intel guarded that case.

Both source forms were compiled with two 32-bit index schedules and
one 64-bit index schedule. Across 90 configurations the reconstruction
matched the original guard decisions, successor profiles and repaired
block order. Both writers agreed on the emitted section bytes. Tracing
24,000 emitted calls at two load addresses checked the table accesses
and indirect jumps. All 6,750 source/output comparisons returned the
expected arithmetic result on x86-64 hardware. A separate comparison
matched the original candidate ordering on 26 tables of up to 210 slots.

[Reconstructed ranking and mode selection](../reference/decoded_jump_promotion.py) · [Compiled shared-destination comparison](../tools/audit_intel_shared_switch_promotion.py) · [Source edges, emitted layouts and execution counts](../evidence/intel-1.0.10072.1125/shared-switch-promotion.json)

## Reconstruction 689 · What reaches the output writers after switch target promotion

With both optional target-address and memory comparisons enabled, Intel
generated one guard per selected destination in a compiled relative switch.
Cases zero and seven shared one guard because they computed the same address.
The pass kept the table lookup ahead of the guards, compared the resulting
register against an eight-byte slot for each destination, and retained the
original indirect jump as the fallback. Both options are off by default.

Intel’s symbol registrar associated each distinct destination with the
corresponding laid-out basic block. Its data writer produced the eight signed
table offsets and the correct absolute case addresses in private descriptors. It appended zero bytes
for the table and the slots, then queued the relocations that fill those bytes.
The test supplied encoder-bound local code displacements and traced the original
table and function-data relocations through both output drivers.

| Settings on profiles with a hot shared destination | Slot relocations visited by each driver | Output |
| --- | --- | --- |
| Shipped defaults or either optional switch alone | None | Both drivers accepted the relative table. |
| Both options enabled, Intel’s initialized writer state | First eight-byte slot, kind 0 | Both drivers rejected the first slot after visiting all eight relative table entries. |
| Both enabled, internal relocation byte forced to one as a control | None | Both drivers accepted. Every target slot contained zero. |

In the two-guard example, the table began at offset 88. Both drivers visited
its eight kind-6 rows, then read the kind-0 row for the slot at 120 and stopped
before the row at 128. The normal driver had written the table offsets to its
working buffer. The static driver had reserved the section with its payload
still zero. All nine configurations that emitted target slots with the initialized
writer state reached this same rejection.

In the forced-state control, all 100 in-range dispatches still read the table
and took the indirect jump. One, two and three guards added 100, 200 and 300
slot reads respectively. A separate profile selected three ordinary index
guards, needed no address slots, and performed eight table reads and eight
indirect jumps per 100 dispatches under both writer states.

The comparison covered three compiler builds, four measured profiles and
60 configurations. Both drivers accepted 51. The accepted sections ran
10,782 calls across two load addresses under emulation. All 3,825 source
and translated return comparisons matched on x86-64 hardware.

[Reconstructed guard instructions](../reference/decoded_jump_promotion.py) · [Target-slot staging](../reference/jump_tables.py) · [Original pass, writers and execution comparison](../tools/audit_intel_compiled_switch_target_slots.py) · [Relocation visits, section hashes and execution counts](../evidence/intel-1.0.10072.1125/compiled-switch-target-slots.json)

## Reconstruction 690 · A switch and a call compete for the same promotion budget

A GCC-built Windows function used an eight-case relative switch for in-range
indices and called a function pointer for out-of-range indices. Intel ranked
the switch and the call together before testing whether either qualified for
a guard. With 10,000 visits, the default 99% budget was 9,900. A site with
exactly that weight consumed the budget even when its own target distribution
produced no guard.

| More frequent site and visits | Less frequent site and visits | Guards on the less frequent site | Its indirect transfers |
| --- | --- | ---: | ---: |
| Call, 9,900 | Switch, 100 | 0 | 100 jumps |
| Call, 9,899 | Switch, 101 | 3 | 8 jumps |
| Switch, 9,900 | Call, 100 | 0 | 100 calls |
| Switch, 9,899 | Call, 101 | 1 | 0 calls |

For the first two rows, calls were divided almost equally among three
helpers. The switch’s three hottest cases received 50, 30 and 12 visits
in the first row. Moving one call to the first case left one count in the
global budget after marking the call. Intel then promoted all three cases,
and the resulting code skipped 93 of 101 table reads.
For the last two rows the switch traffic was spread evenly. All out-of-range
calls went to one helper. Moving one visit to the call made all 101 calls
direct. The earlier call-only reconstruction would also have promoted the
100-visit call in the third row. The composed pass now includes the switch
when it ranks the sites.

Keeping the first workload fixed and excluding one of its three helper
symbols reduced the call’s resolved weight to 6,600 and the global budget
to 6,633. Intel selected both remaining helpers and the three switch cases.
The output made 6,600 direct calls and 3,300 indirect calls and read the
switch table eight times. A separate 50% control with two 100-visit sites
marked both because equal weights share the cutoff.

The original profile reader and target matcher received the branch records
from the compiled function’s eleven distinct paths, weighted by their
specified repetitions. The reconstruction matched the DLL’s marked sites,
rewritten instructions, successor counts and repaired block order. The
comparison kept the three helpers at their source addresses and ran the
promotion, block-ordering and branch-repair passes. Intel’s code resolver
produced all 96 references to those helpers. Its table writer produced all
528 relative entries. The runtime driver bound absolute call guards and
the static driver bound RIP-relative guards.

Across three builds, eleven workloads and both output modes, all 66
compilations ran at two load addresses. On x86-64 hardware the harness
executed every workload repetition and additional boundary inputs using
the Win64 calling convention. All 1,224,576 source/output return pairs
matched the expected arithmetic.

[Composed promotion pass](../reference/indirect_call_module.py) · [Original pass, writers and hardware comparison](../tools/audit_intel_mixed_promotion_budget.py) · [Per-site weights, emitted transfers and output hashes](../evidence/intel-1.0.10072.1125/mixed-promotion-budget.json)

## Reconstruction 691 · How an unresolved call target changes the inliner’s profile

A compiled Windows caller made 9,900 indirect calls, split evenly among three
arithmetic helpers. With all three symbols available, Intel left the calls
indirect. Making one target unresolved changed the denominator used for
promotion. The original DLL assigned 4,950 visits to each guarded path and
zero to the indirect fallback. The emitted caller inlined two register-only
helpers. Each inline path executed 3,300 times. The fallback still handled
all 3,300 calls to the third helper.

The default inliner passed 4,950 to the profile-subtraction routine for each
helper it copied. That routine saw the helper's full entry count, including
calls from outside the profiled caller. The table gives the results for
each of the two inlined helpers individually.

| Calls entering the original helper independently | Entry count before inlining | Remaining entry count in Intel’s profile | Remaining count on its only block |
| ---: | ---: | ---: | ---: |
| 0 | 3,300 | 0 | 0 |
| 1,649 | 4,949 | 0 | 0 |
| 1,650 | 4,950 | 0 | 0 |
| 1,651 | 4,951 | 1 | 0 |
| 2,000 | 5,300 | 350 | 350 |

The independent calls still entered and executed the original helper in
every row. The function count uses saturating integer subtraction. The
block count uses a double-precision scale and truncation. At 4,951 entries
those operations left different counts for the function and its sole block.

Changing the four-byte add helper to a 20-byte leaf with a stack local kept
its promoted call direct. With 2,000 independent calls per helper, the
emitted caller made 3,300 direct calls, took the inline multiply path 3,300
times and made 3,300 indirect calls. The respective original helpers kept
profile entry counts of 5,300, 350 and 5,300. In a separate control, adding
one visit to a 100-call single-target site crossed the shared budget cutoff
and turned all 101 calls into inlined arithmetic for the four-byte helper.

The comparison ran the DLL’s promotion, inliner, block ordering, branch
repair and both output drivers on three compiler-built inputs and nine
workloads. It checked 64 inline copies, both image placements for each of
54 compilations, and every reconstructed function and block count against
the original passes. The emitted caller used the helpers at their source
addresses for surviving calls. On x86-64 hardware all 980,544 source/output
return pairs and 538,200 independent helper executions produced the expected
values.

[Reconstructed inliner accounting](../reference/inline_traversal.py) · [Original pass and execution comparison](../tools/audit_intel_mixed_promotion_inlining.py) · [Native profile charges, executed paths and output hashes](../evidence/intel-1.0.10072.1125/mixed-promotion-inlining.json)

## Reconstruction 692 · An unresolved call target changes the writer’s function order

Intel’s default HFSort pass used the counts left by the inliner in
checkpoint 691. With both resolved helpers inlined, the call graph had four
function nodes and zero call edges. The five-byte unresolved helper still
received a placement index because its decoded function had a profile.
The writer then consulted its exclusion flag and emitted blocks for the
caller and the two resolved helpers. The reconstruction now carries this
flag through both module-ordering entry points.

The 32-bit-index caller had 10,000 entries and a graph size of 150 bytes
with runtime guards, giving it about 66.67 entries per byte. At 1,916
independent calls per helper, the four-byte add helper had 266 entries
left in its profile, or 66.5 per byte. At 1,917 its count rose to 267
and the writer put it ahead of the caller. Increasing independent calls
from 2,316 to 2,317 also moved the ten-byte multiply helper ahead of the
caller. The thresholds changed with the encoded size of the caller.

| Index width and guard encoding | Caller graph bytes | First independent count placing add before caller | First independent count placing multiply before caller |
| --- | ---: | ---: | ---: |
| 32-bit, runtime | 150 | 1,917 | 2,317 |
| 32-bit, static | 144 | 1,928 | 2,345 |
| 64-bit, runtime | 149 | 1,919 | 2,322 |
| 64-bit, static | 143 | 1,930 | 2,350 |

With a stack local in the add helper, the caller kept a direct call to it.
The pass weighted the edge at 4,950 although 3,300 calls took that path.
At 46,200 independent entries, the add helper had 49,500 entries in
total. Intel merged it with the caller at exactly 10% and the writer
placed multiply, caller, add. One more independent entry changed the
denominator to 49,501. The pass split the cluster and the writer placed
multiply, add, caller. Both guard encodings produced this change. With
all three helper symbols visible and 2,000 independent entries each,
the original indirect call contributed three edges of 3,300 apiece and
the writer included all four functions.

Across 54 compiled configurations the reconstruction matched the DLL’s
call graph, normalized edge weights, clusters and all 216 assigned indices.
The writer ran with profile ordering enabled and disabled, producing 2,184
block visits across 108 runs. This comparison followed the four compiled
functions in a single fragment through the writer’s block records.

[Reconstructed function ordering and writer exclusions](../reference/decoded_function_order.py) · [Original pass and writer comparison](../tools/audit_intel_mixed_promotion_function_order.py) · [Graphs, indices and block orders](../evidence/intel-1.0.10072.1125/mixed-promotion-function-order.json)

## Reconstruction 693 · Where the call lands after Intel moves its helper

Intel emitted the arithmetic caller, its retained helpers and its eight-slot
relative switch table in one section. The writer gave the call guard an alias
for the helper's **original address**. It kept the helper's public symbol on
the direct call and bound that symbol to the **translated entry**. Passing
the original pointer took the direct path when its guard matched. Passing
the translated pointer took the indirect fallback, which called that pointer.
The instruction trace recorded the destination immediately after the call.

With 46,200 independent entries per helper, the stack-using add function
followed the caller. With 46,201 it preceded the caller. The following
offsets are bytes from the start of the translated section. The signed
call displacement is measured from the end of the five-byte instruction.

| Output | Independent entries | Caller entry | Direct call | Translated add entry | Call displacement |
| --- | ---: | ---: | ---: | ---: | ---: |
| Runtime | 46,200 | 10 | 60 | 162 | +97 |
| Runtime | 46,201 | 30 | 80 | 10 | −75 |
| Static PE | 46,200 | 10 | 54 | 156 | +97 |
| Static PE | 46,201 | 30 | 74 | 10 | −69 |

For each row, 3,300 profiled calls entered translated add, 3,300 used
the inlined multiply, and 3,300 reached the original inverse helper
through the indirect call. In the runtime output the switch table began
at offset 184 after two padding bytes. In the static PE it began at 176.
All eight slots still reached their assigned cases in both function orders.

The reconstruction and the DLL agreed on every section byte and all 892
local and 96 original-address relocations across 54 compiled configurations.
These covered seven physical function orders, two load addresses and 27
static PEs written and read back from disk. On x86-64 Linux hardware using
the Win64 calling convention, 1,850,544 source/translated caller comparisons
returned the expected values. The harness also checked 2,288,748 direct
entries to source helpers and 1,549,832 to translated helpers.

A separate replay corrected the source fingerprint for checkpoint 627.
Checkpoint 680 added an optional stack-using branch to the assembly file.
Rebuilding the original two configurations reproduced both PE hashes and
every profile and function-selection result in the earlier record.

[Reconstructed section writer](../reference/split_call_image.py) · [Original compiler and execution comparison](../tools/audit_intel_mixed_promotion_image.py) · [Addresses, relocations and hardware results](../evidence/intel-1.0.10072.1125/mixed-promotion-image.json) · [Rechecked selection evidence](../evidence/intel-1.0.10072.1125/independent-pe-selection.json)

## Reconstruction 694 · A rejected jump table and the module's reported status

When a module contained an eight-entry absolute jump table and an independently
optimized arithmetic function, Intel's writer rejected the whole translation.
Putting the arithmetic function first produced the same result. In the static
PE, the writer reserved a 512-byte section and left every byte zero. The source
code for both functions was intact. In the runtime writer, relocation failure
returned zero before the next output stage.

The same arithmetic function passed on its own. Intel's NOP-removal pass
shortened its five bytes to four, and the static writer copied those four
bytes into the new section. Reading back the two saved PEs and calling the
original and translated entries produced 1,052 correct arithmetic results
on x86-64 Linux using the Win64 calling convention.

The original DLL selected the following diagnostics after the writer
returned zero. The module name in these fixtures was `select.pe`.

| Caller and observed state | Status at the caller | Diagnostic with logging enabled |
| --- | --- | --- |
| Profile compiler, module loaded or absent | Stores and reloads 0 | `Successfully optimize image: select.pe` |
| Persistent reader, no exact module-name record | Returns 1 | `select.pe is optimized from persistent storage.` |
| Persistent reader, exact module-name record | Returns 0 | `select.pe mismath with the image in persistent storage.` |

The persistent reader set both local failure flags in every rejected case.
An empty list, a different name, a case change, a prefix and a longer name
all took the first persistent-storage path. An exact match in the second
position took the same cleanup path as a match in the first. The diagnostic
spelling above comes from the DLL.

The comparison covered 24 mixed configurations across two image bases,
three measured workloads, both function orders and two compiler placements.
All 48 writer runs reached the rejection branch. The audit followed the
original return instructions, name lookup, status tests and diagnostic
selection using private caller frames. It supplied the Windows module-handle
answer and modeled the cleanup calls and logging sink. The production
writer state for a surviving absolute table remains unverified.

[Original writer and caller audit](../tools/audit_intel_module_writer_result.py) · [Fixture hashes, output bytes and observed return values](../evidence/intel-1.0.10072.1125/module-writer-result.json)

## Reconstruction 695 · When a failed cached translation gets another profile lookup

Intel can skip a fresh profile lookup even after its code writer rejects
the module. The outer module loop acts on the persistent reader's return
value. In both the runtime and static writer paths, an exact module-name
match in the reader's record list changed what happened next.

| Cache header | Writer result | Module-name record | Reader return | Outer loop |
| --- | --- | --- | --- | --- |
| Eligible | Rejected | Absent or differs by case, prefix or suffix | 1 | Advances immediately |
| Eligible | Rejected | Exact | 0 | Reports the failed cache load, starts a profile worker and waits |
| Eligible | Success supplied as a control | Exact | 1 | Advances immediately |
| Stale for this image | Reader skipped | Any | — | Starts a profile worker and waits |

The outer check requires format 4.0, a matching image identity and, with
Intel's default settings, the translator build and its two build identifiers.
An empty first lookup string accepts the stored first string. The second
string always has to match in length and content. The low flag byte can
be any nonzero value and the high byte must be zero.

The worker constructs a 128-byte record from the module name and image identity.
Passing that record to Intel's trace agent selected the matching profile
for all 32 identities in the installer, including four builds named
`ffxiv_dx11.exe`. Changing only the CodeView age or one SHA-512 byte
produced a catalog miss for every corresponding identity. For the 32
matches, the translator accepted responses preserving all 3,689,417 branch
records and 3,271,049 interval records from the packaged profiles.

The 230 cases included 126 worker starts and waits. In seven cases the
worker had an empty input list or could not resolve the module, so it
did not request a profile. The audit ran Intel's header reader, writer
rejection epilogues, outer loop and worker in emulation, with supplied
caller frames and modeled Windows file and thread services. It passed
the worker's record into the agent with relocated string pointers and
ran the original queries against SQLite. The 30 CodeView cases used
constructed PE debug directories. The two hash-only packaged identities
used their manifest digests. A separate 4,096-byte PE went through Intel's
file hash routine and produced the same digest as Python's SHA-512.
A production application run remains necessary to compare the generated code.

[Cache eligibility model](../reference/translation_cache.py) · [Original worker and catalog audit](../tools/audit_package_persistent_profile_retry.py) · [Per-image requests, responses and controls](../evidence/intel-1.0.10072.1125/package-persistent-profile-retry.json)

## Reconstruction 696 · Which of two independent loops Intel widens

The forward vectorizer is `AngelFireVect` and its setting is `DoVect`.
The constructor initializes it to zero. Of 57 registered application
names, 22 use one of 15 compiled settings callbacks. Each callback ran
with the setting initially off and initially on. All 15 preserved it
without writing to the option, and the original dispatcher skipped or
entered the pass accordingly. The other 35 names have no callback in
this table. The remaining observations cover an explicitly enabled pass.

Nine linked Windows callers shared a numerical loop that invokes one
helper three times, followed by two independent loops that read floats.
Intel selected all three candidates in source order. The numerical loop
failed the memory-base check because its pointer advances. Each read
then received its own decision.

| Change to the two reads | Intel's decision |
| --- | --- |
| Neither final float has a consumer | Widen both to eight floats per load |
| Store the final float from one read | Keep that loop scalar and widen the other |
| Store both final floats | Keep both loops scalar |
| Replace either direct `CMP/JNE` backedge with `CMP/JB` | Both pass the four initial checks. The unsigned comparison gives an unknown backedge count, so only the other loop widens |
| Use `CMP/SETNE/TEST/JNE` for either backedge | Intel cannot derive a count for that loop. Changing both backedges leaves both loops scalar |

The order of late failures matters to the compiler's plan cache. If the
first loop failed, its entry stayed in the cache until the second loop
succeeded and cleared both entries. If the first loop succeeded, Intel
cleared the plan after each attempt, including the second loop's failure.
With two failures the driver made zero clear calls before cleanup.

Changing the relative execution counts from 896 against 16 to 16 against
896 produced the same selections and bytes. The balanced profile counted
256 executions of each read. A fourth profile took the caller's early
exit on all 18 calls. With the full decoded function supplied to the
pass, those zero-count loops still received the same decisions. These
runs begin after the translator has selected the function for processing.

Across 36 pass runs, the reconstruction matched all 56 lowering attempts,
32 widened loops and 40 plan clears. It predicted physical registers
from the decoded source, reproduced 516 block profiles and matched all
21,624 bytes emitted at 72 placements. The original and rebuilt entries
ran on an x86-64 AVX2/FMA host using the Windows calling convention.
All 73,440 calls matched the expected return values and output buffers.
Block visits came from instrumented copies of the source. The compiler
itself ran in emulation.

[Loop processing order and plan lifetime](../reference/vector_loop_driver.py) · [Native pass and hardware comparison](../tools/audit_intel_competing_read_loops.py) · [Per-loop decisions, measured counts and emitted hashes](../evidence/intel-1.0.10072.1125/competing-read-loops.json)

## Reconstruction 697 · How often the shipped branch counts clear Intel’s conversion thresholds

Intel enables conditional branch conversion by default. Running all 15 compiled
application callbacks with the setting initially off and initially on preserved
both dispatcher decisions. Of the 3,689,417 branch records in the 32 packaged
profiles, 1,223,760 recorded at least one misprediction. Only 519 records
across 29 profiles reached the default minimum of 10,000. Of those, 48 came
from source addresses with multiple recorded destinations.

For the remaining 471 source addresses, the audit supplied the recorded
count and misses as the taken edge of a two-successor conditional. It read
all 3,271,049 intervals and compared two cases at each source. The first has
zero fallthrough weight. The second includes the weight of every forward
interval that starts at or before the source and ends past it. A range
ending at the branch contributes zero to that edge. The 32-bit denominator
stayed in range in every case.

| Result of Intel’s 5% rate check | Source addresses |
| --- | ---: |
| Passes even with all crossing intervals counted | 345 |
| Passes with zero fallthrough and fails with all crossing intervals counted | 63 |
| Fails even with zero fallthrough | 63 |

The original DLL matched the reconstructed rule on 1,721 comparisons,
including the exact maximum fallthrough weight and one above it wherever
the taken count allowed a passing rate. These figures describe the recorded
counts before inlining or inference. Identifying actual game rewrites requires
the matching code, its function bounds and a region the pass can convert.

Two different CodeView identities for `ACMirage.exe` record a transfer from
RVA `0x385c826` to `0x385c86d`. Intel’s range reader processed the original
rows at those addresses on a supplied three-block graph. When the function
began 198 bytes before the branch, the two sets of counts produced different
code on the same numerical caller.

| Packaged trace | Taken | Misses | Fallthrough | Miss rate | Emitted caller |
| --- | ---: | ---: | ---: | ---: | --- |
| `1710e6a6…` | 42,888 | 12,417 | 207,776 | 4.954% | 10 bytes, retains `JNE` |
| `1dc82a0c…` | 45,494 | 13,437 | 215,449 | 5.149% | 52 bytes, uses `CMOVE` |

Moving the supplied function start 96 bytes later excluded one crossing
interval from each trace. For the first trace the fallthrough weight dropped
to 166,457 and Intel emitted `CMOVE`. Both traces also converted when the
function started at the branch. The reader kept the original record addresses
and weights. The numerical caller used a short `JNE` over a register move,
and its caller and callee entry counts were set equal to preserve both edge
weights through inlining.

The six emitted images matched the expected return values in 1,536
source/translated comparisons in emulation. On x86-64 hardware, all 384
caller comparisons agreed across both branch outcomes and 32 input-register
patterns. In emulation, the converted callers changed arithmetic status flags
in 620 comparisons. The caller with the retained jump preserved them throughout.

[Original range reader, branch selector and image comparison](../tools/audit_package_branch_conversion.py) · [All 471 source addresses, interval weights and emitted caller bytes](../evidence/intel-1.0.10072.1125/package-branch-conversion.json)

## Reconstruction 698 · Intel’s shipped Mono profile matched to its Windows code

One of the 32 profiles in Intel’s package now has a matching Windows input.
The trace agent selected `2f1a30e6-35d5-4b5e-bdd4-e3be119db54a` from
the original catalog for `mono-2.0-bdwgc.dll`. The translator accepted the
file’s CodeView GUID `6ca524df-d340-4fd6-a916-6e0af0b1550e` and age 1.
Changing only the age to 2 made both the agent lookup and translator file
comparison fail. Three public Windows builds contain byte-identical copies
of the 7,829,360-byte library. Their SHA-256 is
`9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed`.
Intel identifies this module by GUID and age. [CollectDrone build](https://github.com/ShimaiLudoed/CollectDrone/blob/b045a035fcc0945aa23537ff4fba02af1ccd3a54/Build/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll) · [Unity interface build](https://github.com/Gragory55/_JDH_Voise/blob/675522558abbb3dacf3c398ade9f29ad7e937a1b/Unity_Interface/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll) · [Puget Sound Skills Center build](https://github.com/Puget-Sound-Skills-Center/Totally-Not-Ragebait/blob/e00755f0d663780a39a939d5ac23948b58ef8bc1/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll)

Intel’s decoder and Capstone agreed on instruction length and branch kind
at all 13,562 distinct source addresses in the 17,135 delivered branch
records. All 12,134 direct branches and calls named the destination encoded
in the DLL. The other records came from 173 indirect calls, 126 indirect
jumps and 1,129 returns. All 15,910 recorded intervals reached an exact
instruction boundary by fallthrough. At two load addresses Intel’s
exception-directory reader and the reconstruction selected the same 10,519
function extents from 19,004 directory entries. There were 348 recorded
source addresses outside those extents.

Three switches account for 39,483 of the profile’s 56,512 indirect-jump
executions. Each maps 172 in-range values through a byte selector and then
loads a four-byte destination relative to the image base. The exported
`mono_class_from_mono_type` provides a single-stage comparison. The
original dispatch instructions selected the expected destination in all
1,108 emulated runs across two load addresses. Each switch also took its
default path for the first out-of-range value and for `0xffffffff`.

| Jump RVA | Recorded executions | In-range inputs | Table slots | Distinct destinations | Destinations seen in profile |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0xcf306` | 16,939 | 172 | 6 | 6 | 3 |
| `0xcf606` | 13,931 | 172 | 5 | 5 | 3 |
| `0xceea6` in `mono_class_get_flags` | 8,613 | 172 | 7 | 7 | 3 |
| `0xba0d3` in `mono_class_from_mono_type` | 1,876 | 30 | 30 | 26 | 8 |

For all four, Intel recognized the position-independent dispatch, marked
the address calculation, the four-byte load and the addition, and recovered
RAX as the index into the destination table. In the three two-stage switches
RAX already holds the byte selector’s result at that point.

The four tables reside in `.text`. With the binding registry initially
empty, Intel’s registration path checked the section and rejected each
table before scanning any slots. Supplying an existing relative-table
binding made it reuse that binding. Supplying an absolute-table binding
made it reject the site. With a separately supplied extent and relocation
lookup disabled, the original slot scanner read every destination,
including those absent from the profile. With PE base-relocation lookup
enabled, the same scanner accepted none of these tables. There are no
DIR64 relocations in their slots.

These runs establish the registration decision under each starting state.
Identifying the state Intel actually supplies requires tracing the earlier
registrations on this module. Its final translated layout is still open.

[Original agent, decoder, table registration and dispatch replay](../tools/audit_package_profiled_mono_image.py) · [Image identity, branch counts and per-switch decisions](../evidence/intel-1.0.10072.1125/package-profiled-mono-image.json)

## Reconstruction 699 · How Intel registers the four Mono switch tables

Intel’s jump disassembler can create all four relative-table bindings from
an empty registry. It does so when an earlier compiler stage describes the
destination array as a table. With only the PE code section registered, the
same disassembler rejects all four. The comparison used Intel’s shipped
profile and the matching Mono DLL at two load addresses. The experiment
supplied the table descriptions at the inputs to two original constructors.
Whether Intel’s earlier discovery stage produces these descriptions for
this module during an ordinary full compile is still open.

Both compiler paths read the Windows PE and initialize LLVM with
`x86_64-pc-linux-gnu`. Intel’s target parser returns object format 3
(ELF) there and format 1 (COFF) at the separate Windows initialization.
This corrects the format name in the jump-validation and data-reordering
audits. Both constructors represent the PE’s `.text` internally as
ELF `PROGBITS` with flags `ALLOC|EXEC` and alignment 16. Both create an
overlapping `HWPGO_JUMP_TABLE/<address>` section with flags `ALLOC|WRITE`
and alignment 1. The source DLL keeps its original PE section headers.

| Input to Intel’s section constructor | Size of the internal table section | How lookup classifies each 172-byte selector |
| --- | --- | --- |
| Function records alone | No table section | All 172 bytes in code |
| Function records followed by table records | Byte extent in the table record | All 172 bytes uncovered when the extent ends at the last slot |
| Decoded entries, kind 0 | (Entries + 32) × 4 bytes | First 128 bytes in the table, remaining 44 uncovered |
| Decoded entries, kind 1 | (Entries + 32) × 8 bytes | All 172 bytes in the table |

The three compressed switches place their selector immediately after the
last destination slot. Intel looks up the section with the greatest
registered start address at or below the query, then checks that section’s
extent. If the query falls past its end, the enclosing code section does
not resume until another section begins. The original lookup and the
portable model agreed on 4,128 selector-byte queries and 264 boundary
queries. These are compiler address classifications. The selector bytes
remain present in the source image.

All three direct callers of Intel’s table registrar were traced. The
reference resolver takes a local-entry or data-symbol path for these
addresses. The control-flow graph checker passes a zero bias and rejects
each table. The marked jump disassembler passes the table RVA as its bias
and creates a four-byte relative binding under the data-section conditions.
Revisiting the jump reuses that binding. Intel’s slot reader recovers all
48 physical slots, including repeated destinations. Across the four
switches, 27 distinct case destinations had no row at the corresponding
profile site. In `mono_class_get_flags`, for example, the reader recovered
all seven cases from the 28 bytes at `0xcef48`. The profile sampled three.

[Portable section lookup](../reference/compiler_sections.py) · [Original section construction and table registration](../tools/audit_package_mono_table_sections.py) · [Lookup results and registration decisions for all four switches](../evidence/intel-1.0.10072.1125/package-mono-table-sections.json)

## Reconstruction 700 · Intel discovers the Mono tables from the original instructions

Intel’s function decoder produced the address, kind and complete destination
vector for all four switches. The section builder consumed the surviving
function objects and created all four table sections. This closes the
question from checkpoint 699 for the four tested function windows. Each
run mapped the complete Windows DLL, read its complete PE exception
directory and attached Intel’s shipped profile to the original code
section. The decoder started with one function window at a time. The
experiment supplied neither table descriptions nor case destinations.

The ordinary discovery route is selected under the two original storage
defaults, `EnableAllPersistentStorage=1` and `EnableFDPersistentStorage=0`.
With exception discovery enabled, Intel found the enclosing function in
the PE directory, scanned its instructions and built a graph. For these
switches the native reader sign-extends each 32-bit table word, adds the
image base and looks up the resulting in-function address in its index
of instruction starts. It counted every physical slot, including repeats,
as a match. Its minimum is two in this path. One additional word ended
the scan in each function. That word was `0x02010000` in the adjacent
selector of each compressed switch and `0xcccccccc` in the padding of
the 30-slot switch.

| Switch RVA | Slots read into the graph | Profiled executions at the jump | Hottest block with shipped profile | Hottest block with the four switches’ rows removed | Internal table size |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0xcf306` | 6 | 16,939 | 16,939 | 10,354 | 152 bytes |
| `0xcf606` | 5 | 13,931 | 13,931 | 12,036 | 148 bytes |
| `0xceea6` | 7 | 8,613 | 8,613 | 7,444 | 156 bytes |
| `0xba0d3` | 30 | 1,876 | 2,943 | 1,962 | 248 bytes |

Removing all 17 outgoing profile rows at the switches removed 41,359 sampled
executions. The control preserved the other 17,118 branch rows and all
15,910 intervals. All four functions still cleared the default frequency
threshold of 20. Each switch then had zero counts on every outgoing edge
and retained its original slots in physical order. With the shipped
profile, the two adjacent slots leading to `0xba301` had counts 1,067
and zero. The discovery output preserved both edges.

Intel supplied kind 0 to the section builder in every case. This selects
the four-byte width and 32 extra slots observed in checkpoint 699. Each
of the eight function and profile combinations reproduced at both load
addresses. Windows module and allocation
services were modeled. Module-wide candidate interactions, later default
passes on these function objects and their final translated layout remain
to be compared with the original output.

[Original decoder, frequency filter and section builder](../tools/audit_package_mono_switch_discovery.py) · [Per-slot destinations, rejected words, profile counts and constructor outputs](../evidence/intel-1.0.10072.1125/package-mono-switch-discovery.json)

## Reconstruction 701 · Which functions and switch tables survive across the whole Mono module

The original Intel decoder read the entire 5,713,200-byte Mono code section
with its shipped profile. Intel examined 11,141 candidates and retained 601
decoded functions after the frequency and PE boundary checks. Those functions supplied 115
switch tables to the compiler section builder. The experiment visited
every admitted candidate. The function addresses, table destinations and
selection decisions reproduced at two image placements after applying
all 3,253 PE base relocations.

| Stage in Intel's translator | Count |
| --- | ---: |
| Initial entries from the PE exception directory | 10,519 |
| Entries after adding call targets | 11,139 |
| Entries after shared jumps added `0x4dbef0` and `0x50325c` | 11,141 |
| Candidate windows containing an incoming profile address | 1,386 |
| Function records returned by discovery | 1,508 |
| Function records reaching profile counting | 1,505 |
| Functions with a block count above the default threshold of 20 | 610 |
| Functions surviving boundary reconciliation and removal | 601 |

The portable reconstruction matched every candidate, window and admission
decision. The full linear scan indexed 1,513,139 instruction starts and
1,425 decode-failure positions. Of the admitted windows, 92 ended early at a
failure. Capstone and Intel differed on individual instruction starts across
the section, which contains embedded tables. Intel alone indexed 294 starts,
and Capstone alone indexed 270. Two of the 13,562 sampled branch sources
were absent from Intel's linear index, at `0x15b9e4` and `0x3051c0`.

After frequency selection, the section builder read 116 tables from 87
functions. There were 2,804 slots and 1,551 distinct destinations when
counted per table. The shipped profile sampled 451 of those destinations
at their own jump sites. Intel read 30 zero words across 14 tables and
substituted the decoder's upper boundary at each position. All remaining
slots matched the signed 32-bit RVAs in the original DLL. The largest
table had 1,065 slots and 451 distinct destinations. Its jump at
`0x430209` had samples for 53.

The subsequent boundary checks removed nine functions. One contained the
nine-slot jump at `0x18db1f`. The section builder registered all 115
tables belonging to the remaining functions, with 2,795 slots
across 86 functions. The four switches from checkpoint 700 survived.
One other surviving jump, at `0x4ed74b`, used a 44-slot table in the
PE section named `_RDATA`. The other 114 tables were in `.text`.

These runs executed the packaged Intel code in Unicorn with modeled Windows
services. They verify selection and internal section construction. The next
comparison is the default pass sequence and the final translated layout
for this module.

[Whole-module replay](../tools/audit_package_mono_module_discovery.py) · [Per-stage address hashes, all table sizes, replacements and surviving jumps](../evidence/intel-1.0.10072.1125/package-mono-module-discovery.json) · [Portable candidate and window rules](../reference/direct_function_discovery.py)

## Reconstruction 702 · Which Mono functions reach the optimization passes

In a replay that skipped the embedded compiler's static initialization,
Intel's compiler registered all 115 switch tables, then dropped all 86
functions that owned them while lifting Mono's decoded code. The other 515
functions reached the optimization dispatcher with 16,274 basic blocks and
68,797 compiler instructions. The compiler made the same choices at both
load addresses. Checkpoint 703 shows how normal startup changes that
second selection step for the 601 functions from checkpoint 701.

| Point in the original DLL | Functions in the decoder index | Functions in the compiler index |
| --- | ---: | ---: |
| After constructing the compiler and registering its switch tables | 601 | 0 |
| After lifting at `0x1646b0` | 515 | 515 |
| After attaching the branch profile at `0x173a40` | 515 | 515 |
| On entry to the optimization dispatcher at `0x175ef0` | 515 | 515 |

The original Windows exception reader indexed 19,004 unwind addresses in
the matched DLL. It found a primary exception record for 533 of the 601
retained functions. The other 68 fell outside every exception-directory
extent. The reader
associated 675 additional chained records with those roots. It assigned
479 roots to the plain format. For the other 54 it tried reader kinds 2
and 1 before accepting kind 4. The per-function records and their chains
matched at both placements.

Intel's PE reader also supplied all 278 named import slots to the compiler
before lifting. The PE contains 38 further imports identified by ordinal.
The callback registered exactly the import addresses and names that an
independent parse of the DLL recovered for its named entries.

This replay uses Intel's 103-setting constructor, a modeled Windows file
mapping and a controlled output address. It stops at the dispatcher.
The 515-function result serves as the uninitialized control for checkpoint 703.

A historical replay also found a stale source-receipt hash in the
independent PE inlining comparison. Rerunning it corrected the hash and
reproduced all 2,104 caller results.

[Whole-module compiler replay](../tools/audit_package_mono_compiler_intake.py) · [Function counts, omitted RVAs, exception records and layout fingerprint](../evidence/intel-1.0.10072.1125/package-mono-compiler-intake.json) · [Corrected PE inlining comparison](../evidence/intel-1.0.10072.1125/independent-pe-inlining.json)

## Reconstruction 703 · The initialized compiler retains every Mono switch owner

With Intel's compiler-library startup applied, all **601 functions** reached
the optimization dispatcher. This includes the 86 functions owning all 115
switches registered from the shipped Mono profile. Both module placements
produced the same function addresses, block orders and opcode sequences.

| Input to the optimization passes | Startup skipped | Compiler initializers run |
| --- | ---: | ---: |
| Functions | 515 | 601 |
| Switch owners | 0 | 86 |
| Basic blocks | 16,274 | 46,185 |
| Compiler instructions | 68,797 | 324,601 |

The replay ran 1,313 original compiler initializers in PE table order after
loading Intel’s thread-local storage template. The resulting jump-table
mode was 1, the compiler’s basic setting. An independent test loaded the
original DLL normally under Wine. Both runs gave jump-table mode 1,
serial scheduling enabled, thread count 1 and batch count 20. The
original table binder advanced the mode to 2 while processing Mono.

For the six-slot switch at `0xcf306`, setting only the initialized
jump-table mode to zero caused Intel to queue its owner for removal at
three points in lifting. At the default setting the same function reached
all 13 default pass calls. These comparisons used the same function bytes
and shipped branch profile at both load addresses.

| Stage for the six-slot switch | Basic blocks | Compiler instructions |
| --- | ---: | ---: |
| Input to the first pass | 10 | 40 |
| After NOP removal | 10 | 39 |
| After the `IndirectCallPromotion` pass | 12 | 43 |
| After block reordering | 12 | 43 |
| After function splitting and at dispatcher return | 12 | 44 |

Block reordering changed the recorded layout at the same instruction count.
The comparison hashes block order and opcodes. Operand-only changes require
a separate comparison. The whole-module measurement ends at dispatcher
entry. The completed pass trace in the table is for the single switch.

The audit also corrected a replay defect. The modeled PE reader previously
used a stack that could grow into a neighboring branch-profile record.
It now uses a separate mapping and checks the contents of both branch
indexes before and after constructing the PE reader and its import callback.

[Initialized whole-module and single-switch replay](../tools/audit_package_mono_initialized_lifting.py) · [Pass-by-pass counts and address fingerprints](../evidence/intel-1.0.10072.1125/package-mono-initialized-lifting.json) · [Original initializer replay](../tools/intel_compiler_startup.py) · [Independent DLL loader check](../tools/fixtures/check_compiler_defaults.c)

## Reconstruction 704 · What Intel's 13 default passes changed across Mono

Intel's original compiler processed all **601 selected functions** from its
shipped Mono profile at two module load addresses. Both runs agreed after
each of the 13 default passes. Across the full sequence, 538 functions
changed their block order, instruction opcodes or block membership at least
once. The comparison also records function placement, hot and cold fragments,
and alignment decisions separately.

| Original pass in execution order | Functions with a changed block or opcode sequence | Blocks after pass | Compiler instructions after pass |
| --- | ---: | ---: | ---: |
| Input | — | 46,185 | 324,601 |
| Remove NOPs | 330 | 46,185 | 323,380 |
| Early CFG normalization | 159 | 45,839 | 323,379 |
| Indirect call promotion | 22 | 45,921 | 323,529 |
| Inlining | 115 | 47,597 | 328,632 |
| Misprediction optimization | 0 | 47,597 | 328,632 |
| Reorder basic blocks | 520 | 47,597 | 328,632 |
| Break false dependencies | 0 | 47,597 | 328,632 |
| Split functions | 477 | 47,597 | 331,178 |
| Reorder functions | 0 | 47,597 | 331,178 |
| Fix up branches | 3 | 47,597 | 331,178 |
| Late CFG normalization | 53 | 47,401 | 331,178 |
| TPAUSE insertion | 0 | 47,401 | 331,178 |
| Align blocks | 0 | 47,401 | 331,178 |

Indirect call promotion added 82 blocks. Inlining added another 1,676
blocks and 5,103 instructions. Reordering basic blocks changed 520 function
layouts while preserving the aggregate block and instruction counts. A zero
in the second column leaves operand-only edits outside that measurement.
Independently removing the seven recognized x86 NOP opcodes predicted the
complete opcode sequence and block order for every function after the
first pass. It removed 1,221 instructions. All 13 calls returned successfully.

The function-ordering pass assigned all 601 functions distinct placement
ranks from 0 through 600. At the end of splitting, 496 functions contained
both hot and cold blocks and 105 contained only hot blocks. The layout
covered 14,257 hot blocks and 33,144 cold blocks after late CFG normalization.
The final pass selected 179 blocks for 16-byte alignment with padding
budgets ranging from 3 to 15 bytes. The other
47,222 blocks had one-byte alignment. These are decisions on the supplied
module and profile.

[Whole-module pass replay](../tools/audit_package_mono_optimization_passes.py) · [Per-pass function RVAs, block and opcode fingerprints, layout fields and final function order](../evidence/intel-1.0.10072.1125/package-mono-optimization-passes.json)

## Reconstruction 705 · The complete Mono output image and its relocations

Intel's original writer emitted **1,504,272 bytes** for the 601 functions
selected by its shipped Mono profile. Two independent runs at module bases
`0x140000000` and `0x7f0000000000` produced identical bytes before
relocation. The 601 function records followed checkpoint 704's HFSort rank
order. Their nonempty regions cover the entire buffer exactly once.

| Region in Intel's output buffer | Nonempty regions | Bytes |
| --- | ---: | ---: |
| Hot code | 601 | 322,132 |
| Cold code | 496 | 1,146,668 |
| Switch tables and two source pointers | 1 | 11,392 |
| Hot unwind data | 533 | 16,368 |
| Cold unwind data | 482 | 7,712 |

The original writer produced the same 46,122 layout relocations and 11,995
external relocations at both addresses. At each address, Intel's linker
and the portable relocation implementation agreed on every output byte.
Changing the module base altered 60 bytes. Adjusting precisely 20 absolute
pointers to 13 source RVAs accounted for every difference. The replay
placed the output buffer at the same module-relative offset, `0xa50000`,
in both runs.

The portable table writer also reconstructed all 115 relative switch
tables from their source RVAs and final case-label positions read from the
original compiler. They occupy 11,376 bytes, including 196 alignment bytes.
Of 2,795 slots, 2,767 carry relocations to 1,506 distinct destinations.
The remaining 28 slots across 13 tables keep their four zero bytes.
The reconstruction now preserves those slots while still relocating a
bound target at output offset zero. All table positions, relocation rows,
linked table bytes and 115 references from code matched the original.
Intel's writer supplied the hot and cold machine code for this comparison.
Independent generation of that complete code is still open.

[Whole-image comparison](../tools/audit_package_mono_image_writer.py) · [Independent switch-table comparison](../tools/mono_writer_tables.py) · [Function records, section sizes and image hashes](../evidence/intel-1.0.10072.1125/package-mono-image-writer.json)

## Reconstruction 706 · Predicting every Mono block-alignment decision

The portable alignment pass made the same decision as Intel on all
**47,401 basic blocks** at both module load addresses. It requested 16-byte
alignment for 179 blocks in 121 functions. It kept the other 47,222 blocks
at their original one-byte alignment.

The comparison starts with the decoded block order, function and block
counts, profile quality, and the edge count from the immediately preceding
block. With Intel's initialized defaults, a nonempty block must exceed ten
times the function entry count, with a minimum entry count of one. A
positive preceding fall-through count imposes a second test. The block
must have at least ten times that count. These tests predicted exactly
which blocks reached Intel's instruction-size calculation.

Upstream LLVM 19.1.7 independently encoded the 1,040 instructions in
those blocks from their opcode names, flags and operands. All 1,040
instruction lengths matched Intel's encoder, for 3,604 bytes in total.
Using the smaller of each block's encoded length and 15 predicted every
padding budget. Seventy-seven blocks received the full 15-byte budget.
The measured budget is a request made by the alignment pass. Actual
padding depends on the block's eventual address in the writer.

[Full alignment comparison](../tools/audit_package_mono_block_alignment.py) · [Selected blocks, execution counts, encoded lengths and requested padding](../evidence/intel-1.0.10072.1125/package-mono-block-alignment.json)

## Reconstruction 707 · Rebuilding Mono's call graph and physical function order

Starting from Intel's decoded blocks after hot and cold splitting, the
portable implementation predicted the physical order of **all 601
functions** in checkpoint 705's output. It independently built the call
graph used by the original function-ordering pass at both load addresses.
The input contained 47,597 blocks and 331,178 instructions. Upstream LLVM
measured their 24,919 distinct instruction forms.

Each of the 601 graph nodes matched its original function RVA, size and
sample count. The portable walk found the same 2,052 individual call
contributions in the same order, including each caller, callee, weight and
byte offset. Combining them produced 1,299 distinct caller–callee pairs.
Every resulting edge weight, probability, mean call offset and neighbor
list matched the original graph.

HFSort visited 499 functions with nonzero entry counts. The reconstruction
made the same 404 merges, in order, and produced the same 95 clusters.
The largest contained 102 functions. It reproduced every cluster member,
density and byte offset. The other 102 functions received ranks after the
clusters in source-address order. Compared with sorting all functions by
source address, 600 of 601 occupied a different rank. The independent
ranking matched the function records physically emitted by Intel's writer.

[Decoded call-graph implementation](../reference/decoded_function_order.py) · [Comparison with the original function-ordering pass](../tools/audit_package_mono_function_order.py) · [Node sizes, individual calls, merges, cluster membership and final order](../evidence/intel-1.0.10072.1125/package-mono-function-order.json)

## Rebuild order

1. **Compose the default passes.** The 13-call default sequence and the
   application callbacks are established. Checkpoints 703–704 carry all
   601 selected Mono functions through the initialized compiler and all 13
   default passes at two load addresses. Checkpoint 705 verifies the complete
   original output, all 601 function records, portable relocation and switch
   emission at both addresses. Reproduce the pass decisions and machine code
   independently on the profiled module, then repeat on a different PE.
   Checkpoint 706 reproduces all default block-alignment choices from the
   profile and independently measured instruction sizes. Checkpoint 707
   reconstructs the complete call graph and function order from the
   compiler's decoded blocks and symbolic calls.
   Checkpoints 499–503 cover
   inlined waits, selected alignment and both output routes for an
   acyclic promoted caller. Checkpoints 504–505 trace a surviving
   indirect fallback inside a hot loop through admission, scalar
   recovery and both final writers. Checkpoint 522 reproduces conditional
   branch repair within a fragment and across fragment boundaries.
   Checkpoint 544 provides a portable dispatcher for all 23 pass sites
   and runs the recovered wait and alignment workers through it.
   Checkpoint 697 applies the default branch-conversion thresholds to all 32
   shipped profiles and follows two recorded count sets through final emission.
   Checkpoint 545 connects NOP removal, both CFG cleanups and ordinary
   direct inlining on one decoded module. Checkpoint 546 connects the
   surviving calls and counts to HFSort and the writer's function order.
   Checkpoint 547 follows that composition through PE section emission
   and hardware execution. Checkpoint 548 adds both default block-order
   solvers and branch repair to the shared module. Checkpoint 549 carries
   their short and near jumps and the surviving calls through the same
   PE section and executes all three entries. Checkpoint 550 connects
   the module-wide indirect-call budget to individual call eligibility.
   Checkpoint 551 reproduces the selected MC and CFG rewrites on the
   shared decoded representation. Checkpoint 552 joins the complete
   original promotion and inliner passes, including surviving indirect
   call-graph edges. Checkpoint 553 carries the promoted callers through
   both block-order solvers and branch repair. Checkpoint 554 takes a
   three-call caller through final emission and executes both output
   routes. Checkpoint 555 extends the composed inliner to branching
   callees and verifies the caller and callee profiles. Checkpoint 556
   executes those paths in the emitted PE and at two runtime placements.
   Checkpoint 557 distinguishes the source-address guard alias from the
   translated callee’s primary symbol. Checkpoint 558 binds both symbols
   through final emission and executes calls between translated functions
   in one guarded module. Checkpoint 559 places that module using the
   surviving call profiles and executes the caller at its assigned entry.
   Checkpoint 560 binds cross-function calls to registered interior
   entries after block and function ordering. Checkpoint 572 takes the
   decoded caller through profile admission, branch sizing and the
   default hot/cold split decision. Checkpoint 573 carries those
   fragments into the default HFSort graph and writer order. Checkpoint
   574 reproduces and executes the resulting split code section.
   Checkpoint 575 rebuilds it from saved decoded inputs with upstream
   LLVM and reproduces the function sizes seen after split rollback.
   Checkpoint 594 executes the linked layout of a supplied pair of Intel
   scoring functions. Checkpoints 595–597 recover the actual inputs to
   the default passes for that section. Trace the retained caller and its
   wrapper through inlining, then compare the composed image with a
   captured original run identified by its hash. Checkpoint 617 measures
   executed branches across all five retained layouts and workloads.
   Checkpoint 618 traces extra jump executions to individual repaired
   edges and compares their profile counts with actual block visits.
   Checkpoint 619 restores interval coverage across the retained
   routines and captures the corrected native input graphs. Checkpoint
   620 follows those graphs through native compilation and measures all
   five resulting layouts on all five workloads. Checkpoint 621 verifies
   that Intel’s binary profile reader supplies those same retained graphs.
   Checkpoint 622 follows those records through the packaged trace agent,
   the translator client and its on-disk image identity check.
   Checkpoint 623 recovers section selection and the repeated counting
   of records that span two eligible sections. Checkpoint 624 measures
   the resulting change to the default frequency decision on two
   consecutive calls from the pinned PE. Checkpoint 625 locates both
   counts in the functions that the original discovery pass supplies.
   Checkpoint 626 follows the decoded call flag into default PE boundary
   selection and reproduces the selection and size decisions. Checkpoint
   627 confirms that the section-weighted caller survives on an
   independent PE and measures which callee windows the decoder accepts.
   Checkpoint 628 recovers the eight-byte window gate and verifies
   selection of a four-byte function when the window permits it.
   Checkpoint 629 carries two independent-PE profiles through the native
   inliner and writer, then executes both outputs on x86-64 hardware.
   Checkpoint 679 follows independent leaf traffic through admission,
   inlining and HFSort and verifies the call removal and change in
   physical function order at the writer.
   Checkpoint 680 carries a surviving call through the default HFSort
   merge threshold, Intel's relocation worker and hardware execution.
   Checkpoint 681 verifies the resulting static sections, unwind records
   and execution from the saved numerical PE files.
   Checkpoint 682 follows source and translated returns through the live
   Wine loader and unwinder in both physical function orders.
   Checkpoint 683 verifies the effective call and jump-table target limits
   across all multi-destination count distributions in Intel’s shipped profiles.
   Checkpoint 684 follows target exclusion through the shared promotion
   budget to the guarded paths at two sites in one arithmetic caller.
   Checkpoint 685 reconstructs the trace agent’s choice of profile from
   the loaded image identities and checks 32 selected responses in the translator.
   Checkpoint 698 matches one shipped profile to its Windows Mono library,
   verifies every recorded direct transfer and follows four actual switches
   into the original table-registration decision. Checkpoint 699 follows
   both section constructors and registers all four switches from an empty
   registry when supplied their table descriptions. Checkpoint 700 follows
   the original decoder from the four Mono function windows to those table
   descriptions on the shipped profile and with their outgoing samples removed.
   Checkpoint 701 covers the whole section, follows all 1,386 admitted
   windows through decoding, and identifies the 601 functions and 115
   tables surviving boundary selection. Checkpoints 704–705 follow that
   function set through the default passes and writer.
   Checkpoint 690 joins ordinary calls and bound relative switches in the same
   default promotion budget and verifies both kinds of transfer in the emitted caller.
   Checkpoint 691 follows partially resolved call targets through the default
   inliner and measures the surviving function entries against their profile counts.
   Checkpoint 692 follows those counts through HFSort to the writer’s
   block order and verifies which ranked functions it emits.
   Checkpoint 693 binds the callers, helpers and relative switch tables
   in those orders and verifies the destination of each surviving call.
2. **Trace automatic vectorizer admission.** Checkpoints 497–498 trace
   the generated counter from module construction to the nested count
   decision. Checkpoint 506 follows both nested outcomes through final
   helper registration. Checkpoint 507 verifies an ordinary scalar
   return and its memory writes when an exit consumes a loop result.
   Checkpoints 508–509 reproduce shared result-register counts across
   calls and verify their lifetime across normal module-driver visits.
   Checkpoint 510 verifies automatic selection, lowering and execution of
   a call-free sibling with its original counter. Checkpoint 511 traces
   three omitted fill stores through the same automatic route. Checkpoints
   512–513 reproduce the x86 opcode rules and establish the rounding of a
   naturally widened conversion. Checkpoints 514–515 follow a generated
   two-return helper from native count recognition through the first
   block of its eight-lane plan. Checkpoint 516 reproduces the
   instruction-use walk at both the output and count checks. Checkpoint
   517 follows both arms and their join through the end of source-block
   import. Checkpoint 518 follows the selected plan through emission of
   the header and first arm. Checkpoint 519 recovers both mask builders
   and executes their encoded instructions. Checkpoint 526 follows the
   integer comparison to the broadcast preheader. Checkpoint 527 follows
   a floating-point comparison through both arms, final helper publication
   and redirection of the caller's vector-loop calls. Checkpoint 528
   executes complete scalar and packed helpers with arithmetic on one
   arm. Checkpoint 529 tracks both returned registers through the
   three-call sequence and the arithmetic that overwrites them.
   Checkpoint 530 follows a live return into a caller multiply.
   Checkpoint 531 verifies the complete caller through return, including
   the scalar byte stores and packed groups that retain their original
   destination bytes. Checkpoint 537 follows all 16 floating-point branch
   conditions through packed helper publication and hardware execution.
   Checkpoint 538 identifies which integer flag definitions the planner
   keeps and when it inserts a comparison against zero in the working copy.
   Checkpoint 539 follows the original and inserted comparisons through
   the exclusion scan, plan import and both edge masks.
   Checkpoint 540 recovers the integer comparison selector and the two
   broadcasts used when widening register and immediate operands.
   Checkpoint 541 verifies the packed machine operations and both branch
   masks in published helpers for four 32-bit arithmetic forms. Checkpoint
   542 measures the saved registers and inputs to each of three consecutive
   calls in the add and AND cases. Checkpoint 543 reproduces the instructions
   and register allocation of the four arithmetic mask producers. For a
   standalone scalar comparison imported as an external value, checkpoint
   563 verifies how packed parts, first scalar lanes and the original
   comparison compete at lookup. Checkpoint 564 recovers the uniformity
   classifier and its effect on broadcast and per-lane assembly.
   Checkpoint 565 follows typed IR broadcasts through preheader placement,
   constant folding and cache reuse. Checkpoint 566 reproduces the
   per-lane instruction and cache chains for two independent parts,
   including placement after PHIs. Checkpoint 567 verifies both outputs
   on x86-64 for all archived fixed-width graphs. Checkpoint 568 recovers
   and executes the local EAX immediate forms followed by `JNE`.
   Checkpoint 570 separates the early return for a consumed EFLAGS output
   from the selected eight-lane plan for standalone comparisons.
   Checkpoint 571 follows a scalar integer entry guard through helper
   publication and execution of the entire caller. Checkpoint 582
   identifies the missing IR terminator in the selected machine preheader
   for preexisting internal integer comparisons, including locally defined
   operands. Look for an alternative lowering path in an original
   translation before attributing a published helper to this form.
   Checkpoint 630 verifies publication behind a scalar entry guard on
   two locally computed integers, including wraparound on either input.
   Checkpoint 631 runs independent PE loops through the original caller
   and callee selection and identifies the exact opcode change that
   removes a compiled candidate.
   Checkpoint 632 follows both selected compiled loops through the
   native register analysis and identifies the pointer increment that
   removes them at the first memory-base check.
   Checkpoint 633 reproduces the packed mask for all 16 branches after
   four explicit 32-bit arithmetic producers.
   Checkpoint 634 isolates invariant-base addressing on matched linked
   loops and follows the indexed version through all four filters.
   Checkpoint 635 traces that PE through dependence analysis and the
   clone's unsuccessful counter analysis. Checkpoint 636 reproduces
   how all eight per-pair results affect loop acceptance.
   Checkpoint 637 verifies a successful sibling-loop transformation
   on a linked PE through code placement and hardware execution.
   Checkpoint 638 reconstructs complete caller bytes for that route
   from the scalar graphs and the assigned registers.
   Checkpoint 639 reproduces physical register selection through both
   searches using the original interference graph and processing order.
   Checkpoint 640 uses those choices in the complete caller and verifies
   the distinct remainder and resume registers on hardware.
   Checkpoint 641 reconstructs the initial interference graph from live
   intervals and reproduces the original small-group allocation order.
   Checkpoint 642 calculates the relaxed register restrictions and save
   lists and checks the second-pass assignments through final execution.
   Checkpoint 643 derives the assignment exemptions from first register
   accesses and identifies a stale RAX restore on an exact packed exit.
   Checkpoint 644 derives the numbering order, statement positions and
   preservation regions from the caller graph and lifted statements.
   Checkpoint 645 constructs the complete live intervals and exit sets
   from the lifted caller and compares every visit through both placements.
   Checkpoint 646 preserves the committed scalar index at both exits
   and retains byte-exact replay of the original save behavior.
   Checkpoint 647 derives the allocator's register operands from upstream
   LLVM and the decoded instructions, including newly generated code.
   Checkpoint 648 builds the first register-value graph independently
   for complete scalar and AVX2 numerical functions.
   Checkpoint 649 recovers deferred register producers and checks
   each propagation pass and both directions of the affected use links.
   Checkpoint 650 carries those producers through the complete function
   exit summary, including every outgoing register and export flag.
   Checkpoint 651 imports a linked callee's definitions into repeated
   calls and verifies the snapshots that survive loop recovery.
   Checkpoint 652 reproduces the local and downstream uses of call
   results across deferred joins for all four target-resolution paths.
   Checkpoint 653 derives shared callee-result consumers from the
   decoded functions and predicts the call-output filter on nine images.
   Checkpoint 654 follows the combined call and ordinary-value checks
   through the exact stopping instruction and verifies the counter exemption.
   Checkpoint 655 derives recognized induction updates on eight linked
   images and verifies the five that reach the output filter.
   Checkpoint 656 derives the complete counter and update sets and
   reproduces their publication for loops with two recognized counters.
   Checkpoint 657 predicts all four filter returns and the final selection
   on ten linked images, including the first rejected loop-carried value.
   Checkpoint 658 computes callee eligibility from the decoded program
   and connects it to selection and the later filters on seventeen images.
   Checkpoint 659 uses those decisions to reproduce the emitted code for
   a second read loop across six different helpers and executes all twelve
   source and reconstructed caller variants at the checked placements.
   Checkpoint 660 reproduces the complete virtual read-loop graph and
   follows its six temporaries through physical assignment and emission
   under changing register pressure on seven linked images.
   Checkpoint 661 derives the read-loop assignments and saves directly
   from the source and virtual graphs, including nine choices on the
   second register search under high register pressure.
   Checkpoint 662 verifies both physical register classes at exhaustion
   and distinguishes the neighbor search result from the group field
   Intel stores for a spill.
   Checkpoint 663 verifies width-dependent alias selection across the
   physical register catalogue and executes widened reads using three
   different SIMD destinations.
   Checkpoint 664 reconstructs dependent floating-point instructions
   in the packed loop and checks both fused multiply-add forms against
   independently rounded lane results on hardware.
   Checkpoint 665 follows indexed and fixed-address arithmetic operands
   through widening, SIMD assignment, stack preservation and execution.
   Checkpoint 666 extends register ordering beyond 32 virtuals per class
   and compares the partition and heap paths in the original DLL.
   Checkpoint 667 follows 32 through 65 coefficient uses per loop from
   decoded source to physical register reuse and verified execution.
   Checkpoint 668 reconstructs the AND, OR and XOR operations used with
   floating-point lanes and verifies sign bits and subnormal outputs.
   Checkpoint 669 reproduces once-per-region broadcasts of invariant
   register coefficients, their order and the reaching source alias.
   Checkpoint 670 follows integer bit transfers, packed shifts and shared
   add and mask constants through allocation, emission and execution.
   Checkpoint 671 follows implicit EAX arithmetic through complete callers
   and verifies the corrected index restore with mixed integer operations.
   Checkpoint 672 follows natural register exhaustion from scalar inputs
   to the first unavailable operand binding in the original compiler.
   Checkpoint 673 verifies the emitted save frames and all 256 bits of
   the high registers across the last fully assigned constant pools.
   Checkpoint 674 follows both copies of every allocation record to their
   destruction and identifies the register sets used to build those frames.
   Checkpoint 675 widens copies between integer registers and both SIMD
   move encodings, including overlapping live values and later overwrites.
   Checkpoint 676 follows the separate conversion and rounding builder,
   executes its original operand selection and verifies the source-correct
   rounding result on independently allocated and emitted code.
   Checkpoint 677 follows missing bindings into constant setup and checks
   the reconstruction's scalar fallback against the same linked callers.
   Checkpoint 678 follows truncating conversion through downstream integer
   and float arithmetic and verifies both packed opcodes under all four
   MXCSR rounding modes. Checkpoint 696 follows two competing read loops
   through the enabled pass and verifies the cumulative plan-clear rule,
   physical register allocation and both emitted loops under four measured
   profiles. The 15 compiled application callbacks preserve the forward
   vectorizer's original setting.
3. **Verify a production absolute-table handoff.** Locate an original
   source-to-translation pair with an absolute table and compare the
   writer's relocation state and output with the pinned replays.
   The packaged memory routines supply real absolute-switch inputs.
   Both original front-end paths for those source forms are established.
   Checkpoints 495–496 follow a compiler-produced switch from its raw
   numeric operand through registration, binding and both output drivers.
   Checkpoint 520 measures execution of that switch and obtains actual
   profile-dependent block orders from the default solver. Checkpoint
   521 carries those placements through branch repair and absolute-table
   descriptors, including execution with the descriptor words installed.
   Checkpoint 532 verifies the symbolic dispatch in the same relocation
   queue and identifies the first rejected row at three writer placements.
   Checkpoint 533 traces every located initialization site and the
   address-taking paths inside that state. Checkpoint 534 reproduces
   its default output for absolute and mixed tables. Checkpoint 576
   decodes and executes the packaged routines from raw PE bytes and
   verifies the indirect operands and address references. Checkpoint 686
   follows a compiled absolute switch through full module promotion and
   verifies its default and optional guard behavior on x86-64. Checkpoint
   687 follows the same pass on compiled relative tables through both
   writers and measures when promoted cases skip the table load.
   Checkpoint 688 traces shared switch destinations through the target-mode
   retry and the resulting change of block-order solver. Checkpoint 689
   follows the optional target guards through case-label registration and
   both drivers’ first rejected absolute slot in a compiled relative switch.
   Checkpoint 694 follows rejection of a surviving absolute table through
   the module writer, the profile compiler and the persistent reader.
   Both writers rejected the complete module with the separately optimized
   function still present. Checkpoint 695 establishes when the outer module
   loop follows that result with a profile lookup and which packaged trace
   the original worker's image identity selects. Compare the observed clear writer default against
   a captured production run containing a surviving table.
4. **Verify image emission.** Checkpoints 523–525 follow compiler-produced
   position-independent switches through both output drivers and execute
   the profile-selected layouts on the host. The portable writer reproduces
   alignment and both relative-table relocation types. Checkpoint 535
   verifies the guard, table-address load and eight case slots in the
   same native relocation queue. Checkpoint 536 binds multiple source
   table symbols after layout. Checkpoint 577 reproduces the complete
   profiled section from raw compiler-produced functions and PE data.
   Checkpoint 578 supplies the original CFG edge order, corrects three
   cold layouts and verifies the default solver cutoff on compiled switches.
   Checkpoint 586 follows measured numerical calls through default ordering,
   branch repair, RIP-relative scalar loads and hardware execution.
   Checkpoint 587 follows the caller through measured ordering and verifies
   inter-function tail-jump widths and relocations in the section writer.
   Checkpoint 588 executes the complete relocated pair in both physical
   orders. Checkpoint 589 verifies the default function-order choice on
   the two admitted functions and restores tail edges to the portable graph.
   Checkpoint 590 verifies the earlier default inliner's eight copies
   across five workloads. Checkpoint 591 matches both ExtTSP placements
   and every trial section on those graphs. Checkpoint 592 follows the
   intervening misprediction and false-dependency workers. Checkpoint
   593 verifies HFSort and the writer's final fragment order. Checkpoint
   594 reproduces the final linked sections and executes all five layouts
   with two option sets. Checkpoints 595–603 connect region discovery,
   measured profile counts, admission, cleanup, inlining, branch conversion,
   block placement and dependency-loop selection for up to nine retained
   functions. Checkpoint 604 carries those sets through cold splitting
   and both initial and proposed trial sections. Checkpoint 605 verifies
   HFSort and the writer’s physical order for all selected fragments.
   Checkpoint 606 verifies discovery, symbol resolution and emitted
   fixups for every retained RIP-relative data reference. Checkpoint
   607 follows final repair, normalization, wait rewriting and block
   alignment through the complete modules. Checkpoint 608 reproduces
   every byte and effective reference in their linked code sections at
   two placements. Checkpoint 609 executes those sections across the
   five profile inputs and eleven boundary inputs, checking every
   projected block trace and solver result. Checkpoint 610 identifies
   the exact source unwind objects that Intel indexes for these modules.
   Checkpoint 611 reproduces the metadata appended to the measured hot
   and cold ranges. Checkpoint 612 verifies a deferred RDI save against
   the actual caller on the source and all five linked layouts.
   Checkpoint 613 follows first use of the GS handler through the
   original jump and pointer-data construction. Checkpoint 614 carries
   those blocks into both placed layouts and verifies where each form
   of the jump lands. Checkpoint 615 measures the caller at the local
   jump and at the original handler entry using both Wine dispatch
   wrappers. Checkpoint 616 executes the packaged GS handler on real
   solver frames at three hot and cold code positions. Exception
   delivery on Microsoft Windows remains open.
   Checkpoint 579 discovers the switch extent and its case table directly
   from a sampled PE using the original exception-index behavior.
   Checkpoint 561 joins local and original
   code relocations with plain unwind records on the reordered guarded
   image. Checkpoint 562 verifies plain stack allocation and saved
   registers at every covered instruction of the composed guarded image
   with Wine. Checkpoint 569 reproduces ordinary and GS scope tables on
   the guarded caller and verifies the returned handler and data pointers.
   Checkpoint 583 verifies the C handler's search and cleanup decisions,
   including the effect of shared landing blocks in the supplied source
   scopes. Checkpoint 584 covers the 92 packaged C-scope records and
   identifies one function whose filter can run twice after layout.
   Checkpoint 585 verifies three affected orders selected by the original
   default callback on the complete function using modeled profiles.
   Compare its final linked layout when a matching application profile is available.
   Verify Windows exception dispatch separately against the recorded
   instruction offsets when a Windows runtime is available.
   Resume the Windows LBR format comparison from the checkpoint 379 input
   fingerprint when the exact kernel is available.

Use any newly obtained Intel build under its own SHA-256. A comparison on
that build establishes behavior for that version. The pinned input and the
archived output graphs are required to verify the original checkpoint exactly.
