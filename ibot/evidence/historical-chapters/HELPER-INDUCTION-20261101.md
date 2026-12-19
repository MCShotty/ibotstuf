# Synthetic helper induction graph — checkpoint 307

The original helper's missing recurrence is now visible in its actual Use
graph. The compare receives an ADD whose input is the preheader XOR. That
seven-value graph contains no phi linking the counter across iterations.
This explains why the selected count path receives a constant SCEV class
instead of an AddRec. The remaining producer question is which original
definition-merge path leaves that graph in this state.

All eleven fields of a separately frozen wrapper prediction match. This is
a prefix prediction and a subsequent graph observation. The original whole
pass again rejects in its nested worker, then faults at `31bf4f`; no completed
vector transformation is claimed.

Evidence: `evidence/20261101-vector-helper-induction/`.
Canonical audit: `audit-02/contract.json`, SHA-256
`8e6356acc80c2304bc5dc36704dcc0251c690349c45825e39c8418389495d19b`.
Comparisons SHA-256:
`f18b32748a95647a3ef025a1897c9c26fc96883310a8a05a94f0e59f839f8c65`.
Source 298, compiled core 241 and release r37 remain unchanged.
No optimizer application is issued.

## Original wrapper prediction

The register factory's base is the compiled constant **400**, returned by
builder slot `2e0` / `7a4fb0`. It is not the MRI register count of 388.
Factory constructor `7f6380` initializes its allocation counter to zero;
`31a830` obtains IDs as `base + 4 * prior_count`, with its type tag. The
relationship uses the actual factory state on entry. It does not assume
every helper in every module starts with IDs 400 and 404.

The fresh owner has new constants, returns 449/457 and a 64-trip profile
with 1,297 entries. Its source preserves the array argument in R13 and keeps
the four-register / 40-byte Windows frame. The native observer captures
factory state on entry, the generated wrapper on return, and the nested
compare's bounded Use graph. Its source and prefix model are frozen before
the original is invoked. No checkpoint-306 owner is rerun.

The eleven matched fields cover:

- Base 400, an allocation-count increment of two and the factory's module owner.
- Integer type ID 13 and four-register-ID spacing between counter and bound.
- The selected XOR, ADD and compare opcode families.
- Three equal XOR register operands; ADD with equal destination/source and
  immediate one; compare with counter followed by bound.

The actual factory count changes from zero to two. The generated forms are
`XOR32rr` (`4cfc`) on register 400, `ADD32ri` (`23c`) on that register and
`CMP32rr` (`4f6`) comparing 400 with 404. Four generated basic-block headers
have predecessor/successor counts `(0,1)`, `(2,1)`, `(1,2)` and `(1,0)`.
The capture includes their complete MC instructions and operands. It does
not include separate predecessor/successor pointer arrays or claim a complete
independent serialization of every CFG metadata field.

## The actual abstract graph

The graph's source MC addresses and instruction/operand bytes match the
captured original wrapper. Its seven values are:

| Value | Inputs |
| --- | --- |
| Compare / `Inst77_EFLAGS` | Counter ADD, unknown bound |
| `Inst76_VirtualReg_400_EFLAGS` / ADD | Preheader XOR, integer one |
| `Inst58_VirtualReg_400_EFLAGS` / XOR | Two initial register-400 values |
| `VirtualReg_404_0` | Null incoming value |
| First `VirtualReg_400_0` | Null incoming value |
| Second `VirtualReg_400_0` | Null incoming value |
| ConstantInt one | No operands |

All six instruction-like values have their phi marker clear. The captured
ConstantInt stores value one and width 64; that immediate object's width is
distinct from the selected 32-bit counter instructions. The complete bounded
graph has no truncated or unreadable value, operand range or name.

The recovered private User layout is also verified against these records:
operand count is `DWORD[4] & 07ffffff`; Uses are 32 bytes. With bit 30 set,
the Use array is indirect through `value-8`; otherwise it precedes the value.
Each Use's first QWORD supplies its child value. Original `7f9220` uses
pointer tag `0x4` for its iterative SCEV worklist, not as a value address.

The nested count solver observes SCEV classes zero and fifteen on the left
and right. **Class zero means Constant; it is not a captured numeric zero.**
The numeric payload of that SCEV Constant's separately allocated ConstantInt
was not directly copied. No claim about that payload is needed to distinguish
the missing AddRec or the constant-right rejection from checkpoint 305.

## Definition merging now under examination

`7ed0a0` initializes physical register state using MRI's register count.
`7ef5a0` forwards known predecessor definitions and marks unresolved
predecessors with AbstractBlock byte `12a`. It also forwards virtual maps.

The later `7efa50` distinguishes two paths. With byte `12a` clear, it calls
the full `7f2d40` fixup. That function has separate physical-array and
virtual-map traversal. The deferred path invokes `7f4850`, whose loop visits
physical IDs one through `MRI.count-1`. It does not itself traverse the
virtual maps. This is a concrete difference between the two original paths,
not evidence that the original lacks all virtual phi support.

The fresh capture did not directly copy the loop header's AbstractBlock
`12a` byte or record which fixup was called for that header. Binding that
specific route is the next task. The generated block order and backward edge
make it a focused producer question; another unchanged owner is unnecessary.

## Verification and limitations

The audit verifies frozen source/input hashes and the pre-native receipt,
all eleven prefix fields, all seven graph values and their source MC bytes.
There are 129 selected decisions and 7,403 distinct watched boundaries.
The observer reports no dropped records. It does not invoke application code.
Neither machine lowering nor a normal whole-pass return occurs. Final whole
owner cleanup and preservation remain unverified for this failed observation.

The original nested worker returns false. Its caller consumes the unset
output slot and faults at `31bf4f`, with RSI zero in this owner. Checkpoint
306's RSI two belongs to that earlier owner. Audit 01 incorrectly assumed the
old stack value; its source and failure are retained. Audit 02 records the
actual value without changing the model, native data or original run.

Twenty-six closed normal flows contain 6,181 operations. The ADD-family
classifier has an explicitly bounded 156-byte index table, all entries zero,
and one target at `2e5109`; the earlier unresolved walk is retained.
GNU independently matches 11,816 instruction boundaries. Seventy-eight cached
ranges / 51,075 bytes match the pinned original DLL `450c09e3...`.
The cached identity receipt SHA-256 is
`a0ab682f09958ad27fc9333ab454287e515a494765a7a5487b5dfeda655a6591`.
Its executable metadata still differs (`fc5f7d3b...`), so this remains selected
memory agreement. Inferred static-analysis parameter types and merged tail presentations
are not treated as a complete private ABI contract.
