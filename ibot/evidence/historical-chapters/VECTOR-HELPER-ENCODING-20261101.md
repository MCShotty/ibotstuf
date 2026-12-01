# Original vector helper import and encoding — checkpoint 316

A fresh composed original worker now produces a real helper owner and encodes
its complete instruction list:37 MC records become223 bytes and16 fixups.
The byte stream decodes as sixteen256-bit broadcast/multiply pairs, a constant
return-value broadcast and RET. The pseudo marker emits no bytes.

All22 frozen prediction fields match. The helper's mutable operand arrays are
deep copies, while all sixteen constant-expression identities and their order
are preserved. The source vector output and helper instructions remain
unchanged through encoding. Actual emitter, module, context, pass and enclosing
owner cleanup return. Visitor/manager lifetime remains explicitly limited to
the private process; complete cleanup for those two objects is not claimed.

Evidence: `evidence/20261101-vector-helper-encoding/`.
Canonical audit: `audit-01/contract.json`, SHA-256
`5991c8c328890a2df658a0bb063ae5a6bb4a621960d7460e53f86630f08eccfe`.
Encoded helper SHA-256:
`7ecfa1ea74440673e45df6dfaf2f353a8bed3b894061fe099dde370ecb85bf2b`.

## Actual helper construction

The fresh input uses returns607/613, sixteen distinct constants
`2.0625 + j/128`, and profile136 iterations per entry/1879 entries. Its source,
profile, owner names and frozen contract differ from checkpoint313. No earlier
owner is replayed.

The declared constructor/use-replacement component invokes original31df40,
which returns1 and a real vector body. The consumer follows31bc10's import
rules with original component APIs:2d7d00 creates the BinaryContext-owned
helper,2a2830 creates its block,26d3b0 copies operand storage,26d480 transfers
that copied storage,2a2a20 handles vector growth, and2a2780 updates pseudo
metadata. The non-growth insertion path follows the original inline sequence.

Return/compare predicates stop at CMP32rr, leaving36 copied records. The
original builder's7c0 slot, target7a8710, appends RET64. The helper therefore
has one block,37 records and one pseudo. Every copied record retains its source
opcode/flags/location, operands and expression objects; mutable operand
storage is separate. No output pointer, branch result or arithmetic flags are
forced. This is a composed consumer, not a successful whole31bc10 invocation
or automatic whole-entry transformation.

## Complete instruction encoding

A separately owned original emitter uses the actual BinaryContext's metadata,
MCContext and subtarget. All37 calls return. Independent Capstone and GNU
decoding agree on36 complete hardware instructions:

- Sixteen `vbroadcastss ymm1, [rip+disp32]` / `vmulps ymm0, ymm0, ymm1` pairs.
- `mov ecx,607`, `vmovd xmm1,ecx`, `vbroadcastss ymm1,xmm1`, then `ret`.

Marker35 contributes zero bytes. The sixteen broadcasts each produce one
kind128 fixup at instruction-relative offset5. The saved per-call buffer
offsets map those fixups to offsets5,18,...,200 in the concatenated223-byte
stream. Each captured fixup's binary-expression wrapper retains the original
constant expression as its left operand. Only24 wrapper bytes were captured;
its right operand/addend was not copied by this native fixture.

The displacement fields remain unresolved zeros. This checkpoint encodes
instructions and preserves relocation identity; it does not execute that byte
stream, allocate/install a helper image or invoke the complete image emitter.
Actual fixup consumption and the automatic caller/helper composition remain
to be bound.

## Verification

The native owner exits0, retaining219 selected decisions and9743 watched
original boundaries. Ten closed normal flows contain957 operations. GNU
matches10700 selected original boundaries;113 cached ranges/49020 bytes agree
with the pinned DLL. Cached-range receipt SHA-256:
`86244932391d8ffdf9087a577143c14c7114718c0233b268de25204b4d53cafe`.
Selected agreement is not whole-cache identity.

The original source payload/TEXT and all45 protected inputs/products remain
unchanged. No old owner or held path is retried, and no application code is
installed or executed. Source298/core241/r37 remain unchanged; no optimizer
application is issued.
