# Original compact function alignment — 30 October 2026

Checkpoint 262 recovers the optional compact function aligner's size source,
hot/cold limits, integer behavior and caller gates. Nineteen complete original
native owners pass independent checks of all **1,872 serialized image bytes**,
including 616 metadata bytes and 166 interfunction NOP bytes. Six direct size
controls and eight additional annotation controls check the original worker.
The annotation experiment restores its views before ordinary emission, whose
image matches the unmodified control.

The alignment metadata and PE image placement are separate behaviors. The
complete optimizer assigns the requested alignment/limits, while the tested
PE serializer retains 16-byte interfunction packing. Product source 298/build
241 and r37 are unchanged. Optimizer releases remain paused until RE is complete.

## Actual worker and caller

The compact worker starts at `0x3692c0`. Its first runtime-function entry ends
at `0x3692e3` after only seven prologue instructions. The complete routine
continues through five adjacent unwind-directory intervals to `0x369634`.
All five complete intervals are retained; the closed normal flow contains
187 instructions with no unresolved jump.

Caller `0x369660` checks the actual initialized option objects and selects
compact sizing or the fixed-limit alternative. Controlled native invocation
of the complete optimizer establishes the timing: these fields are assigned
during `0x166240`, before final `0x1408b0` serialization.

| Option | Original initialized default |
| --- | ---: |
| `align-funcs` | false |
| `use-compact-aligner` | true |
| `align-functions` | 64 |
| `align-functions-max-bytes` | 32 |

The tests enable optional alignment explicitly. The compiled disabled default
is preserved. Original DLL code is never patched.

## Size and limit contract

The worker visits the physical block vector at function `+0x3e0/+0x3e8`, then
each block's 32-byte MC instructions. Fragment zero contributes to the hot
sum; every nonzero fragment value follows the cold branch. The mixed control
uses fragment seven and the original encoder for actual MOV/RET instructions.

For each instruction, the original builder callback can skip it. Otherwise
the worker checks for a stored size annotation. If absent, it invokes the
provided encoder or the binary context's default encoder and uses the encoded
byte count. The native controls use actual original builder/encoder objects;
no host callback supplies an encoded length. Custom encoder implementations
are not executed in these controls.

It writes these function fields:

| Field | Original result |
| --- | --- |
| `+0x88` | Requested function alignment, stored as a 16-bit value |
| `+0x8a` | For a nonzero hot sum, `min(sum, configured maximum)`, stored in 16 bits |
| `+0x8c` | The corresponding cold limit for a nonzero cold sum |

A zero sum leaves that fragment's previous limit unchanged. It does not clear
the field. With compact mode disabled, the caller writes the configured
maximum to both limits directly. A configured maximum of zero produces a
stored zero for a nonzero measured fragment; this chapter does not infer
another output format's interpretation of that value from the PE observations.

Six direct native controls verify hot-only, cold-only, empty, mixed, wide
alignment and zero-maximum behavior. With seeded limits `0x2222/0x3333`, a
six-byte hot body changes only the hot limit to six; a cold body changes only
the cold limit. Mixed MOV/RET views produce hot five and cold one. Requested
alignment `0x10040` stores 64.

## Stored instruction sizes

Leaf query `0x2e9f10` has no runtime-function directory entry. Its complete
45-instruction normal flow identifies a size annotation in the MC operand
stream: operand kind six separates the architectural operands from trailing
immediates; the top byte of the annotation word is tag eight. The first
matching size annotation wins. The payload is returned as a 32-bit value with
an explicit presence byte. An absent value does not define the output DWORD.

Eight controls operate on borrowed copies of two real, already-lifted MC
instructions. They preserve the architectural operands and restore the
original function before normal emission. No annotated instruction executes.

| Input condition | Verified original result |
| --- | --- |
| Present sizes zero/zero | Encoder bypassed; zero total preserves the old limit |
| Sizes three/seven | Total ten |
| Other annotation tag | Size absent; actual encoding gives six bytes |
| Payload `0x100000006` | Returned size six after 32-bit truncation |
| Size/maximum 65,537 | Final 16-bit limit one |
| Sizes `0xffffffff` and two | 64-bit total `0x100000001`; limit `0xffff` with maximum `0xffffffff` |
| Signed low-56-bit payload minus one | Returned size `0xffffffff` |
| Duplicate size tags | First values three/seven retained over later values |

The original therefore trusts a present size annotation instead of re-encoding
that instruction. Accumulation uses zero-extended DWORD sizes and 64-bit sums;
the final field storage can truncate the limited result. These are measured
original rules, not new optimizer restrictions.

## Native optimizer and PE serialization

Each canonical owner constructs two real source objects, produces original
no-handler metadata, applies profiles, runs the complete default optimizer
with controlled alignment options, emits the image and completes destruction.
A valid borrowed two-node metadata map connects the produced data to lifting.
This is not a complete invocation of the enclosing native frontend.

The independent model uses the supplied isolated-function counts and encoded
sizes to predict HFSort density order. It then models the observed 16-byte
packing, exact NOP bytes, both hot ranges, metadata positions, runtime-function
rows and copied unwind bytes. The first function's hot range includes the
NOP gap to the next function. The model consumes no observed output order,
address or generated byte as an input.

The 19 images cover compact/noncompact/disabled settings, code sizes around
31/32/33 bytes, alternate alignment/maximum values, zero limits and framed
functions. Requested alignment 64 can coexist with a target at offset 48 in
this PE path. Both compact and noncompact controls can produce identical
serialized bytes despite different stored padding limits. These observations
do not establish a 64-byte placement policy for this serializer or behavior
of general ELF/object output. Broader consumers of the recovered fields
remain separate work.

All code, padding and metadata bytes match independently. Both relocation
queues are empty, source bytes remain unchanged, and the distinct output
origin remains untouched in these no-pointer-data cases. No generated image
is installed or executed. The canonical owners and annotation owner finish
with zero observed C++ or other exceptions.

## Evidence and retained setup corrections

Evidence is `evidence/20261030-compact-alignment/`. Canonical `original-02/`
and `audit-02/` pass; `annotations-original-01/` and `annotations-audit-01/`
pass; `byte-audit-01/` independently corroborates 246 instruction boundaries
with GNU decoding, across three selected ranges totaling 1,103 bytes.
The main audit retains eight complete intervals totaling 55,136 bytes and
11,576 instructions, plus the closed leaf query. Those static checks are not
described as native instruction tracing or static-analysis project verification.

The first native setup completes its processes but changes options after the
optimizer and prepends serialized bytes without advancing the emitter's logical
cursor. Its 19 runs remain preserved as diagnostics and are excluded from
positive optional-path coverage. The corrected setup sets options before
optimization and uses two actual functions. The first auditor also assumes
the leaf query has an exception-directory entry; its lookup error and exact
tool are preserved, and the corrected audit retains the closed leaf flow.

No production port or optimizer application is delivered in this checkpoint.
Whole native frontend integration, other output-format consumers and remaining
optimization behavior stay open.

Canonical native aggregate:
`797607adcd5cd25a866e5c5c6b261111b917741a5dfd7b29f1ebad15c087daca`.
Image comparisons:
`81aacef9ffa0324363eb8c30ab3c153bd4b4dbb7f5b483b9eae86df1c3f339ef`.
Annotation native aggregate:
`d10a4db362a50194fa283acc49dacb03d9642681c7880243b2e0757719a13422`.
Annotation comparisons:
`a1cbaa9101808322a08d5d0f77c2c045a7cd0167a05243e88836b65a45828fd9`.
