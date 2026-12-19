# Original scratch-register selection — checkpoint 301

Eight fresh original owners establish the general-purpose scratch fallback
used by jump-table target promotion. Every pre-native prediction matches:
the original class and its order, 112 alias queries, 37 definition queries and
all sixteen complete MC/CFG/profile states. Five controls produce ten guards;
three remain unchanged. There are zero comparison gaps. The supplied original
Windows DLL runs under the existing workspace Wine 11.19.

Canonical evidence is `evidence/20261031-register-fallback/audit-01/contract.json`.
Comparisons SHA-256:
`9d5796db79f3b5ce4f8b095af0aa66c2672e540a66170b0e00a199a553c2a227`.
Product source 298, compiled core 241 and release r37 remain unchanged.
Optimizer applications remain paused while reverse engineering continues.

## Original candidate order

Builder vtable `1d47180`, slot `+520`, resolves to `79ef00`. It returns the
register-class record at `MRI+18+960`. Each real owner identifies that record
as original RVA `17231a0`, within class array `1722840`. The original name is
`GR64_NOSP`, with 31 ushort members at `17ce3e8`. The count is the word at
record `+14`; the original record, member bytes and name all bind to the pinned
supplied DLL.

The actual register-ID order is:

```text
51,54,56,60,55,119,120,121,122,292,293,294,295,296,297,298,
299,300,301,302,303,304,305,306,307,53,125,126,123,124,52
```

The class contains extended-register IDs above 299. Exploratory scans that
assumed a sixteen-member class or filtered out these higher IDs are preserved
as discovery artifacts; their empty candidate sets were not native failures.
The complete class was recovered and independently checked before native
execution.

The selected original CFG at `32cec6..32d0e3` first considers the annotated
index register. It rejects an unavailable index or one present in the
dispatch's register-operand set. Fallback then walks the class in stored
order, rejecting each live member and each dispatch operand. The first
eligible member is stored as the target scratch register; exhaustion records
zero. The model covers these observed paths with actual exit-policy byte zero.
It does not replace the original liveness analysis with a guessed register
list or alter any original annotations.

## Width-sensitive alias and definition masks

Builder slot `+5d8` resolves to `2ea0c0`. Its selector chooses between two
existing arrays of 0x48-byte bitvectors: selector zero uses builder `+1a8`;
selector one uses `+1c0`. Original definition-mask helper `2eb170`, at slot
`+660`, selects one while collecting explicit and implicit definitions.
Original liveness transfer `330e10` removes the resulting definitions and
then adds the register-use aliases selected with zero.

Fresh real-object queries confirm the relevant distinction. For RCX64, both
selectors include RCX and its aliases. For ECX32, selector zero includes the
64-bit parent, but selector one excludes that parent. EDX32/RDX and
EAX32/RAX show the same distinction. A full-width R8 definition includes R8.
All seven selected register IDs and both selectors match the frozen model's
projection onto the complete 31-member GP class.

The independent original definition queries operate on the actual lifted
source MCInsts. A MOV64 definition includes its GP register in the kill mask;
the tested MOV32 definitions do not include the 64-bit parent. This explains
why an architectural zero-extending write did not free RCX for the earlier
MOV32 control: this original analysis preserves the parent's liveness in
these paths. Checkpoint 299's failed partial hypothesis remains unchanged;
these are new predictions on new owners, not revised outcomes for that owner.

All complete returned masks are retained, with bounds and high-bit checks.
The frozen alias model deliberately predicts their GP projections. It is not
a claim to model every non-GP alias or all instruction implicit effects.

## Eight fresh source controls

Every function contains the real 19-byte PIC dispatch and two 32-byte source
destinations, at offsets 19 and 51. Distinct constants, return values and
profile weights make these new owners. All use repeated destination indices
`[0,0,1,1]`, real target-promotion input true, memory-promotion false and the
registered address-relativizer input true. Source values and original CLI
records freeze before execution and restore after use.

| Definitions in the destinations | Original scratch | Guards | Rule verified |
| --- | --- | ---: | --- |
| RDX64 on both paths | RDX / 56 | 2 | GP fallback works |
| R8 on both paths | R8 / 119 | 2 | Extended-register fallback works |
| R8 followed by RDX64 on both | RDX / 56 | 2 | Class order takes precedence over source-definition order |
| RDX64 followed by RCX64 on both | RCX / 54 | 2 | Available index register is preferred |
| EDX32 on both | zero | 0 | Partial definition does not free RDX64 |
| RDX64 on only one path | zero | 0 | All-successor liveness matters |
| RAX64 on both | zero | 0 | The indirect jump's RAX operand remains excluded |
| ECX32 followed by RDX64 on both | RDX / 56 | 2 | Unavailable partial-width index uses GP fallback |

The five positives produce the predicted LEA / CMP64rr / JE guard chains
and preserved JMP RAX fallback. Their exact MC operands, physical/layout
order, source offsets, ordered predecessors/successors and branch counts/misses
match the frozen complete graph model. The three negative graphs remain
unchanged. No source case or real function-data vector is replaced.

## Evidence and scope

The eight original whole-promotion calls finish on 24 source functions with
original cleanup and no unexpected exceptions. Complete final graphs contain
34 blocks, 36 edges and 349 MC instructions. Twenty-four full table snapshots
retain 6,144 bytes; 96 named annotation queries agree with the model.

Read-only original class/alias APIs inspect real owner objects. The separate
definition query writes only its caller-owned result bitvector, with source
MC headers checked unchanged. No MRI, builder, MC/CFG, liveness, annotation,
unknown state or original instruction is assigned by these observers.
All original option records, source images and original executable text
restore or remain unchanged. No original owner is rerun.

GNU independently matches 1,042 selected original instruction boundaries.
Twelve selected static-analysis memory ranges / 4,126 bytes bind to the supplied
`450c09e3…` DLL. The existing database's executable metadata remains
`fc5f7d3b…`; only selected memory identity is claimed. The cached alias/definition
decompilation and its sparse reference output are preserved with exact range
identities. Existing static-analysis artifacts are reused without installation.

The separate frozen model is SHA-256
`142a9c67df418a024c98d43d3380ec30851e692a56d46a9fd524c2c10d91a9af`;
the C fixture is
`6dcd79040af92f951f30c2bb3df522236eeca64b10198198ba65929c8898acd5`.

This checkpoint establishes the selected scratch-selection and width rules,
not new image-emission coverage. Checkpoint 300 retains its complete RCX
promotion/order/image result. Full non-GP alias construction, other liveness
policies, non-PIC/shared table forms and broader frontend/main composition
remain open. The earlier memory-target rejection and held paths are not
retried. No generated/source execution, installation or optimizer application
is issued.
