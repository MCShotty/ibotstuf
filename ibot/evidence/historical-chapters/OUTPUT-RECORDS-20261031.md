# Original dynamic output records — checkpoint 298

The five completed images from checkpoint 297 already contain all fifteen
dynamic output records. They occupy container `+0x60`, with stride `0x68`.
The empty vector at `+0x38`, stride `0x58`, is a different container. The
checkpoint-297 inference that final function metadata still needed a frontend
writer was wrong. Its sealed document and auditors remain preserved; the
current documentation now points to this correction.

Five fresh native container controls also match a new model frozen before
execution: 202 original insertion calls, 167 new records, 35 duplicate lookups,
40 vector allocations and 207 independently checked tree states. All 6,423
record views agree, with zero comparison gaps. This is original code running
under workspace Wine, not an optimizer application or an application benchmark.

Canonical evidence is `evidence/20261031-output-records/audit-02/contract.json`.
Comparisons SHA-256:
`455c1818a59e2d3febfe39883fe0450af9f6128864bdf996c0291ed7854cebd3`.
Product source 298, compiled core 241 and release r37 remain unchanged.

## Original record identity and insertion

Original MSVC RTTI at vtable `1e6dc28` names the class
`TranslationFunctionInformation`. Its observed layout is:

| Record offset | Bound meaning in this scope |
| --- | --- |
| QWORD `+00` | Original class vtable |
| DWORD `+08` | Source module RVA |
| string `+10` | Name; empty in these controls |
| byte `+30` | Redirect flag |
| DWORD pair `+34/+38` | Hot code range |
| DWORD pair `+3c/+40` | Cold code range |
| DWORD pair `+44/+48` | Further range; zero here, broader role not assigned |
| DWORD pair `+4c/+50` | Data range; current function's PIC table here |
| DWORD pair `+54/+58` | Hot runtime-function/unwind extent |
| DWORD pair `+5c/+60` | Cold registration extent; equal offsets mean empty |

C++ padding, including the upper half of the source-RVA slot, is not a field.
The twelve range DWORDs are all zero on insertion. The name starts empty with
the original short-string capacity fifteen.

Complete result constructor `df060` creates the ordered index at `+50/+58`.
Complete insertion method `df8c0` uses an unsigned DWORD key and stores the
record's vector index, preserving insertion order independently of tree order.
It returns the actual record address. A duplicate key returns its existing
record and retains its first flag, even when the new flag differs. It does not
append a second record or update that flag.

The original grows vector capacity by `max(required, old + old/2)`. The largest
control reaches eighty records with capacity ninety-four. The forty
allocations include the original aligned large-allocation path and record
moves. Every saved record and index remains consistent through growth.

| Fresh control | Calls | New records | Final capacity |
| --- | ---: | ---: | ---: |
| Duplicate keys, opposite flags | 6 | 2 | 2 |
| Zero, high-bit and maximum unsigned RVAs | 8 | 5 | 6 |
| Ascending growth and repeated keys | 88 | 80 | 94 |
| Descending growth and repeated keys | 58 | 49 | 63 |
| Alternating tree order and repeated keys | 42 | 31 | 42 |

All controls use complete original construction, insertion and destruction.
The observer only reads constructed containers and records. Independent checks
verify ordered unsigned keys, map indices, parent/extreme links, root color,
red-child restrictions and equal black heights after every call. Original
destructors return without exceptions; executable text stays unchanged.
The direct insertion method's unsigned key domain does not establish the same
domain for the whole frontend or its source-relative address checks.

## Saved promotion-image metadata

The existing checkpoint-297 events already dumped the `+60` records under
the historical event key `auxiliary_records`. Reading those bytes is a
post-native observation, not a new pre-native prediction or a new image run.
All 1,560 bytes are retained; only defined fields are compared.

Each image has records in current / caller / callee placement order. Every
source RVA, class pointer, empty name, redirect flag and range DWORD agrees
with the original code and the previously frozen code/table/runtime layout.
The current function's table range is separate from its hot code range. Its
runtime extent includes the twelve-byte runtime entry and its unwind data;
the absent cold extent uses equal offsets, which need not be zero. This
matches the original installer's existing emptiness convention.

Original emission calls insertion at `141894` and updates actual record
ranges through its source-RVA index later in the same call. No further
frontend writer is necessary to create these records. The two mapping-vector
headers have three-entry extents; these saved fixtures did not dump their
contents, so this chapter does not infer their actual entries.

The optional memory-target owner still has the original absolute-relocation
assertion and no returned image. Its source, model and inputs are unchanged;
no owner is rerun, no global byte is forced and no assertion is bypassed.
The broader meaning of global byte `21a82c0` remains unresolved. The closed
frontend CFG and selected state cleanup bodies are retained as static evidence,
not a full native frontend execution or proof about indirect state writers.

## Evidence and limitations

The new native model is SHA-256
`9440ce66a84e91250e7ee73ac1f0e13efc7ea71ae9999c94fb9f3054fdf195f4`;
the C fixture is
`750ce45141fcfafd56236b9ee070e9a19a9a9e7b7f915ee9a5bd88f44cc1fdcc`.
Source, inputs and predictions remain unchanged after execution.

Independent GNU decoding matches 1,582 selected instruction boundaries.
Selected memory binding to the existing read-only static-analysis project covers
27 code/data ranges, 6,023 bytes. The different cached executable metadata
hash is retained; selected bytes match the supplied original DLL. The complete
frontend decompile times out at the existing sixty-second limit; its original
assembly and three byte-bound switch tables remain available. No tools are
reinstalled and no second whole-frontend decompilation is attempted here.

The first auditor retained a host-side event-selection error: checkpoint-297
streams begin with option observations, so reading `vendor_base` from event
zero raises `KeyError`. Versioned audit-02 selects the actual `ready` event.
Both executed sources and failed logs remain. No native control, model or
prediction is changed to fix this auditor.

This checkpoint adds output-contract evidence, not another optimization pass.
Register-target promotion, remaining table/function-data forms, the optional
absolute-data path and broader composition remain open. No generated code is
installed or executed and no optimizer application is issued.
