# Original table production and an extent prediction gap — 31 October 2026

Checkpoint 291 supplies a real read-only section and PIC table to two first
complete source owners. Both original processes complete normally. The full
pre-native model **does not pass**: it predicts two table entries, while the
original records 1,024 entries for this zero-filled 4 KB section. The model,
complete source, packets and predictions remain unchanged; no original run is
retried. This table-boundary behavior remains an open RE item.

Product source 298, compiled core 241 and release r37 remain unchanged.

## Actual source-owned table production

The current function has a 29-byte masked PIC dispatch, two case JMPs and a
common MOV/RET block. Two signed DWORD entries at source RVA `0x9000` point
to its case blocks at `0x7113` and `0x7115`. The rest of the declared read-only
section is zero. The ordinary text section ends at `0x9000`, avoiding overlap;
the original BinarySection constructor and registration own the separate data
section, and its actual memory page is read-only during the experiment.

Original complete lifting at `0x155250` already performs the necessary table
sequence: disassembly at `0x156b06 -> 0x27e780`, context population at
`0x156de1 -> 0x2d8cd0`, per-function postprocessing at `0x156e23 -> 0x280c70`
and `0x156e2b -> 0x281070`, then CFG construction at
`0x156fae -> 0x281820`. No fabricated table object, map, symbol or MC annotation
substitutes for that path. The complete lifter walk has two unresolved indirect
jumps; this chapter binds the selected sequence without claiming full closure.

The observed function has four actual blocks. Alternative layouts make case
block 21 or case block 19 empty after whole FixupBranches. Each remains present
after whole NormalizeCFG. Direct original queries identify the dispatch block's
table and show that the empty case is not a primary/secondary entry. The
blocks have no EH successors or landing-pad flag. These outputs are consistent
with the recovered table-predecessor guard. There is no native worker-entry or
guard-branch census, and no ordinary-removal progress witness in this function;
that stronger composition control remains for the next checkpoint.

## Frozen prediction failure

The first model predicts two symbol entries, two address entries and no table
at base-plus-eight. All twelve captured stage views instead contain 1,024
symbol entries and 1,024 address entries. The first two target the declared
case blocks. The remaining 1,022 addresses equal the source function end
`0x711d`; their entries share one further symbol. The producer rule that scans
this padding and creates that fallback remains to be fully recovered.

This is not silently fixed in the model. The original two-entry predictions
remain in `original-01/predictions-before-native.json`. The observation report
records **36 mismatches**: 24 symbol/address count predictions and twelve
base-plus-eight lookup predictions. Its result is explicitly
`observations-verified-with-prediction-gap`, with
`full_pre_native_model_pass=false` and
`table_extent_source_model_validated=false`.

The failed first auditor and its actual process/source are preserved. The
first observation reporter then incorrectly required an offset annotation on
every dispatch instruction. Complete lifting retains that annotation on the
indirect JMP but not on these four nonbranch instructions. The corrected
reporter records eight absent/two present observations; all actual annotation
bytes remain covered by exact dispatch-block retention. This reporter-only
correction changes neither the frozen table prediction nor any native input.

## Lookup behavior recovered independently

Table annotation query `0x2e9980` locates the generic sentinel, finds tag three
and returns its signed 56-bit payload, or zero if absent. The basic-block
table query skips trailing pseudos and applies that query to the last ordinary
instruction before consulting the function's table map.

Function lookup `0x278d20` finds the preceding map key and uses
`max(symbol-vector size, address-vector size) * entry size` as its extent.
A nonempty table accepts the half-open byte range, including unaligned
interior addresses. A zero-sized table accepts its exact key. This explains
the observed base-plus-eight result when applied to the actual 1,024-entry
header; it does not validate the model's incorrect producer-count assumption.

All 84 direct lookup queries agree with that generic formula on the captured
headers. All 48 block-table queries and 48 block-entry queries agree with the
source graph. The experiment does not query the actual expanded range's far
end; a fresh boundary/producer control is still needed.

## Separately verified states and ownership

Independent LLVM decoding precedes the original runs and agrees on all nine
source opcodes. The observation audit checks all five dispatch opcodes and
38 prime-operand observations across the two owners. Original LEA symbolization
is tied to the actual table name vector rather than treated as a raw immediate.
Pointer-valued runtime annotation literals are not independently predicted.

Every frozen CFG, ordered predecessor, Count/Miss, block-count, function-order
graph/index/publication and branch-repair stage prediction matches. The
indirect dispatch analysis rejects four times and leaves the complete dispatch
block byte-exact in all twelve views. Thirty-two selected whole-Fixup decisions,
48 block states, 36 function headers, 24 ordinary retained-MC observations and
two semantic fixed points agree. Four whole Normalize calls report zero
removals and zero duplicate candidates.

Ten retention observations preserve the captured `0xb8`-byte table prefix and
both complete vectors exactly. This is a prefix capture, not a proof that the
whole table allocation has size `0xb8`. All 12,288 symbol entries and 12,288
address entries are included in those stage observations. Both actual source
page protections restore before destruction. The six original source functions
and all complete pass/source/translation owners destroy normally, with source
bytes and DLL text unchanged and no exceptions.

All 1,694 guarded instructions have paired single steps across 158 distinct
native Fixup boundaries. GNU decoding binds 4,209 selected table/postprocessing/
caller boundaries across 22 ranges / 16,293 bytes, in addition to the reused
1,212-boundary Fixup binding. The later exploratory table-scanner walk has
494 closed normal-flow instructions, but its producer contract is not yet
modeled or independently validated here.

Evidence: `evidence/20261031-table-normalization/original-01/result.json`,
retained `audit-01` failure, `observations-02` reporter failure, and
`observations-03/contract.json` / `comparisons.json`. The original scheduler
is unchanged; no worker census, earlier main stages, full frontend repetition,
emitted application or optimizer release is claimed. Table extent/fallback,
an ordinary-removal progress witness, EH/CFI producers and broader composition
remain open.
