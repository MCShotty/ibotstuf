# Complete original TableSEH pipeline

Checkpoint 253 connects actual raw SEH/GS-SEH production to complete original
lifting, profile application, default optimization, image emission and object
destruction. Four canonical native lifetimes pass under Wine. Independent
checks match all 416 serialized image bytes, the actual exception links,
generated scope-end symbols and relocation queues.

## Raw source production

The sealed generic producer executable first accepts four declared raw tables:
regular/GS variants with either filter sentinel one or filter RVA `0xb010`.
The original producer selects descriptor/data tags zero/four without a supplied
parser or fabricated data kind. It observes two handled C++ rejections for
regular SEH and one for GS-SEH; no other exception occurs.

The source contains one scope with begin RVA `0x7004`, end RVA `0x7040` and
jump target RVA `0x7060`. The twelve trailing bytes contain the declared GS
flag word and two zeros. The full-pipeline fixture changes the source body to
a 72-byte fixed frame with an ordinary CALL at `0x7004`; matching unwind data
describes that allocation. This gives scope reconstruction a retained
instruction inside the protected interval. No source or generated instruction
is executed as a workload.

The produced expanded scope's first sixteen bytes are checked as observed
fields: `0x7004, 0x7040, 0, 0x7060`. Its third DWORD is not treated as the raw
filter RVA. All four scope-symbol fields initially contain zero.

## Actual phase connection

Full source lifting creates labels/blocks at offsets zero, four, 64 and 96.
It sets the SEH family byte to one and the original inliner rejection flag.
The native candidate classifier rejects these functions at every observed
stage.

Complete profile application creates the actual exception edge from block four
to block 96 and its matching reverse edge. The original optimizer removes all
114 source NOPs per function, deletes empty block 64 and retains blocks zero,
four and 96. The protected CALL remains in block four. Its exception link and
the normal repaired graph remain intact. Across four functions, 472 source
instructions become sixteen retained instructions.

During complete emission, the writer scans those real exception links. The
scope begin uses block four's label. A newly generated `.LDUMMY0` end symbol
gets output value nine, immediately after the five-byte CALL beginning at
output offset four. The source end label at offset 64 stays undefined and is
not used as the emitted end. The jump-target label at source offset 96 also
gets output offset nine.

| Output field | Sentinel filter | Function filter |
| --- | --- | --- |
| Scope begin/end | 4 / 9 | 4 / 9 |
| Filter | 1, preserved | 20, relocated |
| Jump target | 9 | 9 |
| Main handler | 14 | 14 |
| Hot code range | `[0,32)` | `[0,32)` |
| Runtime-function row / unwind info | 48 / 60 | 48 / 60 |
| Complete image size | 104 | 104 |

Original symbol preparation creates two thunks in each case. With raw filter
one and a nonzero source base, the second thunk targets `base + 1`. The output
writer still preserves the raw sentinel one instead of using that thunk in
the scope row. This confirms the earlier isolated arithmetic/connected-writer
observation through the actual enclosing pipeline; it does not establish a
broken emitted sentinel.

## Image and ownership checks

The independent image model derives the retained SUB/CALL/ADD/RET body, both
RIP-indirect jump thunks, alignment, pointer data, runtime row, unwind slots,
scope and preserved twelve-byte trailer. The output contains twelve external
records: four original CALL relocations and eight absolute pointer records.
Eight internal records connect the thunks to their pointer slots. A separate
materialized model verifies every CALL/JMP target by disassembly.

All bytes of the distinct 64 KiB output-origin allocations match the predicted
absolute pointer data. Serialized CALL and thunk displacement placeholders
retain their separate relocation records. The source images and original
loaded text remain unchanged. Complete owner, result-container, source-object
and metadata-record destructor sequences return; the six expected producer C++
exceptions are separate from zero additional pipeline/destruction exceptions.

The first complete four-case campaign also passed. A second read-only observer
captures exception-vector contents and all scope-symbol names/values, resolving
the phase connection without inferring them only from final scope bytes. Its
images match the first campaign exactly. Only the second campaign is counted
in the canonical four-lifetime totals. The initial audit used a trailer offset
four bytes too early; its source/failure is retained. Audit 02 corrects that
offset and passes without another native run.

| Evidence | SHA-256 |
| --- | --- |
| Raw producer observation | `3cbe2e7d6876731c6867bd7c656274f00b857cedf9c69cc7a693ec08cbab7ec9` |
| Canonical full native pipeline | `a7623cc6a54ea918eefa2f4ec7b0c4a1a469286dbb92074ce7ee018d9c94757c` |
| Independent comparisons | `60436036bb14a75d266a4ff8f1d90c7f234109b86340a9e9c98819c621bc63f8` |
| Full-pipeline fixture source | `fde5c862955baf3f11539ede19f2477ebe2ce704a2753b7e2e99325e4792598c` |
| Full-pipeline executable | `115ba714fbe14149dbf35785e9860f5abd3fc5fc6ab23eee381cac48f3638b81` |

Evidence is `evidence/20261030-table-seh-source`: raw `original-01`, canonical
`full-pipeline-02` and `audit-02`, with the first full observer retained.
Complete exception-directory extents for boundary selection, link preparation,
symbol preparation and scope output retain 1,036 instructions / 3,980 bytes
before selected interpretation.

The source metadata lookup view remains an explicitly supplied borrowed tree;
all handler data, backend functions, links, labels, thunks, output placement and
destruction come from original code. Whole-source discovery, broader scopes and
handler/filter execution retain separate boundaries. No installer or
application executes. Product source inventory 298 and compiled build 241 are
unchanged. Optimizer releases remain paused until RE is complete.
