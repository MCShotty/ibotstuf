# Complete original typed FH4 emission

Checkpoint 252 connects typed FH4 catches to the complete original output
pipeline. Two fresh native lifetimes pass, for regular and GS source records.
The executable is reused byte-for-byte from checkpoint 251: no new fixture
executable or optimizer build is needed. The only input change is a declared
twelve-byte raw catch-table replacement.

The source catch header changes from `0x20` to `0x22`, enabling the type-RVA
field. The inserted source type is RVA `0x6000`; its header and `fixture.Type`
name already exist in the owned image. The source retains compressed relative
continuation offsets seven and 32. This is the raw source format, not the
output packer's absolute-RVA representation.

Each lifetime follows the unchanged complete raw-producer, lifting, profile,
default-optimization, emission and destructor sequence. The borrowed metadata
view retains checkpoint 251's input boundary. No catch, cleanup, handler,
installer or application executes.

The independent model predicts and matches both complete 204-byte images,
including all 200 metadata bytes across the pair. Each image has four thunks,
four pointer records and one 32-byte type record. The type's destination symbol
is the exact pointer placed into the prepared catch's type-symbol field.

| Output | Offset or value |
| --- | --- |
| Hot code range | `[0,40)` |
| Cloned type data | `[64,96)` |
| Catch-handler pointer slot | 96 |
| Runtime-function row | 104 |
| Unwind information | 116 |
| Output catch type RVA | 64 |
| Output catch handler RVA | 27 |
| Output catch continuations | 4, 4 |

All eight external absolute and eight internal RIP-relative relocation records
match the model. Every byte of both separate output-origin allocations matches
the predicted absolute pointer slots. A materialized model disassembles to the
expected RIP targets. The two images otherwise match after normalizing the
copied GS flag field. Source images and original loaded text remain unchanged.

The original output path also normalizes the **expanded heap catch header** in
place from `0x22` to `0x2a`, setting the absolute-continuation output bit. Its
other source-value fields remain unchanged while symbol fields are filled.
The actual raw source table remains `0x22`. The encoded output catch header is
`0x2a`, with its relocated type/handler and continuation RVAs.

Audit 01 incorrectly expected the expanded header to remain unchanged. Its
executed source and failure receipt are retained. Audit 02 checks the observed
header normalization and passes against the same native results; there is no
native rerun. The reference FH4 metadata writer matches all serialized bytes
without an adaptation. Checkpoint 251's separate FH3 zero-cleanup difference
is not part of these FH4 cases.

All source, owner, result-container and metadata-record destructor sequences
return. Seven expected handled C++ exceptions belong to source production;
the remaining complete stages add zero C++ or other exceptions.

| Evidence | SHA-256 |
| --- | --- |
| Two complete native lifetimes | `41586c0e89853e9eeac00b0d06fec8601b46d1613cac932d6ae3e15ebc4f3849` |
| Joined independent audit | `c7bd3b27c059d2c6d73c50ef2ec1bb85665a3b2608a573e8a792ebdb89e6e820` |
| Complete comparisons | `cc92dca7d8b9949984b825b7364591fc3d39bdd7020055de4d4e6f92ab29b545` |
| Reused executable | `cdba36a4f59500dbf0c5a89fffa845dc5b9ba02222a60b1ebdb08bd8bff5e553` |

Evidence is `evidence/20261030-typed-fh4-emission`, with canonical `original-01`
and `audit-02`. Complete static emitter/symbol-preparation evidence is inherited
by hash from checkpoint 251. Broader handler families, source-file discovery
and shared-cache ownership across functions remain further RE work.

Product source inventory 298 and compiled build 241 are unchanged. No optimizer
app is built or released; releases remain paused until RE is complete.
