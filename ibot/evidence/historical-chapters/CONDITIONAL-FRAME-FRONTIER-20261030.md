# Original conditional saved, framed and nonleaf prefix graphs

Checkpoint 244 extends the recovered conditional-prefix behavior to balanced
RBX saves, fixed RSP allocations, RBP/LEAVE frames and direct calls in branch
bodies. Two-return and shared-return shapes run behind one or two prefixes at
ordinary CALL and source-tail sites. Default, SP-tail-off, cascade-off and
zero-root modes cover every shape. Eight additional nonleaf-on controls cover
the call-bearing shapes.

The 136 distinct controls contain 516 source functions. Plain and explicitly
edge-profiled original-component runs both complete. Independent source/CFG
replay matches all 584 decisions, 476 acceptances and 108 rejections: 32 for
zero counts and 76 for restricted candidates at ineligible sites. It checks
all final instruction traits, candidate records, physical CFG edges, separate
edge count/misprediction words, layouts, function/block profiles and final pass
fields. There are 204 introduced queries, including 152 accepted operations;
84 queries occur outside the entry block. The graphs start with 856 blocks and
finish with 1,324 blocks.

Balanced register-save bodies remain eligible at ordinary calls and source
tails, including when SP-tail inlining is disabled. Ordinary calls strip each
cloned RET and route to the caller continuation; source tails retain real
returns. The PUSH/POP instructions remain in their corresponding cloned paths.
Explicit stack allocations and LEAVE frames remain restricted at ordinary
calls. Their source-tail clones require the enabled SP-tail option, preserving
the frame instructions, internal edges and return epilogues.

A tail-cloned conditional can introduce an ordinary call in a non-entry
branch block. With cascade enabled, that call is visited with its own scaled
block count and current helper profile. For a one-prefix, two-return source
tail, the helper calls consume counts 60, 5,940 and 54,000 in sequence. Their
callee function counts before selection are 1,000,000, 999,940 and 994,000;
the final helper count is 940,000. The final pass fields are
`[70100, 0, 6, 3, 19]`. An ordinary root cannot inline that restricted
conditional body, leaving the later source callers to consume 5,940 and
54,060 instead. The exact updated states are retained per control.

All eight nonleaf-on controls have the same observed behavior as their paired
defaults. The original direct CALL still carries an implicit stack-pointer-use
trait, so this option does not remove the independent SP restriction in these
bodies. The independent raw core does not expose a new nonleaf option here;
the paired controls establish equivalent inputs for the selection comparison.
No general conclusion about every nonleaf representation follows from them.

The explicit Windows-ABI baseline records 184 function-selection differences
and 332 matches. These counts concern this corpus and are not added to earlier
overlapping research counts. They compare selected clones and nested paths,
not full emitted graphs or native execution.

| Conditional body | Selection differences | Selection matches |
| --- | ---: | ---: |
| Balanced RBX save | 60 | 52 |
| Fixed RSP allocation | 36 | 76 |
| RBP/LEAVE frame | 36 | 76 |
| Direct call in a branch | 52 | 128 |

The successful original runs use the frontend's actual
`x86_64-pc-linux-gnu` BOLT target. Checkpoint 173 had already recovered that
the Windows translator hard-codes this internal target. The context audit
freshly binds all 1,855 instructions of the sealed constructor flow to the
pinned DLL and checks its target literal at RVA `0x1e7ad3c`, referenced from
`0x12a0de`. Windows source metadata and final Win64 emission are separate
contracts; see `FRAMED-TAIL-METADATA-20261030.md`.

A nondefault COFF-target check is retained as a failed experiment. It exits
81 with access violation `0xc0000005` at decoder RVA `0x2fcca7`, before any
candidate analysis or inliner query. This is the same site retained in
checkpoint 173's COFF input attempt. It contributes zero successful inliner
controls and establishes no target-equivalence claim. The decoder's full
canonical extent is retained, with linear data records explicitly marked.
No further COFF retry is needed for this frontend-target contract.

| Evidence | SHA-256 |
| --- | --- |
| Plain original component | `6cde8b514c6c096a30c3d2ac6200f38f6893bcadcc2cc5cb1954d4832db0224d` |
| Edge/layout original component | `8b1586587b0c9973b4a35d395a7a5ac4d8200139f1f9a74fc1525ce6e1b60b62` |
| Independent replay | `9a857f6595120b8c2778beace0955562369cafa3d0c07562e62be2ee96fa2b22` |
| Complete reconstructed cases | `e6023e5bde8256a7d10b86feb783f47bce08dfe472715ae9600ff54c078c3e86` |
| Windows-ABI baseline requests/results | `42d9e3b913497a1a454e211615dbcc606e97c79bb33e20e81554f883d98de476` |

Evidence is in `evidence/20261030-conditional-frame-frontier`.
`context-audit-02/contract.json` is the passing target/source binding.
The preceding audit attempt used whitespace splitting that mishandled
prefixed instruction mnemonics; its exact tool and partial evidence are kept.
The correction changes that text comparison only and reruns no native code.

The source producer locally supplies LEAVE's already recovered implicit RSP
traits; the older recovered source helper remains unchanged. Full canonical
candidate/worker extents are retained before interpretation. The context audit
also verifies the 29 current build inputs and all three existing build outputs.
Product source inventory 298 and compiled build 241 are unchanged. This is
component research, with no translated application execution, installer,
new optimizer build or release. Releases remain paused until reverse
engineering is complete. Broader multi-site scheduling, recursive, exceptional,
indirect and phase-composition behavior remains further work. Work stays solo.
