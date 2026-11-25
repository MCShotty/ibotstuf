# Original competing-call heap, instruction cursors and live profiles

Checkpoint 246 recovers scheduling when conditional source and copied blocks
contain competing calls. The 256 distinct controls contain 1,024 source
functions. A two-branch tail body selects mixed single-/multiblock callees,
two prefixes sharing a conditional leaf, one shared leaf, or a looping callee.
Ordinary CALL and source-tail roots use counts four/seven, equal, skewed,
reversed or zero-count branch heat, and default, cascade-off, postorder or
SP-tail-off modes.

Three original-component runs cover the same controls: plain observation,
explicit edge words and read-only expression identity. Independent replay
matches all **11,338 worker queries**, including non-call instructions and
repeated scans, and all **1,280 call decisions**: 1,168 acceptances and 112
zero-count rejections. It reconstructs final instruction traits, candidate
records, current callee graphs/profiles, physical CFG edges, Count/Miss words,
layouts and final function/block profiles. The 2,176 initial blocks become
4,528 blocks. These are 256 distinct cases, not three times that number.

The existing recovered MSVC block heap supplies the observed unstable ties.
Cloned blocks reenter that heap; their calls do not all run immediately after
the parent clone. With equal heat and an ordinary-call root, the negative
branch prefix runs before the positive prefix, followed by their introduced
leaf calls in that order. With a source-tail root, the corresponding positive
prefix runs first. Adding the ordinary continuation changes the physical IDs
and insertion/pop history, which explains the difference.

The exact recovered cursor and reinsertion behavior is:

- Ordinary single-block cloning resumes after the copied body, at the original
  suffix. The caller block can later be rescanned through heap reinsertion.
  A newly introduced call inside that body waits for that rescan.
- Ordinary multiblock cloning resumes at the beginning of its continuation,
  whether newly created or reused. The observed continuation instructions can
  therefore be visited immediately and again during a later heap pop.
- Source-tail cloning ends the current block scan. Its copied instructions
  are visited through the heap when cascading is enabled.
- Reinsertion pushes the first cloned block, a newly created continuation when
  present, and the remaining cloned blocks in source physical order. A reused
  continuation is not inserted as a newly created block. An entry-loop prefix
  split uses the new loop header as its first cloned block.
- Cascade-off suppresses copied-block reinsertion while original source sites
  and original suffixes retain their visits.

The replay produces 5,024 heap pops and 2,848 inserted block entries. It covers
212 single-block clones, 96 entry-loop prefix splits and 100 reused
continuations. Eighty-four operations remove a source-callee count different
from their callsite block count. The full instruction-query sequence checks
these rules together, including the intermediate repeated non-call scans.

Single-block cloning uses the caller block count for its returned count.
Multiblock terminal calls can reuse an outer continuation and use that count
instead. Function profile adjustment clamps removal to the available source
entry count. The pass statistic still records the requested returned count.
Forty-eight controls expose this distinction when a shared callee's budget
reaches zero; the already recovered full count-arithmetic contract reproduces
the final block/edge words. This corpus has no later query against a zero-entry
callee, so it makes no new claim about that separate input condition.

For equal branches, two prefixes and root count four:

| Root/mode | Final function counts | Last-query pass fields |
| --- | --- | --- |
| Ordinary CALL/default | `[4, 60, 96, 128, 0]` | `[360, 0, 11, 4, 81]` |
| Source tail/default | `[4, 60, 96, 128, 0]` | `[356, 0, 11, 4, 81]` |
| Ordinary CALL/cascade-off | `[4, 60, 98, 130, 28]` | `[292, 0, 5, 4, 39]` |

The ordinary root's introduced conditional-leaf calls have count two while
their shared continuation has count four. Both prefixes are processed before
those calls, and each call consumes the callee profile left by the preceding
selection. A recursive depth-first visit would supply different snapshots.

The model retains current transformed callee graphs for postorder controls,
including 100 queries against already transformed other-function graphs. It
checks operand-expression pointers and tracks copy generation as in checkpoint
245. There are 384 queries on copied instructions and no expression round trips
in these acyclic graphs.

Pass fields are sampled at every reconstructed worker query and compared at
the fixture's actual last-query observation point. They are not read after
the original pass has been destroyed. All actual accepted sites are retained
separately from that observation.

| Evidence | SHA-256 |
| --- | --- |
| Plain original component | `7663c920b2e2c983ae35bbb908da5573ad35376fee2aa611ea6abb9110f1d28a` |
| Edge/layout original component | `dfe23bfb530f7ded156c3781eabf159a100792cb4e214149c366e07d28be7099` |
| Expression original component | `bce7dd1b1cbd1fd14c630dbc457d6b59f762ae38a93d43a80db2dad90234448d` |
| Independent model | `fc2016900e6ec6908b4eb0ae2fc3d1abf415e396c718e54bbc7d26478eca16cc` |
| Complete reconstructed cases | `af4165e9e5a6b495577173ff1e0957a0202c29f72b6ff2dd84cf768620c39f06` |
| Joined reconstruction receipt | `2d82cf9aa8af30839a51ea7e41f64bcb77aa50f2064b1402aaccb6266592c9ce` |

Evidence is in `evidence/20261030-competing-inline-frontier`. The generated
runner and checked derivation from the frozen cyclic model are retained.
Original source bytes, DLL text, forwarded queries, builder restoration and
object destruction pass. The component uses the actual frontend's Linux/ELF
BOLT target under Wine. Explicit profiles are owned inputs.

This checkpoint makes no raw-core equivalence, final emitted-code, native
application or unwind claim. Product source inventory 298 and compiled build
241 remain unchanged. No optimizer app is built or released. Full exceptional,
indirect and phase-composition behavior remains further work; optimizer app
releases stay paused until reverse engineering is complete. Work stays solo.
