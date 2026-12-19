# Original prefix cascades into conditional callees

Checkpoint 243 recovers the original inliner's treatment of conditional leaf
graphs reached through one or two acyclic prefix functions. The campaign has
24 controls and 84 source functions: two independent returns or a shared
return, ordinary CALL or source tail, and default, cascade-off or zero-count
root controls. Both leaf shapes have internal branches and several blocks.

Two complete original-component campaigns retain source bytes, decoded
instruction traits, candidate decisions and final profiles. The second seeds
explicit count/misprediction pairs on the owned CFG edges and records physical
block vectors and layout vectors before and after inlining. It does not
interpret the opaque LBR producer field. Both runs check unchanged input
bytes, unchanged original DLL text and completed object lifetimes.

The independent replay matches all 80 decisions: 72 acceptances and eight
zero-count rejections. Twenty accepted decisions concern introduced operations
(six ordinary calls and fourteen tails). It also reconstructs all final
instruction traits, candidate sizes/restrictions, physical CFGs, edge words,
layout vectors, function/block profiles and final pass counters. The corpus
starts with 144 blocks and ends with 248 blocks.

The recovered behavior is:

- An ordinary CALL removes each cloned RET and directs that block to the
  caller continuation. The continuation is inserted at physical index 1,
  before the remaining cloned blocks. A cloned RET-only block becomes empty
  and retains its continuation edge.
- A source tail retains the actual return instructions and creates no caller
  continuation. Internal conditional and unconditional edges remain connected
  to the corresponding cloned blocks.
- At inliner exit, the observed layout vector follows the physical block
  vector, including the ordinary-call continuation at index 1. This is not a
  claim about the later image-layout pass.
- Copied block/edge/misprediction counts use the current callee profile and
  caller-to-callee ratio. The original's binary64 multiply/truncate arithmetic
  applies separately to each word; the remaining source profile is reduced
  before a later caller visits it. New return-to-continuation edges use the
  cloned return-block count and zero mispredictions.
- A multiblock candidate's size includes its return instructions. The earlier
  single-block terminal-return deduction does not apply. These two leaves
  therefore have candidate sizes 14 and 15, respectively.
- Cascade-off leaves introduced transfers unvisited but still visits later
  source functions. A zero-count root is rejected without preventing those
  later functions from being optimized.

For the two-prefix, default, two-return case, the final function counts are
`[100, 9900, 10000, 80000]`. An ordinary root has physical block counts
`[100, 100, 60, 40]`; a tail root has `[100, 60, 40]`. Both produce final pass
fields `[30100, 0, 6, 3, 36]`. The shared-return shape adds its own return-only
clone and has growth 39. Full per-case states are retained in the replay.

The explicit Windows-ABI baseline matches 44 function selections and differs
in 40: 20 default, eight cascade-off and twelve zero-root cases. These are
selection comparisons, not a claim of complete emitted-graph equivalence.
Current one-block prefix-terminal admission excludes these multiblock leaves;
ordinary-call continuation handoff and source-tail internal-edge projection
also require implementation work. No gap is marked closed at this checkpoint.

| Evidence | SHA-256 |
| --- | --- |
| Plain original component | `aca29cade2a6d3e94bd552b077c948c77f60f1f870ca3ad7f073b89f5aa87d21` |
| Edge/layout original component | `864c3e008e628fed67cd09bb6f7beaeb001bfb2be65fe799f71e57b49b4fad7a` |
| Independent replay | `53da4901c7b537184a9d2c791be10f24349c12d5417b0466e2f0e7cb8420e569` |
| Complete reconstructed cases | `d3cb510d0a487e86becc0f614c2716fbf68275645784a46f8a017302ab923d53` |
| Windows-ABI baseline requests/results | `b1e2f9e8adad10651e16736192b032663fd168eebb2409c8505e78da52d48394` |

Evidence is in `evidence/20261030-prefix-cfg-frontier`. This is original
component research; it neither installs translated code nor executes a
generated application. Product source inventory 298 and compiled build 241
are unchanged. No optimizer app is built or released at this checkpoint.
App releases are paused until the reverse engineering is complete. Research
continues solo; broader nonleaf, framed, exceptional and phase-composition
behavior remains open.
