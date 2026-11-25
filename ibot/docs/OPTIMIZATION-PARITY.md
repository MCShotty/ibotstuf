# iBOT optimization parity

This is a new reconstruction record dated November 25, 2026. The surviving
task records end at original research checkpoint 380. [Retained observations
and original fingerprints](../evidence/retained-checkpoints.json) identify
which claims and inputs came from that work. This restart uses a separate
series of local reconstruction milestones.

## Reconstruction 1 · Control flow

Checkpoint 380 recorded 28 late empty-block removals and 28 edge forwards.
It also recorded a case in which normalizing NOP-only block 13 changed
CALL visitation from `15, 4, 22` to `22, 4, 15`. Deleting a NOP-only block
from a fixed ordered list leaves the remaining CALL sites in the same order.
The recorded change therefore requires an explanation in traversal, scheduling,
or another ordering step.

The [offline normalization model](../reference/control_flow.py) forwards
acyclic chains of empty or NOP-only blocks in a decoded CFG. It preserves
the order and counts of the original incoming edges and records each
removed block and its destination. It keeps cycles and protects the
function entry, declared anchors, exception handlers, and indirect targets.

Four [regression checks](../tests/test_control_flow.py) passed. A separate
enumeration of 4,000 small graphs also preserved observable operations,
termination or cycling, and anchors. These checks establish the behavior
of the new graph code on constructed inputs. Original Intel pass decisions,
CALL visitation, and PE emission remain open.

## Rebuild order

1. **Recover CALL traversal.** Keep block identities and visit order distinct
   in the observations. On an identified Intel build, capture the graph,
   branch counts, and CALL visits immediately before and after normalization.
   Vary NOP path length, edge order, and profile counts independently to
   distinguish traversal from scheduling. The surviving checkpoint 380
   vector provides a constraint. Its raw input graph is missing.
2. **Restore profile and layout.** Keep profile data separate from graph
   edits and preserve unknown counts. Check profile attachment, block and
   function ordering, and actual branch displacements on small cases with
   observable outputs. Resume the Windows LBR format comparison from the
   checkpoint 379 input fingerprint when the exact kernel is available.
3. **Rebuild individual optimizer passes.** Recover enabled-pass order,
   admission rules, and negative cases before reintroducing inlining,
   register and memory transformations, and vector lowering. Compare each
   output with a captured original run identified by its binary hash.
4. **Verify image emission.** Check PE relocations, branch fixups, and
   exception and unwind metadata before composing the passes on an
   executable image. Preserve source, fixtures, and results in each
   reconstruction checkpoint.

Use any newly obtained Intel build under its own SHA-256. A comparison on
that build establishes behavior for that version. The pinned input and the
archived output graphs are required to verify the original checkpoint exactly.
