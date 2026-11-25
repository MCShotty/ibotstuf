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

## Reconstruction 2 · Official Intel reference and pass order

The uploaded Intel Platform Performance Package matched its published
SHA-256. The WiX manifest identified `KPEInstallerPackage.msi`, and the
MSI File table identified the cabinet member for `ibtpgo64.dll`. Both the
attached cabinet and KPE installer matched the manifest hashes. The
extracted DLL is version `1.0.10072.1125`, 36,988,664 bytes, with SHA-256
`a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`.
It has a separate identity from the checkpoint 380 DLL.
[Acquisition record](../evidence/intel-1.0.10072.1125/acquisition.json)

The dispatcher at RVAs `0x175ef0` through `0x1773e9` contains 23 identified
pass invocation sites. RTTI and relocated vtable entries identify the pass
objects. The audit followed 19 direct calls and four calls through those
objects' vtables. GNU objdump and Capstone agreed on the byte spans of all
1,309 instructions in the routine.
[Dispatcher audit](../evidence/intel-1.0.10072.1125/pass-dispatch.json)

| Selected site in dispatcher order | Call RVA | Method RVA |
| --- | --- | --- |
| Remove NOPs | `0x1763a4` | `0x331560` |
| Early CFG normalization | `0x176611` | `0x330050` |
| Indirect call promotion | `0x176868` | `0x359b60` |
| AngelFire inliner | `0x1768d8` | `0x3657c0` |
| Reorder basic blocks | `0x1769bc` | `0x3307c0` |
| Reorder functions | `0x176da8` | `0x3824b0` |
| Fix up branches | `0x176e19` | `0x331480` |
| Late CFG normalization | `0x176e83` | `0x330050` |

Both normalization sites call the same method and check the same 32-bit
option. Each reads the pointer at RVA `0x22502b0`, follows the field at
`+0x1f8`, and skips its call when the value at `+0x30` is zero. NOP removal
has its own earlier call site. Future test cases should therefore capture
NOP removal, early normalization, and indirect call promotion separately
before comparing the inliner's CALL visits. The default option values and
the inliner's internal visitation order remain open.

## Rebuild order

1. **Recover CALL traversal.** Use the verified reference at the invocation
   sites above. Compare the graphs and branch counts after NOP removal,
   early normalization, and indirect call promotion, then record where
   the inliner enumerates calls. Vary NOP path length, edge order, and
   profile counts independently to distinguish traversal from scheduling.
   The surviving checkpoint 380 vector provides a historical constraint.
   Its raw input graph is missing.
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
