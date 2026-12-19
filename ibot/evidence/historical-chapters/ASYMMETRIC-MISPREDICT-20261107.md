# Asymmetric Miss inputs through the complete original pipeline

Checkpoint 368 verifies that measured Miss on the taken edge is sufficient
for the selected original branch conversion when fallthrough Miss is unknown
or zero. Moving the known Miss to fallthrough while leaving taken Miss unknown
does not convert the branch. Six frozen original owners match all predictions
through raw profiling, default optimization, emission, installation and 1,014
native function calls under Wine.

Evidence: `evidence/20261107-asymmetric-mispredict/`. This is an owned code/
profile experiment using the original Windows x64 DLL and the installed
Wine11.19 environment. It is not a hardware capture. Source 298/core 241/r37
and all 46 protected files remain unchanged; no optimizer is issued.

Canonical audit SHA-256:
`3f74645c707f2c4a71642cbd896c1d044bb74b131c9c54cce798ec0e908cbea3`.

## Frozen inputs and original ownership

The source is the existing complete original-pipeline fixture, with one
explicit input extension: the two branch edges accept different Miss values.
Both words enter through normal original `0x16cf70` profile additions before
raw-profile reconstruction. No original function, computed profile field,
callback return, branch, flag or pass default is overwritten.

The owned source function is an ordinary three-block constant-assignment
triangle. Its conditional branch at offset7 targets offset14; the fallthrough
block starts at9. These are generic instruction/CFG controls, without an
application-name or workload-specific rule. The full eight-function fixture,
including its ordinary indirect-call controls, remains in each original run.

The derived C source, exact replacements, executable, target DLL, function pack,
model and all six cases are frozen before the first owner executes. The
predicted gate comes from checkpoint367's independently verified numeric
contract. There is no native owner replay or model correction.

## Complete-pipeline results

| Taken Miss | Fallthrough Miss | Total branch Count | Original conversion |
| ---: | ---: | ---: | --- |
| 20,000 | UNKNOWN | 400,000 | CMOV present |
| 20,000 | 0 | 400,000 | CMOV present |
| UNKNOWN | 20,000 | 400,000 | Branch retained |
| 0 | 20,000 | 400,000 | Branch retained |
| 10,000 | UNKNOWN | 200,000 | CMOV present |
| 9,999 | 20,000 | 200,000 | Branch retained |

Every profiled header has the predicted canonical Count. Actual successor
order is14 then9, and all four raw BranchInfo words match the frozen inputs:
half the Count/taken Miss, then half the Count/fallthrough Miss. Thus the
unknown word survives actual profile construction into the optimizer, rather
than being replaced with a fabricated measurement before the test.

The inclusive boundary case supplies10,000 known taken misses over200,000
edge observations, exactly5%. The immediately lower case is rejected even
with20,000 known misses on the other edge. Detection reads original opcode
names from the pinned descriptor/name tables and checks actual optimized MCs
for CMOV; no worker-return or conversion flag is supplied by the fixture.

All six runs complete the original dispatcher, emitter and installer. Each
passes169 native source/generated function calls, including installed output.
The complete original DLL text remains unchanged and no C++ or other exception
is observed. The source Count/Miss fields, selected conversion and completed
native-call totals all pass the first auditor.

## Consequence for generic input integration

The known-first/unknown-second behavior is now established beyond the numeric
fragment. For this ordinary source CFG, measured taken-branch misses can reach
the original default conversion without requiring a measured fallthrough
counter. Reconstructed interval/other annotation rules remain distinct.

This extends checkpoint365's kernel-INFO-to-BranchInfo composition and367's
exact selection gate. Hardware register values and format identity were owned
experimental inputs in those earlier controls; this chapter does not turn the
older capture into identified hardware evidence. Live metadata/learner
integration, broader source/region domains and the remaining independent
ports stay open. No product or release is changed.
