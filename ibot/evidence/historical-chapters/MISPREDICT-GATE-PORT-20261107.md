# Isolated port of the recovered Count/Miss gate

Checkpoint 369 stages and verifies the recovered numeric gate and Miss-merge
rules in an independent Linux/Windows core candidate. All 1,808 saved original
numeric cases and326 original merge states match on both platforms. Twenty
core controls pass960 native generated/source calls; six additional count-
source controls reproduce byte-identical, already executed images. All1,666
existing regression responses remain unchanged.

Evidence: `evidence/20261107-mispredict-gate-port/`. Canonical verification
SHA-256:
`5182620e4eb9d927ae003583c9dcb0660445914d3e14e06a99c28011a3af943e`.
The active Source298/core241/r37 and all46 protected files remain unchanged.
The candidate is not activated, and no application is packaged or issued.

## Concrete source changes

The staged patch changes `generic_function.cpp`, `generic_mispredict.inc` and
adds `mispredict_numeric_gate.h`. It:

- Uses the original canonical block Count for minimum executions when supplied
  through analysis, inline or data profiles, including the UNKNOWN bit pattern.
- Implements the first-Miss, wrapping32-bit denominator and signed-percent
  comparison, including the original unordered floating-point behavior.
- Preserves unsigned64 Miss, UNKNOWN replacement/retention and natural wrap,
  removing the earlier known-Miss overflow rejection.
- Exposes the three recovered numeric settings with their compiled defaults.

| Internal request setting | Default |
| --- | ---: |
| `mispredict_min_exec_count` | 1,000 |
| `mispredict_min_known_rate` | 5 percent |
| `mispredict_min_known_misp_count` | 10,000 |

Direct raw-encoder requests that supply no canonical block state keep the
existing inferred-count fallback. This compatibility path is explicit; it is
not described as an independently reconstructed original canonical Count.
The surrounding edge-count/report domains and broader transformations are
unchanged. Live hardware metadata and collector/learner integration are still
separate work.

The new helper is the same source included by the real candidate core and by
the standalone comparison executable. The latter does not replace the core's
gate with a supplied answer. Candidate implementations are compared against
saved original execution results after the RE; these are not new blind
predictions of an original owner.

## Original-result comparisons

The Linux and Windows helper executables each reproduce all1,808 original
gate outcomes/rejection reasons, low-word denominators and finite/infinite
quotient bits. NaN classification matches as recorded at367. Each also
matches all326 intermediate Miss states captured from actual original
accumulator instructions at365. Both platforms produce byte-identical result
packets for each comparison.

The real core's six asymmetric controls match all original whole-pipeline
decisions from368. Further controls exercise canonical0/999/1000/UNKNOWN,
zero/higher threshold settings and repeated known/unknown/wrapped Miss
contributors. All20 complete Windows core responses equal their Linux
counterparts.

The emitted images then execute through the existing native state/resumption
fixture:960 actual calls,480 comparisons of64-byte register/flag states,
60 virtual unwinds and three resumption origins per function. The code bytes
stay unchanged during execution. The independent native fixture loads no Intel
DLL. Windows binaries run through the existing Wine11.19 environment.

Six additional real-core queries cover inline/data-profile Count sources at
zero,1,000 and UNKNOWN. Complete Windows/Linux responses match. Their machine
bytes, instruction maps and current-owner metadata equal the corresponding
already executed analysis-profile cases. These six inherit that native proof;
they are not counted as new native executions.

The regression combines two existing request corpora and removes duplicates.
All1,666 current candidate responses equal fresh responses from the unchanged
core241 library, including complete graph/encoder results. The active reference
sources match that library's recorded source identities before comparison.

## Review artifact and remaining work

The portable patch is
`evidence/20261107-mispredict-gate-port/review-01/candidate.patch`, SHA-256
`daa055d3addf39aa630cd636389a09f504b7b98bb0a630d5a64013db9912c284`.
Applying it to an isolated copy of the active predecessor reconstructs all
three exact source hashes used by the executed candidate. The original staging
diff and identity remain preserved as well.

Public LLVM libraries/objects are reused read-only, with their identities
checked after building. Existing static-analysis/original-program evidence is inherited
from365–368; no original owner is rerun for this port. Candidate builds and
native verification pass on their first attempts.

This closes the selected gate/Miss-merge port in the isolated candidate. It
does not activate the candidate or complete all optimization parity. The new
settings have no new chooser/UI flow. Broader RE/ports and identified live
hardware-Miss production remain open before the requested final application.
