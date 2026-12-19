# Original Pettis-Hansen clustering — 31 October 2026

Checkpoint 274 recovers the original Pettis-Hansen backend at `0x834210`,
including its pointer-dependent container order, maximum-arc ties, endpoint
reversals, transfer coalescing and integer arithmetic.

The canonical native campaign executes **44 complete backend calls** on
249 supplied nodes and 796 arcs. Independent checks match **168 selections,
165 merges, 751 state snapshots, 8,039 arc-weight fields, 6,418 cluster-density
fields and all 51 output clusters**. All four endpoint-ordering actions occur.
The first auditor passes. Two earlier observer failures are retained separately;
they are not counted as additional successful cases.

Product source 298/build 241 and r37 remain unchanged. No optimizer application
or package is released.

## Candidate and merge rules

The original method creates one cluster per node with a nonzero sample count.
Zero-count nodes remain absent even if incoming or outgoing arcs are large;
this backend does not apply CDSort's count floors. Initial clusters retain
the default ID `0xffffffff`, one target, the supplied samples and DWORD size,
their computed density and a clear frozen byte.

The method iterates the actual graph arc list. It skips exactly zero weights,
missing endpoint clusters and self-cluster arcs. It canonicalizes each surviving
pair by cluster address, combines opposite-direction arcs and accumulates
their binary64 weights in the original container.

Each iteration scans that container for its maximum weight. It changes the
winner only for a strictly greater value, so equal weights keep the first
entry in the current container list. The selected arc is erased before
eligibility is checked.

The size check adds the two cluster sizes as DWORDs, then rejects an unsigned
sum greater than **1,048,576 bytes**. Equality is accepted. Both frozen bytes
are checked afterward. The actual constructor always supplies clear frozen
bytes in these controls; the frozen rejection branches are statically bound,
not represented as separate native frozen-input experiments.

There is no HFSort minimum-call-probability or density-degradation check in
this path. A `1e-12` arc merges the two eligible clusters. Another control
merges a one-byte / 100,000,000-sample cluster with a 1,000,000-byte /
one-sample cluster despite the resulting density drop. These are original
Pettis-Hansen policy decisions, not additional aggressiveness supplied by
the research driver.

## Endpoint ordering

Before merging, original helper `0x8351c0` scans the complete graph arc list
and sums undirected weights for four endpoint pairs. Each arc contributes
to the first matching pair in this order; singleton endpoints therefore do
not count the same arc several times.

| Largest endpoint sum | Original target-vector action |
| --- | --- |
| Left head / right head | Reverse left |
| Left head / right tail | Reverse both |
| Left tail / right head | Keep both |
| Left tail / right tail | Reverse right |

Ties prefer head/head, then head/tail, then tail/tail; tail/head needs no
reversal. Four deliberately constructed graphs first build `[0,1]` and
`[2,3]`. Their final merged targets respectively become `[1,0,2,3]`,
`[1,0,3,2]`, `[0,1,2,3]` and `[0,1,3,2]`. The four-way equal-sum control
takes the head/head action.

Across the canonical campaign the independently reconstructed actions are
118 left-only reversals, thirteen reversals of both, one right-only reversal
and 33 unchanged pairs. Before/after native target vectors agree with every
reconstructed action. The endpoint sums themselves are model calculations;
no native register capture of all four sums is claimed.

## Hash-container ties and updates

The original cluster pair hash at `0x8357a0` applies FNV-1a separately to
each eight-byte pointer, then combines the two hashes. Its final right shift
of the first hash is **arithmetic**, not logical. The independently recovered
graph-key hash at `0x82f130` is a different integer mixer.

The MSVC unique-key list appends a newly occupied bucket to the list and
prepends a new key within an occupied bucket. At load growth it expands from
eight to 64 and then 512 buckets for these cases, regrouping the existing
list in the compiled rehash order. Merely sorting arcs by node ID would
change equal-weight selection.

The model receives the observed original cluster-buffer allocation address
as an explicit runtime input because real pointer hashes depend on it. It
does not receive a selected arc, cluster order or optimization output as an
oracle input. The pre-native projections use a clearly labeled example
allocation address. Separate original-instruction controls match both hash
models on 192 queries, including high-bit and arbitrary 64-bit keys.

For an accepted merge, the original method builds a temporary unordered map
of all remaining arcs incident to the right cluster. It visits that map in
its own container order, adds each weight to the left cluster's corresponding
arc and erases the old right-cluster arc. This update order is also modelled;
the temporary map cannot be replaced with source-node order.

All **872 unordered snapshots and 6,521 occupied bucket spans** match their
independently reconstructed list, links, keys, weights and bucket boundaries.
The campaign includes eleven main-set rehashes. Temporary-map bucket states
are checked as well. A dense eighteen-node graph exercises main-set growth
past 64 entries.

## Arithmetic and output

The original merge appends the oriented target vectors, adds sample counts
with 64-bit wrapping and sizes with 32-bit wrapping, then recomputes density
from those stored values. The removed cluster clears its ID, counts, size,
density, target length and frozen flag. Its retained vector capacity is
allowed and checked structurally.

Bounded supplied-graph controls establish:

- An exactly one-MiB combined size merges; one byte above it is rejected.
- Sizes `0xffffffff + 2` wrap to one before the size-cap comparison.
- Samples `0xffffffffffffffff + 1` wrap to zero before density recomputation.
- Zero size with positive samples produces infinity; zero size and wrapped
  zero samples produce the captured negative quiet-NaN bits.
- Opposite-direction and fractional arc sums match bit for bit.
- Rejecting the heaviest over-cap pair does not stop lower-weight candidates
  from being considered. Three selected arcs are rejected by the size rule
  across this campaign.

These integer/zero-size controls are explicit backend inputs, not a claim that
every such value comes from the normal BinaryFunction producer.

The method first gathers surviving clusters in ascending cluster-address
order, then sorts by descending density. Comparator-equal entries retain
that order in the insertion-sort arm exercised here. Target-vector allocation
ownership is preserved across the sort and all returned original vectors are
destroyed through the original destructor.

The independent model explicitly bounds its final sort to at most 32 live
clusters, matching the compiled small-sort branch. Large final-sort partition
and tie behavior remain open. The current controls stay within that boundary;
this chapter does not claim complete recovery of the large-sort helper family.

## Native observation and retained failures

The research executable calls the whole original backend with read-only owned
graph nodes, arcs, lists, buckets and adjacency vectors. It observes the two
text pages containing the worker and its hash/container helpers using
`PAGE_GUARD` and one-instruction stepping. Only the trap flag is temporarily
set/cleared to re-arm those guards. RIP, arguments, other flags, original
instructions and graph/cluster fields are not substituted.

The first attempt completed the empty control and reached cleanup after
sorting the singleton control, where the observer stopped. A diagnostic-only
singleton attempt identified the reason: the five-byte CALL at `0x834ffc`
crosses into page `0x835000`, causing a second fetch fault before the first
instruction can retire. The observer now temporarily clears the adjacent
guard near that boundary and re-arms both pages at the resulting single step.
The original instruction and model are unchanged. Both incomplete campaigns,
their exact source/executables and the diagnostic remain preserved.

Canonical `original-03` completes all 44 cases in about 9.64 seconds under the
research instrumentation. It records **627,844 guarded instructions and
627,844 paired single steps**, restores both page protections, clears the trap
flag and removes the observer for every case. Original instruction bytes
remain unchanged and no unhandled C++ or other exceptions occur. This timing
describes the observer run, not an application-performance measurement.

The observations cover 1,274 distinct native instruction boundaries on those
two pages. GNU decoding corroborates 2,255 selected original boundaries over
seven code ranges / 8,647 bytes, including the separate hash emulation.
The recorded page trace is not a trace of every instruction in other called
functions or the complete application.

## Evidence and remaining boundary

Canonical evidence is `evidence/20261031-pettis/`:

- `original-03/`: complete canonical campaign, input graphs, executable,
  source closure, raw state/trace logs and successful destruction.
- `original-01/` and `original-02/`: retained incomplete observer campaigns;
  excluded from canonical coverage totals.
- `audit-01/contract.json` and `comparisons.json`: independent state,
  container, selection, arithmetic and output comparisons.
- `pre-native/`: closed-body inspection, hash checks, syntax-only compiler
  receipt and explicitly addressed input projections.
- `upstream-reference/`: read-only LLVM 19.1.7 PettisAndHansen/HFSort source
  and URL/hash receipts, used as an interpretation aid rather than original
  Intel build provenance.
- `qualifications.json`: observation failure, address-input and preliminary
  helper-label qualifications.

Model SHA-256:
`e0b64c76ed1870e74dbdb7cd012f905471cfb1653979ca4c3e3c1e90159f2124`.
Canonical comparison SHA-256:
`83eff46be06ad6f5f65165fa320261fdc138badab74b1f58f82e48f26234f3e1`.

The actual BinaryFunction producer / whole mode-five pass / placement handoff,
large final sorting, random and user ordering, related production differences
and the other parity gaps remain open. No image emission, installation or
optimizer application release occurs in this chapter.
