# Original profile-map insertion, vector growth and cleanup

Checkpoint 366 verifies the original profile accumulator from empty maps,
including first source/destination insertion, repeated-pair updates and
vector growth across the large-allocation boundary. One frozen native run
passes all 1,302 records in both outgoing and incoming directions. Every
counter, vector size/capacity and complete snapshot matches its prediction.

Evidence: `evidence/20261107-profile-map-growth/`. Native audit SHA-256:
`addfe1e608a3b7e44209679ba8f9bf18258548eeb92b6f462655a22f171e59e0`.
Source 298/core 241/r37 and all 46 protected files remain unchanged. No
optimizer is issued; the compiled executable is an internal RE fixture.

## Original methods and inputs

The fixture initializes owned empty sentinel heads with the previously bound
map ABI. Original `0x16cf70` and its real `0x16d240` tree helper allocate and
insert nodes. The first call receives the outgoing orientation; the second
receives the reversed pair through the separate incoming map. No source or
destination node is prepopulated.

The first 326 records inherit checkpoint365's literal accepted-slot Count/Miss
inputs. Addresses are explicitly rebased to fresh owned numeric keys; this is
a profile-container experiment rather than a new application address decode.
Additional inputs give one source777 destinations,129 sources one destination,
unsigned boundary keys including zero/high-bit/all-ones, and64 duplicate-pair
updates. Target permutations distinguish append order from sorted order.

All input bytes, the independent model/predictions, source closure and compiled
fixture hash are frozen before the first original native invocation. The run
loads the unmodified original Windows x64 DLL through the already installed
Wine11.19 environment. It changes no original opcode, return or branch.

## Recovered storage behavior

Source nodes use unsigned key ordering. Within one source, target entries
retain first-insertion order in three parallel vectors: destinations, Counts
and Misses. A repeated target updates its existing Count/Miss slot and retains
the vector lengths/capacities. New pairs preserve their supplied Count/Miss
directly, including zero and UNKNOWN. Existing pairs use the sentinel/wrap
rule already composed at365.

The full-capacity append helper at `0xabde0` chooses:

```text
new_capacity = max(size + 1, size + floor(size / 2))
```

This is the ordinary recovered growth path in the tested size domain; the
source has separate overflow/error routes. The native capacity sequence is
1,2,3,4,6,9,13,19,28,42,63,94,141,211,316,474,711,1066.
All three vectors follow the same size/capacity sequence independently.

An allocation of at least4,096 bytes uses32-byte alignment and requests39
extra bytes. Its original allocation pointer is stored at aligned-pointer-8.
The corresponding free path recovers that pointer, checks the padding range
and frees the enlarged allocation. Appending destination475 grows capacity
474->711 and enters large allocation; appending712 grows711->1066 and also
releases the previous aligned allocation. The final vectors retain capacity
1066 for777 destinations.

Thirteen exact source instructions bind the arithmetic, threshold, pointer
alignment, saved allocation header and deallocation adjustment. Native checks
confirm1,101 large-vector observations, including aligned pointers and valid
allocation headers. That count describes repeated observations, not a count
of distinct allocator calls.

## Native results and cleanup

| Check | Result |
| --- | ---: |
| Input records | 1,302 |
| Original Add calls, both orientations | 2,604 |
| Original exact-pair getter calls | 5,208 |
| Complete two-map snapshots | 38 |
| Final outgoing/incoming source nodes | 153 / 801 |
| Original per-node vector destructors | 954 |
| Original vectors released | 2,862 |
| Original nodes released | 954 |
| Unexpected exceptions | 0 |

Each step compares both original getters, affected vector sizes/capacities
and the independent Count/Miss state. All38 snapshots compare every target,
Count and Miss element and its insertion order in both maps. Read-only
inspection also checks unsigned tree order, parent pointers, red/black colors,
root color, black height, sentinel extrema and stored node counts.

Cleanup invokes original `0xab7b0` on each node's value and verifies all nine
vector pointer/size/capacity words become zero. Original `0x370568` releases
the node allocation. Fixture traversal and owned sentinel release are explicit;
this is not a claim to have called a whole vendor profile-container destructor.
The entire loaded `.text` section matches its pre-call snapshot afterward.

GNU decoding matches1,092 selected original instruction boundaries. Seven
cached static-analysis ranges totaling4,002 bytes match the pinned input. No native
per-instruction PC census is claimed for this run.

The first supplementary byte checker incorrectly required the static decompiler's whole
cached executable metadata to equal the pinned input hash. The existing
project's earlier package/overlay hash is different, as already documented
in prior chapters. All seven selected ranges match. The failed assertion and
metadata are retained; version2 checks the saved ranges and records the
distinct metadata identity. Neither native/model execution nor static-analysis is
repeated for this correction. The native model auditor passed first time.

This closes first insertion, normal destination append/growth and cleanup
for the supplied map domain. Allocation failure/overflow, complete live
metadata capture and generic learner integration are separate from this
container result. Other tracked RE and independent ports remain open.
