# Original source-prefix loop execution — 30 October 2026

Checkpoint 258 executes the original discovery-prefix caller, replacing the
previous host selection step for this component check. Twelve emulated controls
match independent prefix, 64-bit field, tree and cleanup models. The original
instructions create eighteen prefix objects; three preexisting objects bring
the checked constructor/destructor and map-insertion/erasure counts to
**21 each**. GNU decoding corroborates **826 instruction boundaries**.

The result confirms that the caller stops at the first false flag and retains
the whole suffix, including later true rows. It also confirms that this caller
copies zero sizes and full-width offsets/sizes without an additional bounds
gate at this stage. Subsequent discovery/lifting behavior is a separate scope.
Product source 298/build 241 and r37 remain unchanged; optimizer releases
remain paused until reverse engineering is complete.

## Actual caller execution

The selected original caller runs from `0x172c61` to the retained exit at
`0x172f04`. It reads the supplied discovery vector, tests each flag, allocates
source storage, invokes complete original constructor `0x186750`, writes
the source address and size, and inserts the object through `0x131d60`.
The host does not select the consumed prefix or write these resulting fields.

Inputs are a declared owned caller frame, valid empty source-map header,
discovery rows, module base and borrowed profile pair with a null control block.
One control uses all four actual native-decoded records from checkpoint 257.
Three controls start with an original-constructed, original-inserted existing
source object. These cover a false first row without entering the empty-map
diagnostic branch.

| Input pattern | New objects | Pending suffix |
| --- | ---: | --- |
| One, two or three true flags | 1 / 2 / 3 | Pointer and count become zero |
| True, false, true | 1 | Starts at row one; count two |
| True, true, false, true, with existing map | 2 | Starts at row two; count two |
| False, true, true, with existing map | 0 | Original vector start; count three |
| Single false flag, with existing map | 0 | Original vector start; count one |
| Checkpoint 257's decoded true/true/false/true rows | 2 | Starts at row two; count two |

At a boundary, the original writes
`pending_pointer = input_begin + 32 * consumed_count` and
`remaining_count = input_count - consumed_count`. Exhausting the vector writes
a null pointer and zero count. All 28 input rows remain unchanged; eighteen
are consumed and ten remain pending across the twelve controls.

## Fields, map ownership and destruction

The caller's actual stores preserve 64-bit source sizes, including bit 63, and
source offsets above 4 GiB. A near-maximum module base exercises ordinary
64-bit address wrapping; a true row with zero offset/size still constructs
an object on this selected path. The map uses the resulting unsigned address
as its key. Unsorted input addresses trigger original insertion/rebalancing;
independent checks validate ordering, parents, sentinel links, colors and
black-height invariants without reproducing the balancing algorithm.

All source objects retain the supplied profile data pointer and null control
block. After observation, complete original destructor `0x18c870` and original
map erasure `0x186a90` execute for all 21 objects. The maps return to the same
empty sentinel. The checks account for 168 original internal free requests and
21 source-storage releases modeled at the explicit caller boundary.

Allocation/free services use an owned arena whose storage is not reused or
physically unmapped. Constructor, container initialization, insertion,
destructor and erasure instructions execute unchanged; allocator reuse/failure
and nonnull shared-control ownership are outside the experiment.

## Container helpers and emulator boundaries

Source construction initializes three internal containers. Bucket-vector
helpers `0x6d310` and `0xf77d0` contain computed jumps that the earlier selected
flow walker could not discover. The corrected harness loads each complete
exception-directory interval and the original data sections. The CPU executes
their original table loads and jumps directly: **63 bucket dispatches** across
the 21 objects. No replacement switch or host-created container is used.

The first five setup attempts are retained and excluded from successful case
totals. The first two stop at the first unresolved helper switch; the third
reaches the second helper switch. Attempts four/five reach the retained caller
exit but Unicorn tries to decode past it before delivering the stop hook.
Supplying the real original successor bytes through `0x172f22` fixes that
emulator setup issue. Execution still stops before `0x172f04`; no successor
instruction is executed.

Canonical `original-06/` completes all twelve controls. Its independent
`audit-01/` passes on its first attempt. The checks cover **17,074 original
instruction steps**, including **9,565 prefix steps**, 21 source-object
lifetimes and all source-map transitions. GNU objdump independently agrees
with all 825 executed instruction boundaries plus the retained exit.
Four original jump tables and their target boundaries are also checked.

Nine complete canonical function intervals, totaling **51,499 bytes and
11,639 instructions**, are retained before interpretation. Exact analysis
sources, diagnostics and earlier evidence remain preserved.

## Scope and evidence

Evidence is `evidence/20261030-source-prefix-loop/`. This is bounded Unicorn
execution of original Intel instructions with disclosed caller inputs and CRT
memory services. It is not a native execution of the full enclosing frontend.
No Windows application, optimizer product, installer or generated handler runs.

The empty-map/first-false diagnostic path and empty discovery-vector path
remain unexecuted. Whole-list production, source-file metadata construction,
full native frontend integration and subsequent handling of the copied source
bounds remain further work. Checkpoint 257's native reader and complete-owner
results remain unchanged and separately counted.

Original execution aggregate:
`2ebed31b1fb5a26c71e4669e88bfc0f40f9823d8a377422271d0ff6c9eaf65bc`.
Independent comparisons:
`4524f80f20c2414a4acb42055797f309a60481943ecfa29280638bf11ddaad37`.
