# Original missing-store classification gate — checkpoint 351

The missing first store in checkpoint350 is explained by the original opcode
selector, sparse classifier and cached-record identity check. Fifteen read-only
records follow both real store-helper calls through their different branches.
The first returns an empty MC batch; the second emits one wide store.

Twenty-four of 25 frozen fields match. The retained miss is the first source
opcode: the prediction named `VCVTPS2DQYrr`, while the actual source is
`VDIVPSYrr`. Both have the predicted category zero, so the cache-identity and
branch predictions match without changing the model.

Evidence: `evidence/20261107-vector-store-type-gate/`.
Canonical audit: `audit-01/contract.json`, SHA-256
`1da0f224965bcb2a74e73d4c7c9a9045a83723a9d2e2c4250996c329b45f6e42`.
Independent classifier emulation: `opcode-partition-01/contract.json`, SHA-256
`9fa5141bebeb66dc3ed3ae66521ca4ebc6b0e001f8f761d98090dd4b6a8745ba`.

## Selector zero is the real input

Both source stores are `VMOVSSmr` (`2f27`). Builder slot328/`7a5750` receives
element32, total256 and flag zero. The register-route table at builder200
does not contain that opcode, as independently recovered from startup literals
in checkpoint322. Both actual selector calls return zero. The helper stores
that zero in its temporary prospective MC and passes it to the classification
wrapper; no observer substitutes an opcode.

The same signature-complete source used in checkpoint350 passes the original
collector and four filters again. It retains the separate R14 store array,
actual header51/calls121,126,131/JCC142 and fully checked profile edges.
Fresh returns1597/1601, constants `12.5625+j/128` and profile
532*3761=2,000,852 make this a distinct owner. Preparation/review succeed on
the first attempt, followed by one original invocation and complete cleanup.

## Sparse opcode classes and record cache

Builder slot4b8/`79af00` reads the MC opcode, calls slot338/`7a5a00` and uses
the returned class as a key in the builder230 map. Lookup/insert `79ae20`
returns node+28, with the class key at record-8. Native captures copy both the
record bytes and those actual preceding keys.

The original 32-instruction classifier has only these results:

| Input | Result |
| --- | --- |
| `20cb,13cd,18b0,1c7b,1de3,203d,2e8b,2fd3,2fd4,4b57` | 0 |
| `2ec4` with factor8 | 1 |
| Every remaining opcode/factor case | `UINT64_MAX` |

The ten category-zero opcodes include packed add/subtract/multiply/divide,
two packed FMAs, conversion forms and the wide unaligned load. The sole
factor-specific category-one opcode is `VMOVPQI2QImr`. Opcode zero and the
broadcast opcode `159b` both receive the unknown `UINT64_MAX` key.

## Live branches explain the omission

| Store step | Source MC | Source key | Selected MC/key | Record identity | Return batch |
| --- | --- | --- | --- | --- | ---: |
| First | `VDIVPSYrr` (`1de3`) | 0 | zero/unknown | different | 0 |
| Second | `VBROADCASTSSYrr` (`159b`) | unknown | zero/unknown | identical | 1 |

The first comparison at `809f41` sees different record pointers. It enters
`809fbc`, whose source record's first QWORD is zero, then `809fc6`, whose
target record's first QWORD is also zero. The helper's special conversion
requires a zero-to-one first-word pair. That condition fails, so it reaches
cleanup/return without appending a store.

The source record's first three QWORDs are `[0,0x2000000100,32]`. The unknown
record's three QWORDs are zero. The decision at `809f41` compares identity;
the later special route tests only the first words. The first words being
equal does not take the direct-emission branch.

The second source lookup and selected-zero lookup return exactly the same
unknown record pointer used as the first call's target. This comparison takes
the equal branch at `809f46`. Slot238 directly emits the hard-coded wide
memory-store form, so this store appears despite the earlier zero selector.
The selected opcode is used for the classification decision rather than as
the final direct-store opcode.

This closes the exact missing-store gate left open in checkpoint350. It does
not turn the original partial emission into a complete two-store transform.
No optimizer implementation is changed here.

## Independent verification and retained scope

The native audit binds all fifteen records, live class keys, shared unknown
record identity, branch entries and returned batch sizes. Five closed normal
flows contain448 operations; GNU matches all448 boundaries. Six selected
static-analysis ranges/1,854 bytes match the pinned original DLL. The observer records
104,606 faults/104,601 step episodes/five additional faults, with zero dropped
records and restored protection/handlers.

A separate emulator executes only the original classifier's decoded integer
instructions in Python. It compares the independent frozen model against all
19,817 catalogue opcodes at factor7 and factor8:39,634 comparisons. Another
264 boundary/factor cases include64-bit limits. All pass. The original
equality partition has ten category-zero literals, one factor8-only literal
and a default remainder; this is not an exhaustive native-query claim over
the entire64-bit domain.

Both workers and complete owner/output, abstract module, LLVM module and
context cleanup complete. The composition retains the explicit original SSA
use replacement established earlier. Original text/payload, product source298,
core241, release r37 and all45 protected inputs/products remain unchanged.
No application code is executed and no optimizer application is issued.
