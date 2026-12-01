# Original handler writer registry and preparation dispatch

Checkpoint 247 connects the complete native writer factory to the compiled
metadata-preparation dispatch and the inliner's structural exception flag.
The original `0x155250` entry runs twice on an empty source domain. Its registry
contains zero entries before the first call, then eight entries after each
call. Complete owner and output-container destruction return with no observed
exception or original text modification.

There are eight registered tags but five writer classes, confirmed through
original Microsoft RTTI and all five vtable entries for each object:

| Data tags | Writer | Vtable RVA | Boundary-selector slot `+8` |
| --- | --- | --- | --- |
| 0, 4 | `EH::SEHWriter` | `0x1e73588` | `0x1199f0` |
| 1, 5 | `EH::FH3Writer` | `0x1e73978` | `0x11f250` |
| 2, 6 | `EH::FH4Writer` | `0x1e73738` | `0x11ad50` |
| 3 | `EH::GSWriter` | `0x1e73a98` | `0x160440` |
| 7 | `EH::NOEHWriter` | `0x1e73858` | `0x160530` |

Pairs 0/4, 1/5 and 2/6 have identical captured common 0x48-byte writer contents,
as well as identical vtables. This does not equate their source metadata or
complete output behavior. The second factory call retains eight keys while
changing every corresponding writer and control address. This records pointer
changes without inferring unique allocation counts or cache-object reuse.

The native preparation guard word at RVA `0x21a7c60` is one in all three
registry snapshots. When the guard and source metadata lookup permit dispatch,
the original reads the expanded data object's DWORD tag at `+8`. It does not
select this writer from the final handler descriptor's separate tag. The two
tags can differ in the earlier native FH3 producer history; see
`NATIVE-EH-SOURCE-PRODUCER-20261025.md`.

The complete canonical `0x155250..0x15a7ad` extent contains 5,546 instructions
and is retained before interpreting selected sites. It establishes the object
coordinates needed for the flag and callback:

- At `0x156afc`, `R14 = R13 + 0x28`. R13 is the function-map node and R14 is
  its embedded backend function. The source-address read at node `+0x88`
  therefore refers to function `+0x60`.
- Tags three and seven skip preparation when `(kind | 4) == 7`. For other
  tags, `0x156cdd` stores one at node `+0x127`, which is **function `+0xff`**.
  The existing native structural-gate probe confirms that setting this
  function byte rejects its inlining candidate.
- Tags 0/4, 1/5 and 2/6 write personality values one, two and three at node
  `+0x52`, which is function `+0x2a`. An unregistered tag above six leaves
  that personality byte unchanged after setting the structural flag.
- Registry lookup hashes all four tag bytes with the original FNV arithmetic.
  The flag/personality writes precede lookup. A missing writer can therefore
  prevent the callback after those writes have occurred.
- At `0x156dca`, the call is through writer vtable **`+8`**, the boundary-label
  selector. RCX is the writer, RDX the backend function, and R8 the source
  metadata node's shared-data pair at `+0x28`. The separate symbol-preparation
  slot `+0x18` is not this call site.

An independent dispatch model is checked by executing this original compiled
range in Unicorn on disclosed partial objects. Its 320 cases cover tags zero
through seven, two unregistered tags, guard on/off, metadata hit/miss, writer
present/absent and preexisting flag/personality bytes. All 6,464 executed
instructions match the predicted effects. Only the two declared function
bytes can be written. Twenty-four cases reach the expected callback with the
correct target and arguments; execution stops before every callback.

The source lookup fixture has an owned empty or one-node tree. The registry
fixture uses the actual observed tag/vtable pairs with a disclosed eight-bucket
layout. These are partial-object inputs to the dispatch experiment, not
original-produced handler-bearing source records. Negative tags are controlled
branch tests, not native source-parser outputs.

The inliner rejection link reuses the actual checkpoint 246 native structural
probe for function offset `0xff`; no new native candidate execution is counted.
Complete candidate and preparation extents, registry RTTI, exact dispatcher
traces and all field writes are retained.

| Evidence | SHA-256 |
| --- | --- |
| Complete native factory observation | `12d7f4ea6019fef92eb19c1e40e1b620ffb73d188d38be63c7fd42276da8d622` |
| Joined registry/dispatch audit | `c35efae9805c61fd166c4f4b6ece391d2a9ca5fdabc25f1d5c6f568628d2f310` |
| Full preparation extent | `cbacab667c1f5ba435842c2ebca8e8b9e3a43351abe17487a9290934acf159e1` |
| Registry and class bindings | `983a122c1ed4ce5a1138527f38705c626e3d0a8e1684b1b4cd26f3de5291ef27` |
| Dispatch cases/traces | `d5e4bc32fd9047e21349fb7e7431c078676d53f0d569dec9345abe1895de8645` |

Evidence is in `evidence/20261030-handler-preparation-registry`. The native
fixture constructs no source functions and executes zero handler preparation,
profile, optimization, emission or installation calls. The emulated callback
is also never invoked. Joining real produced handler data to complete source
lifting and later optimization remains further work.

Product source inventory 298 and compiled build 241 are unchanged. No optimizer
app is built or released; releases remain paused until reverse engineering is
complete. Work stays solo.
