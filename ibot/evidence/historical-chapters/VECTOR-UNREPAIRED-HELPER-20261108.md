# Original unrepaired helper admission — checkpoint 375

The original virtual-phi builder does call the use rewriter. For the declared
helper, that call uses the header block and a null old value. The latch's ADD
still uses the preheader XOR. This explains why creating the phi and updating
definition maps does not make the counter visible to count admission.

Two fresh original constructor/nested-worker owners return normally with
failure, leave their distinct output sentinels untouched and preserve both
helper and original source. The second owner's 32 refined frozen checks all
match. The first model's single counterexample remains intact: 25 of 26 fields
match, but its prediction of zero counter-specific rewriter calls is wrong.

## The two calls have different inputs

The helper still has four blocks and uses original virtual IDs 400/404 for
counter/bound. Its header incoming/outgoing maps and latch incoming map contain
the counter phi. The ADD's actual Use remains the preheader XOR; before and
after the worker, that XOR has three Uses and the phi has none. All copied Use
links remain valid.

| Route | Block argument | Old value | Replacement | Observed effect |
| --- | --- | --- | --- | --- |
| Original virtual-phi construction | Header | Null | Header phi | ADD unchanged |
| Explicit component operation, checkpoint 310 | Latch owning the ADD | Preheader XOR | Header phi | ADD retargeted |

The new read-only return-address observer binds the original counter call to
`7f462d`, returning to `7f4632`, inside virtual-phi routine `7f3d30`.
The argument register names ID 400; the replacement is exactly the captured
header phi. The block is that phi's parent and differs from the ADD's parent.
No fixture invokes the rewriter in either new owner.

The source loads the previous incoming virtual definition from block map `58`,
saves it at stack offset `58` and reloads it at `7f43e1`. Builder slot `2e8`
recognizes virtual IDs. The true virtual branch bypasses the physical bitset
gate, then calls `7ed510`. That rewriter copies old value to RSI and branches
at `7ed553` to its cleanup when RSI is null, before traversing old Uses.

Checkpoint 309's direct-call census of full merge `7f2d40` was insufficient
to describe this transitive call. Its statement about the absence of a direct
call in the keyed tail remains a literal observation; it does not establish
absence of a call through the virtual-phi callee. The new initial prediction
made that inference and is retained as refuted.

## Rejection and output ownership

Count admission returns false at `31e02f`; the worker takes `31e667` and
returns through normal cleanup. Neither owner reaches memory preparation,
planning or generation. The helper's source MC hash is unchanged, as is the
original source IR. There is one nested-worker invocation per fresh owner.

The original worker has one write through its optional output pointer, at
`31e4bf`, on the success route. The failed workers leave initialized sentinels
`6a09e667f3bcc909` and `bb67ae8584caa73b` intact. These are declared caller
inputs; no return, branch or original output is forced.

The normal outer helper caller invokes this worker at `31be1c`, then overwrites
RAX at `31be26` without testing AL. It later loads the output slot into RSI at
`31bf4b` and dereferences `[RSI]` at `31bf4f`. This connects the normal rejection
contract to the prior original caller faults. The two new probes call the
nested worker directly and do not invoke that unsafe outer consumer.

## Evidence and limits

Chapter: `evidence/20261108-vector-unrepaired-helper/`.
Canonical audit SHA-256:
`7b914fa4f28d700ec15812d780638efcd35a9b32dab932e3d94d07385d6cd544`.

The refined owner uses new returns 2221/2237, constants `15.28125+j/128`,
profile `608*4021=2444768` and a distinct output sentinel. Its model and call
observer were frozen before that owner executed. It was prepared after the
first counterexample; it is not a replay of the first source or owner.

All 32 refined fields match. Each owner records 3,932 distinct watched PCs,
with no dropped records. Source binding covers 5,714 unique GNU instruction
boundaries and ten matching cached static-analysis ranges totaling 22,767 bytes.
Cached agreement is selected memory only. An initial static preflight's wrong
destination-register/address assertion at `31bf4f` is preserved in `source-01`;
the corrected source proof was completed before either original invocation.

Original AbstractModule, LLVMModule/context, pass and enclosing owner/output
cleanup complete. Visitor/manager allocations remain retained until the private
process exits; their complete destruction is not claimed. Original text and
source payload remain unchanged. No source/generated application code,
emission or installation runs. All 46 protected files, Source 298, core 241
and r37 remain unchanged; no optimizer is issued.

This is a verified original constructor/admission limitation for the declared
signature. It does not establish that every vector input rejects. A successful
automatic whole AngelFireVect domain and independent substantive vector
implementation remain open, alongside the other optimization RE/ports.
