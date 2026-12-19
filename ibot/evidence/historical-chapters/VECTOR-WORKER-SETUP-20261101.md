# Original vector helper caller and ownership — checkpoint 311

The original worker scans its input loop for calls before planning. It enters
the nested helper path only for a call whose resolved callee has no cached
helper. The worker's mode flag does not bypass that scan. This identifies the
exact caller condition relevant to a subsequent planner component control.

This checkpoint is static reverse engineering. It creates no native owner,
does not replay previous owners and makes no new vector-transformation claim.
Source298, core241 and release r37 remain unchanged; no optimizer is issued.

Evidence: `evidence/20261101-vector-worker-setup/`.
Canonical audit: `audit-01/contract.json`, SHA-256
`601a3493b5782f2a4aa9e1457c9d04ccde912000134ed69425f7927fee325cda`.

## Helper scan and cache

Original `31b7e0` iterates the loop's source MC instructions. Builder slot
`e0` resolves to `7997a0`; its false result branches around helper handling
at `31b868`. Slot `5a8`, target `7a09a0`, obtains the call target used by
`2dcea0` to resolve the callee. The pass's map at `30` caches the resulting
helper for that callee. Its only direct `31bc10` call is `31b8f6`, on a miss.
After creation it registers the helper and its AbstractFunction.

Worker `31df40` calls this scanner at `31e276`, before planner `314750` at
`31e293`. Later generation/lowering uses `315460` and `31c2d0`. Mode1 still
reaches the scanner. A no-call input provides a way to avoid the nested-helper
branch; this is not a claim that every other admission or planner gate passes.

## Exact setup and ownership distinction

`31bc10` allocates the original A0-byte LLVMFunction through `57b3b0`, with
a zero parent-module argument. It allocates/constructs the 5c8-byte visitor
with `310880`, stores it at pass `20`, then allocates/initializes the28-byte
manager and stores it at pass `28`. Both are borrowed by the worker.

The pass's actual deleting destructor is `169cc0`, from its vtable slot8.
Its body destroys maps30 and10 and the pass storage. It does not destroy the
objects stored at20/28. A normal return from the pass destructor therefore
cannot establish that newly constructed visitor/manager objects were released.
Earlier constructor controls keep those two fields zero; their retained
cleanup observations do not imply this broader ownership claim.

The detached LLVMFunction is also distinct from a module-owned function.
Constructor `57b3b0` links a nonnull parent through the function's node38
and the module's function-list head40. A module's real cleanup uses
`6b2c60` to drop references, then `6b08a0` to unlink functions, call their
destructor `57b620` and release their storage through `3a76f0`. This binds
the ownership paths; no new detached-function cleanup is invoked here.

The first two recorded visitor table entries, `7f8a70` and `7f8a10`, perform
queries. They are not deleting destructors. The following raw table cell
does not establish the extent of this table or a valid visitor destructor.
That lifetime still needs a concrete contract before a control can claim
complete cleanup. Cached C types and inferred arguments are not sufficient
ABI proof; the corresponding closed original instruction bodies are retained.

## Verification

Fifteen closed normal flows contain2,088 operations. GNU independently
matches all2,088 selected instruction boundaries. Nineteen selected cached
ranges /8,510 bytes agree with the original DLL. Cache range receipt SHA-256:
`19d5e0f164ec10d9322d326f807d6be9a5bbf57232a9552c053ac0aa65fe19da`.
This binds selected memory ranges rather than whole-cache identity.

The audit checks fourteen exact caller/setup instructions, the single helper
call site, pass destructor target/body, module cleanup calls and builder
targets. New owner/model invocation count is zero. The next work is the
visitor/manager lifetime and a valid downstream planner-control contract;
checkpoint310's successful explicit use operation remains a component result.
