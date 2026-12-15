# Patches

This directory holds upstream diff patches maintained for the full [`MCShotty/ibotstuf`](https://github.com/MCShotty/ibotstuf) compiler-parity checkout.

| Patch File | Target File | Purpose |
| :--- | :--- | :--- |
| [`audit_package_mono_compiler_intake.patch`](audit_package_mono_compiler_intake.patch) | `ibot/tools/audit_package_mono_compiler_intake.py` | Updates the Mono compiler-intake invariance check to compare the 8 core Intel XED scan fields while ignoring the 3 independent-disassembler skipdata comparison keys (`independent_instruction_starts`, `intel_only`, `independent_only`). |

## Applying

From a full `MCShotty/ibotstuf` clone:

```bash
git apply patches/audit_package_mono_compiler_intake.patch
```

Or use `tools/apply_to_ibotstuf.py` for idempotent application.
