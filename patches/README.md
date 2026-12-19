# Patches

This directory archives the upstream diff patch maintained for `ibot/tools/audit_package_mono_compiler_intake.py`.

| Patch File | Target File | Status in Unified Repo | Purpose |
| :--- | :--- | :--- | :--- |
| [`audit_package_mono_compiler_intake.patch`](audit_package_mono_compiler_intake.patch) | `ibot/tools/audit_package_mono_compiler_intake.py` | **Already applied** (lines 425–427) | Updates the Mono compiler-intake invariance check to compare the 8 core Intel XED scan fields while ignoring the 3 independent-disassembler skipdata comparison keys (`independent_instruction_starts`, `intel_only`, `independent_only`). |

Because this patch is already integrated into `ibot/tools/audit_package_mono_compiler_intake.py`, the unified repository works out of the box without running `git apply`.
