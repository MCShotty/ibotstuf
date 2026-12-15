# Reference Documentation Index

This directory collects the complete, binary-verified reference tables, reconstruction notes, and upstream bundle manifest for `ibotstuf`.

| Document | Contents |
| :--- | :--- |
| [`REVERSE-ENGINEERING.md`](REVERSE-ENGINEERING.md) | Consolidated reverse-engineering reference for Intel IPPP `v26.08.100.3` and `ibtpgo64.dll` `v1.0.10072.1125` (PE sections, 13 `.text` zones, RTTI catalog, `skr-ipc` FlatBuffers, `AGLF` v4.0 cache, 23-site pass pipeline, `PerformanceController`, and Reconstructions `801`–`806`) |
| [`OPTIMIZATION-PARITY-reconstructions-803-806.md`](OPTIMIZATION-PARITY-reconstructions-803-806.md) | Concise parity summary and verified SHA-256 receipts for Reconstructions `803` (binary anatomy & Unicorn `0x34000`), `804` (Wine 10 SEH `RtlVirtualUnwind`), `805` (Mono miss-selected whole-module native writer), and `806` (production switch-table handoff & `.pdata` indexer) |
| [`UPSTREAM-BUNDLE-MANIFEST.md`](UPSTREAM-BUNDLE-MANIFEST.md) | Original upstream bundle SHA-256 manifest and CLI regeneration commands for `.json` evidence receipts |

For the high-level architectural map, see [`../ARCHITECTURE.md`](../ARCHITECTURE.md). For the 3-chapter technical article and PDF, see [`../article/PGO-CYBERPUNK2077-GEEKBENCH6.md`](../article/PGO-CYBERPUNK2077-GEEKBENCH6.md).
