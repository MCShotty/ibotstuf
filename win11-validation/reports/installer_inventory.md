# Extracted Installer Inventory

## Outer Installer
- **File**: `PlatformPerformancePackageInstaller (1).exe`
- **Size**: 103,793,648 bytes
- **SHA-256**: `33A77D76CDE1923E153098CBE56D85504741C5430EC6449AE7DBD41BE599B786`
- **SHA-512**: `07E7408BDDD6838549DF5E74B0671E316C156DFDCB1AED493C836A19C628C4CDE7684386C1B6A84A774924D349AD0160EA5900547DD9692AEFA0CF72F0797CD8`
- **Format**: WiX Burn v6 Bundle (PE64 stub + .wixburn v2 + 2 attached MSCF CAB containers)
- **Display Name / Bundle Version**: Intel(R) Platform Performance Package Installer (26.08.100.3) (`26.08.100.3`)
- **WiX Burn Engine**: `6.0.2.0` (Protocol `1`), Bundle Code `{409A45C2-1A41-4715-A524-ACE1B1B51139}`
- **Authenticode**: `Valid` — CN=Intel Corporation, O=Intel Corporation, S=California, C=US (Issuer: CN=Sectigo Public Code Signing CA R36, O=Sectigo Limited, C=GB)
- **PE Timestamp (stub)**: `2025-08-28T21:39:01+00:00` (x64)
- **Container Layout**:
  - PE stub: `0x0` size `0x1a0c00`
  - UX CAB container: `0x1a0c00` size `0x348f2` (9 files -> `ux/`)
  - Attached payload CAB container: `0x1d8378` size `0x61211f8` (10 files -> `attached/`, MSIs copied under real names to `msi/`)
  - Outer Authenticode signature: `0x62f9570` size `0x2e80`

## Embedded Burn Payloads (all 10 SHA-512 verified against BurnManifest.xml)

| Source | File | Size (B) | Version | SHA-256 | Sig |
|---|---|---:|---|---|---|
| `a0` | `VC_redist.x64.exe` | 18,779,992 | `14.51.36231.0` | `90E48ADE404E4576D023ABFA374F323555F233982A8805EA9AC63DCA9491A16B` | Valid |
| `a1` | `Intel_IPF.msi` | 5,910,528 | `2.3.20306.4` | `03A33E295C9691811E0DACF32CF84CD7B0611ADFABADF4EAF4A8B29C4B59612F` | Valid |
| `a2` | `PPMPackageInstaller.msi` | 774,144 | `1.0.0.264` | `AAECBF9964B03E505FB660CDBCB5147940C29D5CA82E2976AF46938F2D86C9A9` | Valid |
| `a3` | `IPFProvidersDeviceManagement.msi` | 4,005,888 | `21.0.0005.0` | `CBB2A754D45B47467A18D79930A96E9B480A4E3D951AB8F7E752D168907A12D7` | Valid |
| `a4` | `IpfProviderGCL.msi` | 1,404,928 | `16.1.0.257` | `B9B52F1704A2EA464B547043D5007F0FD06C7670A18F97D37BBD73BF397BE8A6` | Valid |
| `a5` | `Intel_System_Data_IPF_Extension_Provider_Package.msi` | 5,451,776 | `03.04.1007` | `57D750A61708A5E17E1C346CBBB6A0A1D937C74E46ECD42B6D323C2219A18478` | Valid |
| `a6` | `DTTInstallerPackage.msi` | 11,071,488 | `9.1.10011.2963` | `AB6BD292A0EDBE423BA58D4DE565C9577AC9FD4DB268E76F6F85A3374A564211` | Valid |
| `a7` | `KPEInstallerPackage.msi` | 55,812,096 | `9.1.10011.2963` | `5A51948D8675BD890A8852EE2D349919B98EF957AE10ABCA5E284309B699A53A` | Valid |
| `a8` | `ApoGUIInstallerPackage.msi` | 3,002,368 | `9.1.10011.2963` | `F51A98ED6A28373400820D5EFF57AD5ED998FAE6A8D955433D923C85F49AD6DF` | Valid |
| `a9` | `IPPPPostBundleTaskInstaller.msi` | 217,088 | `26.08.100.3` | `ED99EE08E0ED66A3FC0556F5B927D92EF27C5EAE7ECFE3F9DDB087A1CDC32C39` | Valid |

## Extraction Summary
- Total MSI packages extracted: **9** (448 CAB payload files total, 0 missing from MSI `File` tables)
- Total files indexed in `manifest.json` (`all_extracted_files`, incl. 17 MSI `Binary.*` CustomAction DLLs): **465**
- Non-signature PE overlays across all inspected iBOT/APO binaries: **0**
- Embedded archive containers inside the 448 extracted files: **0** CAB/ZIP/GZIP/7Z/OLE/MSI/SQLite/ZSTD/BZIP2/XZ/RAR; **15** `.ppkg` files in `PPMPackageInstaller` are `MSWIM` provisioning packages (0 keyword hits for `ibot`/`ibtpgo`/`trace-agent`/`kpe_apo`/`btf0`/`angelfire`).
- `KPEInstallerPackage` SKR trace assets: **32** `*.bin` (`BTF0`) trace files mapped **1:1** to **30** `rsds_*.json` + **2** `SHA512_File_*.json` (0 unreferenced, 0 missing).
- Remaining 5 packages (`Intel_IPF`, `PPMPackageInstaller`, `IPFProvidersDeviceManagement`, `IpfProviderGCL`, `Intel_System_Data_IPF_Extension_Provider_Package`, plus `IPPPPostBundleTaskInstaller`): extracted completely under `packages/`; 0 filenames match `ibt`/`ibot`/`kpe`/`apo`/`trace`/`pgo`/`skr`/`btf`/`rsds`/`preset`/`profile`.

## Key iBOT / KPE / DTT-APO / APO-GUI Binaries & Configs

> **Note on versions**: `ibtpgo64.dll` and `IbtWer.dll` report `1.1.0.0` in `VS_FIXEDFILEINFO` (and the MSI `File` table), while their `VS_VERSIONINFO` string table `FileVersion` / `ProductVersion` reports `1.0.10072.1125`.
> **Note on signatures**: `SystemCheckCliWrapper.dll` and `TraceAgentWrapper.dll` in `ApoGUIInstallerPackage` are `NotSigned` inside the signed MSI. `.inf` files report `UnknownError` directly because they are catalog-signed via their accompanying `Valid` `.cat` files.
> **Note on PE timestamps**: `trace-agent.exe` (`2043-06-23`), `ApplicationOptimization.exe` (`2055-12-27`), and `Intel.Ipf.ExtensibleFramework.dll` (`2067-08-18`) carry future/hash-derived deterministic PE timestamps.

| Category | Relative Path (under `work/extracted/`) | Size (B) | Fixed Ver | String FileVer | PE Timestamp (UTC) | Exports | Sig | SHA-256 |
|---|---|---:|---|---|---|---:|---|---|
| ibot_core_binary | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/APO_PROCS64.dll` | 59,640 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:38:59+00:00 | 4 | Valid | `97FEF0E3AD94FC8C7497A1905C32936A93FFD308549932E60DE804C76CF43AFF` |
| ibot_core_binary | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/ibtpgo64.dll` | 36,988,664 | 1.1.0.0 | 1.0.10072.1125 | 2026-07-13T11:06:03+00:00 | 5 | Valid | `A76BF4C8F8BDCE1CF114E2FCBE969CBAD22F8F61ABFD4EB13971BEA1B737D8D1` |
| kpe_driver_metadata | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/kpe_apo.cat` | 48,638 | - | - | - | - | Valid | `146FC1F613F2AAC8D1D4FEF2C2FAC0CF86D4C2DA8FB810D2CFC52DAFC0806870` |
| ibot_core_binary | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/kpe_apo.sys` | 133,880 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:38:52+00:00 | 1 | Valid | `C9DD2DB9C3D776B77B95BBD1AC4FC74C98C8C9ABB47C8FCBE6E0D8C56BD02AC6` |
| kpe_driver_metadata | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/kpe_apo_ext.cat` | 11,034 | - | - | - | - | Valid | `12D867033AE6E64FDADD1292E9772AF79AE87CCDE5C0AFD529358BA5F00BEEA8` |
| kpe_driver_metadata | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/kpe_apo_ext.inf` | 3,948 | - | - | - | - | UnknownError | `0585E11A68C3D21951B916412C276CFBBBEC8A27AB53D97000383D67F48A6F6A` |
| kpe_driver_metadata | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/kpe_apo_win.inf` | 15,246 | - | - | - | - | UnknownError | `E91B04BDA9BDDFC6450696F71D497DE33B7638641896F546FE6140E3769C526F` |
| ibot_core_binary | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/SKR/IbtWer.dll` | 1,168,120 | 1.1.0.0 | 1.0.10072.1125 | 2026-07-13T11:06:09+00:00 | 3 | Valid | `9C78746F197949E6AF184FE0FE2617234A944F1A72699663FA8A944D92F59477` |
| ibot_core_binary | `packages/KPEInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) KPE Driver/SKR/trace-agent.exe` | 4,155,480 | 1.9.78.5 | 1.9.78.5 | 2043-06-23T14:11:03+00:00 | 0 | Valid | `C810FF30323B00896B6693918006889C7B40BE9DC08CA98CFDEF8CA976E29441` |
| kpe_msi_custom_action | `packages/KPEInstallerPackage/_msi_binaries/CustomActionDll.dll` | 195,200 | - | - | 2026-07-28T00:42:16+00:00 | 8 | Valid | `34C4E87CD56E8146890DB2E6D936119C14D475403AB07C44E76857AF4FD96AB5` |
| kpe_msi_custom_action | `packages/KPEInstallerPackage/_msi_binaries/Wix4UtilCA_X64.dll` | 423,704 | 6.0.2.0 | 6.0.2.0 | 2025-08-28T21:45:24+00:00 | 72 | Valid | `54FEBBD1F0A3875DF16A4B88621CC0A10729B3C94B9A68639AAB27D36FE39381` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/ApoProvider.dll` | 731,896 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:38:21+00:00 | 7 | Valid | `12FFE405660662DCFF2DBDAF3FC68B63FD52921276C0AB737749689B5CCF0C1B` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/Dptf.dll` | 4,815,600 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:37:56+00:00 | 2 | Valid | `E00CA9A424FCD6BA2A8D76701C682D68589FF9756066DE4F111DDE8F09EF6DF8` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/DptfPolicyApplicationOptimizer.dll` | 2,087,160 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:37:21+00:00 | 4 | Valid | `B023241F699E86FAC1E006B05DA911932578AEAE7E9F050F2AC9249A2B6B19DF` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/DttProvider.dll` | 806,136 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:37:32+00:00 | 6 | Valid | `B5EC5B400B0BC39C16E949CE86956ED29FB25082DCA267A150FD8899963F360B` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/IpcClient.dll` | 424,752 | 2.4.10499.31 | 2.4.10499.31 | 2026-04-09T22:29:18+00:00 | 3 | Valid | `4C37E3D668B3247A6FF442985E14F57F4475894A533A089C584E1D644D7F7138` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/IpcServer.dll` | 465,192 | 2.4.10499.31 | 2.4.10499.31 | 2026-04-09T22:29:19+00:00 | 3 | Valid | `1702A7EAAF5C0E744F30E9E26300F71662984D20B9A2445AD8C7B09519176A96` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/IpfEfPortal.dll` | 170,744 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:35:14+00:00 | 8 | Valid | `208144B5C254F2E541A426FE71B62B2B7C91017E828A4E371CF0FD515858D972` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/dptftcs.dll` | 1,741,040 | 9.1.10011.2963 | 9.1.10011.2963 | 2026-07-22T15:35:21+00:00 | 7 | Valid | `3676DAB84E8C6F8DB4C928599B1A9B59B3625BCA8816779E6BA1269314456681` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/dtt_ext.cat` | 11,343 | - | - | - | - | Valid | `C508A037C19B30A793F66F6F5100FBC92E11297D286F9D08B87A662B1CCB1FB2` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/dtt_ext.inf` | 4,500 | - | - | - | - | UnknownError | `2558855B4E19919349197DDEB672FF83B9601FE892309F4E00181C36261B494D` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/dtt_sw.cat` | 30,557 | - | - | - | - | Valid | `2127A87884EC0F0C4E32F48E2DB01FDD8F5EEDB435107F54ADBF9C5D590D70F5` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/dtt_sw.inf` | 13,181 | - | - | - | - | UnknownError | `AB889783D6D6B702636315B0081AF69E4215C3947B7A435C1678C1A439F2BC12` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/ipfsvc.exe` | 660,776 | 2.4.10499.31 | 2.4.10499.31 | 2026-04-09T22:29:19+00:00 | 0 | Valid | `ED7B81946135CEC8BA20AD7D46FF480A967B2D632549995F144F0341659B1355` |
| dtt_apo_component | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/ipfumdf.dll` | 234,288 | 2.4.10499.31 | 2.4.10499.31 | 2026-04-09T22:29:22+00:00 | 1 | Valid | `64C7EB80F6F08966587C736DA30EADA30F3ACB8A4C0CFFF5331D593B90714EBB` |
| dtt_apo_config | `packages/DTTInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Dynamic Tuning Technology Drivers/x64/configuration/apo.config` | 25,735 | - | - | - | - | - | `5775FC9E150983E812BFD895D1EFBA3A6363BEF49AB80CE63A14FE43BF268757` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/ApplicationOptimization.exe` | 547,968 | 9.1.10011.2963 | 9.1.10011.2963 | 2055-12-27T21:06:57+00:00 | 0 | Valid | `24C04580DE9F6F3495C28BE29DDE2EDD0362A4CB9BCC0175EF5C5A5EBB961CD6` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/ApplicationOptimization.exe.config` | 5,166 | - | - | - | - | - | `2E3FB1BEB8E901D7E629A2ECECE0F404C330C83BC8654E010F569E4894AEF7C3` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/ClientApi.dll` | 270,960 | 2.1.10100.37 | 2.1.10100.37 | 2023-06-27T16:00:17+00:00 | 41 | Valid | `AEFDD3C17A8BFD3823089200EA54E3CD14B27B4839CA92996F2675F5BA6FE405` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/Intel.Ipf.ExtensibleFramework.dll` | 32,368 | 2.1.10100.37 | 2.1.10100.37 | 2067-08-18T21:53:01+00:00 | 0 | Valid | `1E9A888DEC177622854B15FEECB9D8612F20400E8181BC4312DB72292D5CD5AE` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/Manifest.xml` | 196 | - | - | - | - | - | `DE0A6302C0587B13CCC4A31F7C6A7A059B09B809C502ADA4DDA1284EAA09B0A6` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/SystemCheckCliWrapper.dll` | 289,792 | - | - | 2026-07-22T15:38:37+00:00 | 3 | NotSigned | `4398BA7BA662161E707A39EEAFE1308797AAFABDCD7F2A91EB5F5682A0DF8652` |
| apo_gui_component | `packages/ApoGUIInstallerPackage/files/PFiles64/Intel Corporation/Intel(R) Application Optimization User Interface/TraceAgentWrapper.dll` | 1,527,808 | - | - | 2026-07-22T15:38:38+00:00 | 2 | NotSigned | `4CD423D234193AAD90D1D58F09EC23F1DD54893383C196394E09C13624560760` |
| apo_gui_msi_custom_action | `packages/ApoGUIInstallerPackage/_msi_binaries/ApoCustomActionDll.dll` | 54,400 | - | - | 2026-07-28T00:44:31+00:00 | 3 | Valid | `B24A7461EE14E2F691DB893848E7A5262ABFAF5327EB04A15EA4585B51584562` |
| apo_gui_msi_custom_action | `packages/ApoGUIInstallerPackage/_msi_binaries/DttCustomActionDll.dll` | 195,200 | - | - | 2026-07-28T00:42:16+00:00 | 8 | Valid | `34C4E87CD56E8146890DB2E6D936119C14D475403AB07C44E76857AF4FD96AB5` |
| apo_gui_msi_custom_action | `packages/ApoGUIInstallerPackage/_msi_binaries/Wix4UtilCA_X64.dll` | 423,704 | 6.0.2.0 | 6.0.2.0 | 2025-08-28T21:45:24+00:00 | 72 | Valid | `54FEBBD1F0A3875DF16A4B88621CC0A10729B3C94B9A68639AAB27D36FE39381` |

## Notable Exports, PDB Paths & Imports
- **`ibtpgo64.dll`**: Exports: `?findme@@YAXPEBX@Z` (0x202aa0), `IbtInit` (0x1f6610), `SetIbtConfig` (0x202ac0), `SetIbtConfigProxy` (0x203a00), `#1` (0x26a260) | PDB: `ibtpgo64.pdb` | Imports: `KERNEL32.dll`, `ADVAPI32.dll`, `VERSION.dll`, `dbghelp.dll`, `Cabinet.dll`
- **`trace-agent.exe`**: Exports: (none) | PDB: `C:\skr\build\ninja-clang-release\libs\bt-agent\trace-agent.pdb` | Imports: `KERNEL32.dll`, `ADVAPI32.dll`, `USER32.dll`, `ole32.dll`, `ntdll.dll`, `SHELL32.dll`, `SETUPAPI.dll`, `api-ms-win-devices-config-l1-1-1.dll`, `OLEAUT32.dll`, `CRYPT32.dll`, `WINHTTP.dll`, `wkscli.dll`, `netutils.dll`
- **`IbtWer.dll`**: Exports: `OutOfProcessExceptionEventCallback` (0x67e40), `OutOfProcessExceptionEventDebuggerLaunchCallback` (0x7b570), `OutOfProcessExceptionEventSignatureCallback` (0x7b560) | PDB: `C:\runner\_work\applications.binary.translator.angel-fire-sources\applications.binary.translator.angel-fire-sources\x64\User_Release\IbtWer.pdb` | Imports: `KERNEL32.dll`, `ADVAPI32.dll`, `dbghelp.dll`, `Cabinet.dll`, `VERSION.dll`, `dxgi.dll`
- **`APO_PROCS64.dll`**: Exports: `?INTEL_PROD_CHECK_MSG@@3PEBDEB` (0x7170), `?findme@@YAXPEBX@Z` (0x2380), `ApoInit` (0x1ff0), `#1` (0x2c30) | PDB: `C:\jenkins\workspace\dptf\Src\DPTF\Windows\Drivers\APO_Hooks\projects\Build\x64\ProBuildRelease\APO_PROCS64.pdb` | Imports: `ntdll.dll`, `KERNEL32.dll`, `api-ms-win-core-path-l1-1-0.dll`, `SHLWAPI.dll`, `WINTRUST.dll`, `CRYPT32.dll`, `api-ms-win-crt-string-l1-1-0.dll`
- **`kpe_apo.sys`**: Exports: `INTEL_PROD_CHECK_MSG` (0x19000) | PDB: `C:\jenkins\workspace\dptf\Src\DPTF\Windows\Drivers\KPE_APO\projects\Build\x64\ProBuildRelease\kpe_apo.pdb` | Imports: `ntoskrnl.exe`, `WDFLDR.SYS`
- **`ApoProvider.dll`**: Exports: `?INTEL_PROD_CHECK_MSG@@3PEBDEB` (0xa6000), `GetDllBuildType` (0x3d8f0), `GetDllProperties` (0x3d900), `GetDllVersion` (0x3e9a0), `ProviderApiCreate` (0x2bdc0), `ProviderApiDestroy` (0x3c440), `ProviderApiRevision` (0x3c460) | PDB: `C:\jenkins\workspace\dptf\Src\Build\Windows\Packages\Release\APO_PROVIDER\build\Release\ApoProvider.pdb` | Imports: `KERNEL32.dll`, `ADVAPI32.dll`, `MSVCP140.dll`, `RPCRT4.dll`, `CFGMGR32.dll`, `VERSION.dll`, `WINTRUST.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `api-ms-win-crt-runtime-l1-1-0.dll`, `api-ms-win-crt-stdio-l1-1-0.dll`, `api-ms-win-crt-heap-l1-1-0.dll`, `api-ms-win-crt-math-l1-1-0.dll`, `api-ms-win-crt-convert-l1-1-0.dll`, `api-ms-win-crt-locale-l1-1-0.dll`, `api-ms-win-crt-string-l1-1-0.dll`
- **`DptfPolicyApplicationOptimizer.dll`**: Exports: `?INTEL_PROD_CHECK_MSG@@3PEBDEB` (0x1e56e8), `CreatePolicyInstance` (0x7ab10), `DestroyPolicyInstance` (0x7ab60), `GetAppVersion` (0x7ab00) | PDB: `C:\jenkins\workspace\dptf\Src\DPTF\Windows\Solution\Build\x64\Release\DptfPolicyApplicationOptimizer.pdb` | Imports: `api-ms-win-crt-heap-l1-1-0.dll`, `api-ms-win-crt-math-l1-1-0.dll`, `api-ms-win-crt-string-l1-1-0.dll`, `api-ms-win-crt-convert-l1-1-0.dll`, `api-ms-win-crt-stdio-l1-1-0.dll`, `api-ms-win-crt-locale-l1-1-0.dll`, `api-ms-win-crt-runtime-l1-1-0.dll`, `ADVAPI32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `KERNEL32.dll`, `SETUPAPI.dll`, `ole32.dll`, `api-ms-win-crt-time-l1-1-0.dll`
- **`TraceAgentWrapper.dll`**: Exports: `GetTraceAgentConsent_C` (0x638d0), `SetTraceAgentConsent_C` (0x63e80) | PDB: `C:\jenkins\workspace\dptf\Src\DPTF\Sources\Tools\ApoUI\build\Release\TraceAgentWrapper.pdb` | Imports: `KERNEL32.dll`, `ADVAPI32.dll`

## KPE Driver SKR Trace Assets (32 BTF0 traces, 1:1 with JSON metadata)

| Metadata JSON | Main Image | Match Method | Trace ID (`.bin`) | Size (B) | SHA-256 of `.bin` |
|---|---|---|---|---:|---|
| `SHA512_File_0d14ebcd-b705-87c3-90b7-b827a441733f.json` | `UnityPlayer.dll` | SHA512 | `e3aee33d-ba43-44c0-967e-c65b11578881.bin` | 5,230,672 | `DA3FFD4E37752579D9614009AA0A309D0A98592EDDDB002E1C16B3C035C2CEC9` |
| `SHA512_File_c0d02f98-78da-837c-a4cd-2e29dcf813b7.json` | `UnityPlayer_LVB.dll` | SHA512 | `80eb0d34-17d7-4ff6-ae9a-ec8e625c7c59.bin` | 4,512,752 | `C88663B078C1520109D5C9D25C66056713E89B7D4AA192486DC64968AFA1AFF3` |
| `rsds_050edc7e-3453-4797-8fdc-f6a12ecec175_62.json` | `Spider-Man.exe` | RSDS | `d9c5bdd4-2291-47f3-965a-b693dec29488.bin` | 8,260,960 | `56C83D9BF2C265AA4430656C3362B48C0D2A0BD2E2F1139ACB097BDDFB509A61` |
| `rsds_0eed5c10-66d7-4c90-918c-15d360e9b0a5_1.json` | `UnityPlayer.dll` | RSDS | `cbd7dcc2-270f-4b4c-911e-31cffe2227aa.bin` | 3,229,128 | `4F1B49A559B8EB7A3956C84F0014B93A4CC7868277CA57FFF8B2E9CAE8EA00C5` |
| `rsds_13eef054-b963-4906-921e-378692e07969_1.json` | `MetroExodus.exe` | RSDS | `005128fe-06a5-400f-8cda-c481add2a651.bin` | 4,357,472 | `1079653A414D01BC0644E3A140B617623DD598F9A4D8A7E686E64D5926746B0F` |
| `rsds_14427261-f681-4c66-a9f7-5b91f27f0052_1.json` | `nvwgf2umx.dll` | RSDS | `42f84e7a-a8d3-45dc-982a-6378fc35db2d.bin` | 4,813,256 | `03ABBEF85BFE17F80B341568BB626C593ABDD69E1C38DA2C4E4C32C0BC1C635C` |
| `rsds_15aaaa95-55b4-4213-9abd-9eee2120adda_3.json` | `FC_m64d3d12.dll` | RSDS | `10aabafd-97d8-4e05-aada-696f24a2371c.bin` | 16,563,640 | `1D339C4C5A4AFE86F00D437AD809749573620198C5A388F086FC1BD48F946F77` |
| `rsds_17e2e5b4-c554-43ad-a498-9f81123c6914_1.json` | `GameAssembly.dll` | RSDS | `586092c7-eaaf-4f0d-bd48-77da423a9586.bin` | 3,837,872 | `2A6BE506F99B6EB5D353751A33BEE2226362BE4C9DDF7B8AE1E04B8CC60A8087` |
| `rsds_1ac8b2fe-0be0-43e6-af5a-5d51027cfad5_1.json` | `tlou-ii.exe` | RSDS | `2d47c61f-974b-4a3e-8537-328e3940a945.bin` | 12,734,672 | `9A60D7B8AAFD09E1094BA5441C8F1407D9064C7A91CCCC7BE164E1B23FAF0C04` |
| `rsds_2c38ac59-1900-4dba-9e8c-52a43cc1de98_1.json` | `ffxiv_dx11.exe` | RSDS | `3f3df77f-8a58-4e54-aa28-858774e93039.bin` | 5,372,832 | `091CFE782AB70EF1C9CB803D71C78AF9E4DE2CD019C3B12EB868AC8731326B1C` |
| `rsds_300825fe-3fd0-461e-950b-62804f883fcc_18.json` | `WHGame.dll` | RSDS | `fba415b5-d181-43e0-b373-df7afc14dc6c.bin` | 16,302,856 | `4FB00A660100F6C5E8D21051C7A09E232D646CDC1EE49C53AB020295FDE12330` |
| `rsds_35d34730-b7b0-45f2-a275-1777cd71ff76_1.json` | `Remnant2-Win64-Shipping.exe` | RSDS | `cc8a3289-b037-4a4d-a613-ff4c7b31e274.bin` | 10,581,120 | `0873678CA723A7E2C8238A3EFB82040EFE0713C25A39F99645DC106E5D49F270` |
| `rsds_38e88e5b-b72d-4a9e-8791-8ef8b5fc226c_1.json` | `ffxiv_dx11.exe` | RSDS | `93a8f7fa-0637-4e24-adaf-21353b756037.bin` | 4,386,816 | `3124BF7E64A1A7BF0642F73D78F0925FA2578517829B941CB42289319636D19E` |
| `rsds_3c339fcf-bd02-4900-9aca-357c3ba40971_1.json` | `Returnal-Engine-Win64-Shipping.dll` | RSDS | `30fa9ba0-d776-4473-8bc6-a149a9619af2.bin` | 2,196,848 | `5EA9DB09D993D915780FDE1ABD79F722803231917B1EE1439B2907BB9D7E5A17` |
| `rsds_59e4cb50-218b-41fa-bab5-fd6be08a52b3_1.json` | `UnityPlayer.dll` | RSDS | `a7b2a922-c2a7-4762-9db3-f05d26aa1c8a.bin` | 2,798,240 | `6AA3CC5295E022FCF9D9A7BDA818EF6A37765B9F5D545658EC2679806FB76B2D` |
| `rsds_5e907f04-bcbd-48dd-8b7d-04dcc889d10f_2.json` | `HogwartsLegacy.exe` | RSDS | `b8bbeea6-7cc1-42f3-af75-0e660d798240.bin` | 15,539,240 | `2C322662175A61C99C9C56A22C1196BAD6BBECB970CCAECBDA509DD5256AA136` |
| `rsds_5f61a3a1-f554-4d26-a2f3-78ff8a6f6923_3.json` | `ACMirage.exe` | RSDS | `1710e6a6-e018-4905-8411-79a9e23fc420.bin` | 20,169,968 | `F3CC38C9294ACA885276B90A236CB9BFDE296ED872BF95D609FABE3E15E8C62A` |
| `rsds_6ca524df-d340-4fd6-a916-6e0af0b1550e_1.json` | `mono-2.0-bdwgc.dll` | RSDS | `2f1a30e6-35d5-4b5e-bdd4-e3be119db54a.bin` | 1,194,688 | `9B9EF6268C46BDF51565D52904ABAE3E1464D35723AC4173D4225851859589A8` |
| `rsds_84db6758-d055-4532-873e-7a689d64b46f_1.json` | `TheCallistoProtocol-Win64-Shipping.exe` | RSDS | `b86e9f2b-53bc-4b7c-8e05-21865acbe7fb.bin` | 8,501,184 | `7181990945BF891741630720E49E11E3F292FE597073C2831286F244E801F502` |
| `rsds_85288180-9fd2-d35f-4349-c83eaad3cbb0_2.json` | `OblivionRemastered-Win64-Shipping.exe` | RSDS | `f4b06e35-cea6-4550-9944-257e515c2e12.bin` | 8,021,360 | `B73A473C16B93E1FEEA263F4DBDA005883120FEBF917BD161C9FB196BE7A31C5` |
| `rsds_897c60ac-6ccc-4d1e-93f7-fd952c3d31ed_1.json` | `MetroExodus.exe` | RSDS | `f98d558b-2c7b-4aca-beaf-3abfb08ec582.bin` | 4,330,568 | `6E7ADB757BA5809BD03D1763AF689D343C0ADDA7B5256BF45C352884B82307DE` |
| `rsds_a2c6e341-2954-4557-baaa-5969d736b5f2_1.json` | `Wonderlands.exe` | RSDS | `f48edb60-d041-4610-9661-d9264cd0c1b9.bin` | 10,035,896 | `CBA6A49E720B38D52FD213C131B08C644A3EF988C31E45B28A18BD5ABDD3E1A9` |
| `rsds_a995de62-74bf-49d8-a0b6-6d1d63ff41b0_1.json` | `ffxiv_dx11.exe` | RSDS | `ea6394aa-fa77-402c-bdf1-59dbc7bca52d.bin` | 4,631,424 | `B3E37B3B5573084CB202B120D3DEAC29234846A5B01B8A5EC55601CF7FDA6D31` |
| `rsds_b0385946-e0c4-4bac-bebc-afab8fa12f51_1.json` | `Borderlands3.exe` | RSDS | `c8d6f4cc-f373-413a-bde8-12f237121cde.bin` | 10,510,736 | `E1C72F641B819FDCF02A3540E7B5FE2E722AE18B7092D30FC5A3EB0491D24F53` |
| `rsds_cabd3fa6-4e04-4222-b764-108d6753e234_1.json` | `Returnal-Renderer-Win64-Shipping.dll` | RSDS | `f1d65d50-9413-4aae-b83e-5e71cc56241b.bin` | 1,358,552 | `1909FD15C2E5C4965E2016437445DA334D973CB757C692CDBD54AA455BED99B8` |
| `rsds_dfdefe2e-bdab-4481-b903-93626c80a2e7_5.json` | `Warframe.x64.exe` | RSDS | `7ea09e57-28fb-4d43-8797-9eda83721777.bin` | 5,858,264 | `233F132525F5AAEBDB1C2600586110227E0DBB77C00EA1A792F9C00F15314E36` |
| `rsds_e1a7d0d5-c6da-4948-b788-ecfdaa4a7aef_1.json` | `LittleNightmaresIII.exe` | RSDS | `ce1fc526-0925-417b-b47c-112d65940655.bin` | 8,516,856 | `69B58973702E417ACEB3C40D071E32D75C6169D47CF05F04F5C6000AAA9FF11C` |
| `rsds_e5511a07-7a41-4c6a-a0de-ae297103edd7_2.json` | `HITMAN3.exe` | RSDS | `ca71066f-3753-4252-ad28-c866f9f9e96b.bin` | 6,395,320 | `DC1FDF2F7F00E6B111187EE981BED3191171280C2BF7AA72089F097AA4F02EBD` |
| `rsds_e6709b9e-14fd-49ff-adac-3d19b3ebd946_1.json` | `Homeworld3.exe` | RSDS | `2978004a-3499-4a36-91b2-c4011d9c1a10.bin` | 10,243,304 | `A1C40F307D128F3D7AD8F37C200988305EEAEB81D5EB923F1C3FD70D911A2D75` |
| `rsds_ecbf7617-1a06-43e9-8f88-29d0e56a9cfe_1.json` | `ffxiv_dx11.exe` | RSDS | `9385fb2b-c245-43bb-a2ed-1e7572249655.bin` | 5,372,432 | `76F645A73B121DD45CB545C4AB71A01B1BCCAA8541EED4053693D3628B4E7FD6` |
| `rsds_efa210c4-5b63-4543-920a-de1d24548b52_10.json` | `SOTTR.exe` | RSDS | `5a32250a-a46c-48d4-b885-19402d92d119.bin` | 6,712,344 | `60261B1D95DF6D984093F351495CE487554541024462F81CAB229DF643EDAD80` |
| `rsds_f40641ba-724b-47ca-b935-ebc62a45ff40_3.json` | `ACMirage.exe` | RSDS | `1dc82a0c-6133-412b-8e72-bd63ef090186.bin` | 19,684,384 | `372B0725A0EA65419CAAC1FD81806A4227FB3599F5D121D9E6DB6D1E2CDE1F62` |

## Driver INF Highlights
- `kpe_apo_win.inf`: `DriverVer = 07/22/2026,9.1.10011.2963`, installs `kpe_apo.sys`, `APO_PROCS64.dll`, `ibtpgo64.dll`, `SKR\IbtWer.dll`, `SKR\trace-agent.exe`, all 32 `SKR\*.bin`, 30 `rsds_*.json`, and 2 `SHA512_File_*.json`. Registers `IntelTraceAgentService` (`NT AUTHORITY\System`) with `TraceDownloadUrl = "https://traces.optimize.intel.com/v1"` and ETW providers `{A23A8F10-F974-42B2-AA0E-6ADB6EB4FAC1}` (`kpe_apo.sys`) and `{B0ECF573-A0C3-4FE5-BB74-A3F7C327C54B}` (`trace-agent.exe`).
- `kpe_apo_ext.inf`: `DriverVer = 07/22/2026,9.1.10011.2963`, targets `PCI\VEN_8086&DEV_AD03` and `PCI\VEN_8086&DEV_B01D`.

See `manifest.json` for full machine-readable metadata including every PE section, full `VS_VERSIONINFO` string tables, BTF0 headers, parsed trace JSONs, and SHA-256 hashes of all 465 package files.
