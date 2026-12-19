@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set R=C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench
cl /nologo /O2 /D_CRT_SECURE_NO_WARNINGS "%R%\native_real_intel_zlib.c" /Fe:"%R%\native_real_intel_zlib.exe" /Fo:"%R%\native_real_intel_zlib.obj" /link /BASE:0x180000000 /DYNAMICBASE:NO
if errorlevel 1 exit /b 1
"%R%\native_real_intel_zlib.exe" "%R%\deps\deb_zlib\zlib1.dll" "%R%\regenerated_evidence\zlib_intel_11910_linked.bin" "%R%\regenerated_evidence\zlib_intel_11911_linked.bin" "%R%\zlib_inst\inputs" "%R%\core0_real_intel_zlib.csv"
