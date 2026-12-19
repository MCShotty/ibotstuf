@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set B=C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\core0_bench
cl /nologo /O2 /D_CRT_SECURE_NO_WARNINGS "%B%\shuffle_period_check.c" "%B%\bench_kernels.obj" /Fe:"%B%\shuffle_period_check.exe" /Fo:"%B%\shuffle_period_check.obj"
if errorlevel 1 exit /b 1
"%B%\shuffle_period_check.exe" "C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\zlib_inst\out_normal\decisions.csv"
