@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set B=C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\core0_bench
ml64 /nologo /c /Fo "%B%\bench_kernels.obj" "%B%\bench_kernels.asm"
if errorlevel 1 exit /b 1
dumpbin /disasm "%B%\bench_kernels.obj" > "%B%\bench_kernels_disasm.txt"
if errorlevel 1 exit /b 1
cl /nologo /O2 /W3 "%B%\bench_core0.c" "%B%\bench_kernels.obj" /Fe:"%B%\bench_core0.exe" /Fo:"%B%\bench_core0.obj"
if errorlevel 1 exit /b 1
echo BUILD_OK
