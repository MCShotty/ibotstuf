@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set Z=C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\zlib_inst
set O1=%Z%\out_normal
set O2=%Z%\out_allow128
if not exist "%O1%" mkdir "%O1%"
if not exist "%O2%" mkdir "%O2%"

set SRCS="%Z%\adler32.c" "%Z%\compress.c" "%Z%\crc32.c" "%Z%\deflate.c" "%Z%\infback.c" "%Z%\inffast.c" "%Z%\inflate.c" "%Z%\inftrees.c" "%Z%\trees.c" "%Z%\uncompr.c" "%Z%\zutil.c" "%Z%\zlib_verify_and_dump.c"

cl /nologo /O2 /DIBOT_INSTRUMENT /D_CRT_SECURE_NO_WARNINGS /I"%Z%" %SRCS% /Fe:"%Z%\zlib_inst_normal.exe" /Fo:"%O1%\\"
if errorlevel 1 exit /b 1
"%Z%\zlib_inst_normal.exe" "%Z%\inputs" "%O1%"
if errorlevel 1 exit /b 1

cl /nologo /O2 /DIBOT_ALWAYS_ALLOW_128 /D_CRT_SECURE_NO_WARNINGS /I"%Z%" %SRCS% /Fe:"%Z%\zlib_inst_allow128.exe" /Fo:"%O2%\\"
if errorlevel 1 exit /b 1
"%Z%\zlib_inst_allow128.exe" "%Z%\inputs" "%O2%"
if errorlevel 1 exit /b 1
echo DONE_ZLIB_INST
