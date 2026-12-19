@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /O2 /W3 /Fe:"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\probe_topology.exe" "C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\probe_topology.c" /Fo:"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\probe_topology.obj"
if errorlevel 1 exit /b 1
"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\probe_topology.exe" > "C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\system_topology.json"
if errorlevel 1 exit /b 1
type "C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\system_topology.json"
