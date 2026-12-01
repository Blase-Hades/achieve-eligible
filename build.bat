@echo off
setlocal
rem Build achieve_eligible.dll for WRSR 1.2.0.9 / TesmioLoader API 4 (MSVC /MT).

set VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat
set PF86=%ProgramFiles(x86)%
if not defined PF86 set PF86=C:\Program Files (x86)
set VSWHERE=%PF86%\Microsoft Visual Studio\Installer\vswhere.exe
if not exist "%VCVARS%" if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        set VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat
    )
)
if not exist "%VCVARS%" (
    echo [build] vcvars64.bat not found.
    exit /b 1
)
call "%VCVARS%" >nul
if errorlevel 1 (
    echo [build] vcvars64 failed
    exit /b 1
)

cd /d "%~dp0"

echo [build] achieve_eligible.dll
cl /nologo /O2 /MT /W3 /EHsc /LD /I include "/DTSM_RELEASE_VERSION=0.4.6" ^
   /Fo"achieve_eligible.obj" /Fe"achieve_eligible.dll" ^
   achieve_eligible.cpp /link kernel32.lib
if errorlevel 1 (
    echo [build] FAILED
    exit /b 1
)

if exist achieve_eligible.obj del achieve_eligible.obj
if exist achieve_eligible.exp del achieve_eligible.exp
if exist achieve_eligible.lib del achieve_eligible.lib

echo [build] done: %cd%\achieve_eligible.dll
exit /b 0
