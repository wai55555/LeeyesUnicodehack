@echo off
setlocal
rem Locate vcvars32.bat via vswhere, then fall back to the default BuildTools path.
rem No delayed expansion and no if(...) blocks: the value of ProgramFiles(x86)
rem contains parentheses, and installation paths may contain '!'.
set "PF86=%ProgramFiles(x86)%"
set "VSWHERE=%PF86%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VCVARS="
set "VSPATH="
if not exist "%VSWHERE%" goto :default
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\leeyes_vs_path.txt" 2>nul
if errorlevel 1 goto :default
set /p VSPATH=<"%TEMP%\leeyes_vs_path.txt"
del /q "%TEMP%\leeyes_vs_path.txt" >nul 2>&1
if not defined VSPATH goto :default
if not exist "%VSPATH%\VC\Auxiliary\Build\vcvars32.bat" goto :default
set "VCVARS=%VSPATH%\VC\Auxiliary\Build\vcvars32.bat"
goto :havevc

:default
set "VCVARS=%PF86%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
:havevc
if not exist "%VCVARS%" echo [error] vcvars32.bat not found. Install the Visual Studio C++ build tools. & exit /b 1
call "%VCVARS%" >nul
if errorlevel 1 echo [error] vcvars32.bat failed: %VCVARS% & exit /b 1
cd /d "%~dp0"
if exist laa_tool.res del /q laa_tool.res
rc /nologo /fo laa_tool.res laa_tool.rc
if errorlevel 1 echo [error] resource compile failed. & exit /b 1
cl /nologo /W3 /O2 /MT /GS /utf-8 /D_UNICODE /DUNICODE /DWIN32 /D_WINDOWS laa_tool.c laa_tool.res /link /SUBSYSTEM:WINDOWS /MACHINE:X86 /OUT:LeeyesLAA.exe user32.lib shell32.lib bcrypt.lib gdi32.lib
if errorlevel 1 echo [error] compile/link failed. & exit /b 1
echo [ok] built: %~dp0LeeyesLAA.exe
exit /b 0
