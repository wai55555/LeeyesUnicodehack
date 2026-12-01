@echo off
setlocal enabledelayedexpansion
rem Locate vcvars32.bat via vswhere (falling back to the default BuildTools path).
rem 遅延展開を使う: "Program Files (x86)" の括弧が if (...) ブロックを壊すため。
set "PF86=%ProgramFiles(x86)%"
set "VSWHERE=!PF86!\Microsoft Visual Studio\Installer\vswhere.exe"
set "VCVARS="
if exist "!VSWHERE!" (
  for /f "usebackq tokens=*" %%I in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    if exist "%%~I\VC\Auxiliary\Build\vcvars32.bat" set "VCVARS=%%~I\VC\Auxiliary\Build\vcvars32.bat"
  )
)
if not defined VCVARS set "VCVARS=!PF86!\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
if not exist "!VCVARS!" (
  echo [error] vcvars32.bat not found. Install the Visual Studio C++ build tools.
  exit /b 1
)
call "!VCVARS!" >nul
if errorlevel 1 (
  echo [error] vcvars32.bat failed: !VCVARS!
  exit /b 1
)
cd /d "%~dp0"
if exist laa_tool.res del /q laa_tool.res
rc /nologo /fo laa_tool.res laa_tool.rc
if errorlevel 1 (
  echo [error] resource compile failed.
  exit /b 1
)
cl /nologo /W3 /O2 /MT /GS /utf-8 /D_UNICODE /DUNICODE /DWIN32 /D_WINDOWS laa_tool.c laa_tool.res /link /SUBSYSTEM:WINDOWS /MACHINE:X86 /OUT:LeeyesLAA.exe user32.lib shell32.lib bcrypt.lib gdi32.lib
if errorlevel 1 (
  echo [error] compile/link failed.
  exit /b 1
)
echo [ok] built: %~dp0LeeyesLAA.exe
exit /b 0
