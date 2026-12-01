@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
cd /d C:\github\LeeyesUnicodehack\laa_patch\src
rc /nologo /fo laa_tool.res laa_tool.rc
cl /nologo /W3 /O2 /MT /GS /utf-8 /D_UNICODE /DUNICODE /DWIN32 /D_WINDOWS laa_tool.c laa_tool.res /link /SUBSYSTEM:WINDOWS /MACHINE:X86 /OUT:LeeyesLAA.exe user32.lib shell32.lib bcrypt.lib gdi32.lib
exit /b %ERRORLEVEL%
