@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
cd /d C:\github\LeeyesUnicodehack\laa_patch\src
rc /nologo /fo laa_tool.res laa_tool.rc
echo RC_EXIT=%ERRORLEVEL%
