@echo off

:: ================================================================================
:: Bot: @imguisource_bot | TG: @ImGui_Source_FIXNEY & @il2cpp_src
:: ================================================================================

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0dumper"
cl /nologo /O2 /MT /EHsc /LD /Fe:..\skprobe.dll probe.cpp
