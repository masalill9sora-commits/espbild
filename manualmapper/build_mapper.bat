@echo off

:: ================================================================================
:: Community links:
:: - @imguisource_bot
:: - @ImGui_Source_FIXNEY (ImGui Source)
:: - @il2cpp_src (shit src 🧨)
:: ================================================================================

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0manualmapper"
cl /nologo /O2 /MT /EHsc /Fe:..\manualmapper.exe main.cpp user32.lib
