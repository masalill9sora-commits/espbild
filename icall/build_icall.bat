@echo off

:: ================================================================================
:: Скачано через бота @imguisource_bot
:: Каналы проекта:
:: -> ImGui Source: t.me/ImGui_Source_FIXNEY
:: -> shit src 🧨: t.me/il2cpp_src
:: ================================================================================

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
cl /nologo /O2 /MT /EHsc /LD /Fe:..\skicall.dll icall.cpp user32.lib
