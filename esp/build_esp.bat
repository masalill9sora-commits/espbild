@echo off

:: ================================================================================
:: Проверенные сурсы в боте @imguisource_bot
:: Официальный канал: t.me/ImGui_Source_FIXNEY (ImGui Source)
:: Второй канал: t.me/il2cpp_src (shit src 🧨)
:: ================================================================================

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
cl /nologo /O2 /MT /EHsc /LD /Iimgui /Fe:..\skesp.dll esp.cpp imgui\imgui.cpp imgui\imgui_draw.cpp imgui\imgui_tables.cpp imgui\imgui_widgets.cpp imgui\imgui_impl_dx11.cpp user32.lib gdi32.lib d3d11.lib dxgi.lib d3dcompiler.lib
