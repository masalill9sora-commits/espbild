# StandKnife 4.0 (F2, PC) — ESP / ImGui / Manual Mapper source

## Структура
- `esp/esp.cpp` — основной internal-ESP: ImGui overlay через DX11 Present hook, ImGui-меню на Insert,
  sкелеты/боксы/имена/трейсеры, чтение позиций через UnityPlayer icall-стабы, сканирование heap для
  `Transform`/`Ct_Agent`/`Tr_Agent`/`Character_BipedMap`, авто-рескан, WndProc-хук + перехват, seqlock.
- `esp/imgui/` — Dear ImGui v1.88 (core + DX11 backend).
- `esp/build_esp.bat` — сборка `skesp.dll` (MSVC x64, /MT).
- `manualmapper/main.cpp` — ручной маппер DLL в процесс игры (без LoadLibrary, обход ByteGuard после
  загрузки игры; выбор процесса с видимым окном).
- `manualmapper/build_mapper.bat` — сборка `manualmapper.exe`.
- `icall/icall.cpp` — probe/исследовательский DLL: резолв icall-таблицы, дамп Camera/сцены/корневых
  Transform'ов (`skicall.dll`, лог `%TEMP%\skicall.log`).
- `dumper/probe.cpp` — ранний probe DLL для исследования памяти.
- `ESP_NOTES.md` — технические заметки (icall-цепочка, layout'ы, найденные краши/ловушки).
- `release_README_RU.txt` — инструкция для конечного пользователя.

## Сборка
Нужны Visual Studio 2022 (MSVC x64) и Windows SDK. В `.bat` при необходимости поправить путь к `vcvars64.bat`.
- `esp\build_esp.bat` → `skesp.dll`
- `manualmapper\build_mapper.bat` → `manualmapper.exe`
- `icall\build_icall.bat` → `skicall.dll`

## Использование
1. Запустить StandKnife 4.0 (F2, PC), дождаться лобби/матча.
2. `manualmapper.exe skesp.dll standknife.exe` (или `inject.bat` из собранного релиза).
3. ESP включится сам; `Insert` — ImGui-меню (Skeleton / Show Name / Tracers / Width), `F8` — рескан.
4. Лог: `%TEMP%\skesp.log`.

## Ключевые технические моменты
- Резолв icall: поиск строки `UnityEngine.Camera::get_main` в памяти UnityPlayer → массив имён (3479) →
  массив функций (`nameArr - 0x6CC0`) → стабы 32 байта (`49 BA <desc> 49 BB <dispatcher> 41 FF E3`).
  Вызов стабов по обычному x64 ABI с main-thread (MethodInfo* = 0).
- `Camera.main`, `Component::get_transform`, `Transform::GetRoot/get_position_Injected/get_childCount/GetChild`,
  `GameObject::get_activeInHierarchy`, `Object::GetName`, матрицы камеры (`worldToCameraMatrix`,
  `projectionMatrix`).
- Игроки: root `Transform`-ы ищутся сканом RW heap по klas Transform + vtable + обратной ссылке;
  `Ct_Agent`/`Tr_Agent` — агенты, `Character_BipedMap` — модели с костями (по именам дочерних
  GameObject'ов: Hips, Spine, Head, LeftArm, ...).
- Мёртвые скрываются по `get_activeInHierarchy == 0` у корня агента; без скелета бокс рисуется, скелет — нет.
- Проекция: row-vector умножение `p * worldToCamera`, затем `* projection`; visible если `w > 0`.
- Present hook: патч vtable[8] `IDXGISwapChain` (через dummy device/swapchain); ImGui рисуется на render
  потоке, обновление позиций — на main потоке через WndProc subclass + PostMessage (с перехватом WndProc,
  если игра его сбрасывает).
