StandKnife 4.0 (F2, PC) — internal ESP (skesp.dll) + manual mapper

Состав:
  manualmapper.exe  — ручной маппер DLL в процесс игры (обход ByteGuard после загрузки игры)
  skesp.dll         — ESP (ImGui overlay через DX11 Present hook)
  inject.bat        — запуск: manualmapper.exe skesp.dll standknife.exe

Как использовать:
  1. Запустить StandKnife 4.0 (F2, PC), дождаться загрузки и зайти в лобби/матч.
  2. Запустить inject.bat (или: manualmapper.exe skesp.dll standknife.exe).
     В консоли должно появиться "pid = ...", "mapped at ...".
  3. ESP включится автоматически. Клавиша Insert — открыть/закрыть меню ImGui:
       Skeleton       — рисовать скелет
       Show Name      — подпись (команда + дистанция)
       Tracers        — линии от низа экрана
       Width          — ширина бокса
  4. F8 — принудительный рескан игроков.
  5. Лог: %TEMP%\skesp.log

Примечания:
  - DLL привязана к текущему билду StandKnife 4.0 (F2, PC): адреса ищутся динамически
    (таблица icall UnityPlayer + сканирование heap), ASLR не важен.
  - После перезапуска игры нужно заинжектить заново.
  - Не инжектить повторно в тот же процесс без перезапуска игры (старый Present hook/оверлей
    может остаться).
  - Запускать от того же пользователя/уровня прав, что и игра.
