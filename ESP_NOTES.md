# StandKnife 4.0 ESP — working notes

## Result
Internal manual-mapped overlay `skesp.dll` works on live game (PID 18344, 15.12.2026).
Draws 2D boxes + skeleton + team labels/colors for all Ct_Agent/Tr_Agent players, skips local player, hides when game not foreground.

## How it works
- `skicall/skesp` resolve UnityPlayer's built-in icall table dynamically (ASLR-safe):
  scan for `"UnityEngine.Camera::get_main"` string -> name-pointer array (3479 entries) -> function array at `nameArr-0x6CC0`.
  Stub format: `49 BA <desc> 49 BB <dispatcher> 41 FF E3`, 32 bytes in heap; callable with normal x64 ABI (MethodInfo* last arg can be 0).
- Used icalls: Camera::get_main, Component::get_transform, Transform::GetRoot/get_position_Injected/get_childCount/GetChild,
  Component::get_gameObject, Object::GetName, Camera::get_worldToCameraMatrix_Injected/get_projectionMatrix_Injected,
  Transform::get_localToWorldMatrix_Injected.
- All icalls are executed on the game's main thread via `SetWindowLongPtr(GWLP_WNDPROC)` subclass + `PostMessage(WM_APP+0x300/0x301)`.
- Player discovery: pure-memory scan of RW private heap for managed Transform wrappers (klass = Transform class, monitor==0)
  where native Transform block (`m_CachedPtr`) has vtable `0x67A46FB5BFA0` (per-run value read from camera transform),
  `+0x28 == wrapper`, `+0xA8 == nat`, `+0xB8 == nat-0x10`, `+0x90 (parent) == 0` -> root transforms.
  Root GameObjects named `Ct_Agent`/`Tr_Agent` = player agents (feet position, team CT/T).
  `Character_BipedMap` roots contain skeleton bones by child GameObject names:
  Hips,Spine,Spine1,Spine2,Neck,Head,LeftShoulder,LeftArm,LeftForeArm,LeftHand,RightShoulder,RightArm,RightForeArm,RightHand,LeftUpLeg,LeftLeg,LeftFoot,RightUpLeg,RightLeg,RightFoot.
  Pair Character_BipedMap to nearest agent within 2.5m for skeleton.
- Projection: row-vector matrices from _Injected (translation last row).
  c = p * worldToCamera; clip = c * projection; ndc = clip.xy / clip.w;
  sx=(ndc.x*0.5+0.5)*W; sy=(1-(ndc.y*0.5+0.5))*H; visible when clip.w>0 (camera looks -Z).
- Rendering: layered overlay window `SKESPOverlay` (WS_EX_LAYERED|TRANSPARENT|TOPMOST|TOOLWINDOW|NOACTIVATE),
  GDI into cached 32-bit DIB, alpha=255 on non-black pixels, `UpdateLayeredWindow(ULW_ALPHA)` at game client rect.
  Worker thread posts update messages every 16ms; swap via `g_sh.seq` seqlock.

## Files
- `esp/esp.cpp`, `esp/build_esp.bat` -> `skesp.dll` (current improved build: distance labels, auto-hide on unfocus, F8 rescan).
- `icall/icall.cpp` -> probe/root dump tool `skicall.dll` (logs `%TEMP%\skicall.log`, tree `%TEMP%\skicall_tree.txt`).
- `manualmapper/manualmapper.exe` -> `manualmapper.exe <dll> standknife.exe`.

## Safety notes (crash causes found)
- Do NOT call `Scene::GetRootGameObjectsInternal(handle, 0)` — it takes a `List<GameObject>` object and crashed game when null.
- Do NOT call `Camera::WorldToScreenPoint_Injected` with 4 args — signature has extra eye param/out; crashed game. Use matrices.
- Do NOT call `Transform::GetRoot` on all scanned Transform candidates — crash on stale/non-root wrappers. Root detection must be pure memory (`nat+0x90 == 0` parent null).
- `GameObject::get_transform` on false-positive scanned GameObjects crashed game; avoid scanning GameObjects without full object validation.
