# Vellum v4.1 (Roblox/Luau)

- New layer: `insertOpaqueGuards` in lib/layers.js — bounded-checksum guards
  (`if (i%N+i)*-1 < 0 then ... end`), always-true, no error/abort path.
- Presets: 7 levels — weak | normal | strong | extreme | roblox | roblox-max | bigfile.
  Each has `guards` + `numberSplit` + `decoys` tuned per level; `bigfile` keeps
  zero junk ops so a 1 MB script stays ~1 MB.
- CLI: `--level` now accepts all 7 presets (help text updated).
- Web UI: 7 level cards; client-side 7.5 MB guard + safe JSON error handling
  (fixes "Unexpected end of JSON input").
- api/info.js: JSON error handler restored (500 on internal error).
- test/vercel.js: level list assertion now follows lib/presets LEVELS.

## Verified
- build: 4 fixtures x 7 presets = 28/28 OK.
- Luau output parity: 14/14 exact (advanced.lua, complex.lua).
- test/luau.js and test/vercel.js pass.
- basic.lua / core.lua use goto (Lua 5.4 only) -> VM skipped by design, runs on Luau skipped.
