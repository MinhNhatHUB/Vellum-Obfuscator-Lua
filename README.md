# Vellum Obfuscator v3.0

Công cụ bảo vệ script **Lua / Luau (Roblox)** thế hệ mới: biên dịch trực tiếp thành **Custom Register VM bytecode** (không dùng `loadstring`/`load`, không tái tạo chuỗi mã nguồn gốc trong bộ nhớ), đa hình theo từng lần build, keyed MAC 2 làn gắn thẳng vào key giải mã, anti-tamper im lặng theo hành vi runtime, và parser `luaparse` nâng cấp đầy đủ cú pháp **Lua 5.4 + Luau**.

Không cần cài thư viện ngoài — chỉ cần Node.js 16+.

---

## 1. Các nâng cấp chính ở v3.0

| Hạng mục | v3.0 |
| --- | --- |
| **Lớp bảo vệ logic (VM)** | Chế độ `strong` biên dịch AST thẳng sang **Register VM bytecode** tùy chỉnh — **không dùng `loadstring`/`load`**, chạy trực tiếp trong Roblox `Script` / `LocalScript` / `ModuleScript`. |
| **Anti-tamper & luồng check** | Probe hành vi runtime (`string.byte`, `string.sub`, `table.concat`, `math.floor`) và keyed MAC cộng thẳng vào `delta` giải mã opcode/key (lệch → sai dữ liệu âm thầm, không còn nhánh `error("", 0)` rời rạc). |
| **Hằng số & thuật toán** | Ngẫu nhiên hóa theo từng build: bảng chữ cái 64 ký tự, prime modulus (`STREAM_MOD_POOL`), `mul`/`add`/`salt`, chế độ keystream, thứ tự field tuple, thứ tự tham số decoder, và chunkname. |
| **Đa hình (Polymorphism)** | Xáo trộn opcode ID, thứ tự trường lệnh `[op, a, b, c]`, tag hằng số, layout prototype metadata, phép biến đổi bias/PC-rolling, chế độ dispatch (`bst` / `ifchain`), và chèn `NOP` nhiễu. |
| **Toàn vẹn dữ liệu** | **Keyed MAC 2 làn** (prime modulus & multiplier riêng biệt + `macSecret`) gắn với seed/key từng block và từng prototype. |
| **Tương thích runtime** | Tách rõ đường chạy **Luau/Roblox** (`_ENV`, `bit32`, `buffer` fast path, generalized iteration) và **Lua 5.1/LuaJIT/5.4**. |
| **Fix `luaparse` chuẩn** | Hỗ trợ **Lua 5.4** (`<const>`, `<close>`) và **Luau** (`type`/`export type`, annotation, generics `<T>`, `::` cast, `+=`/`-=`/`*=`/`/=`/`//=`/`%=`/`^=`/`..=`, `continue`, `if..then..else` expr, `` `interp {expr}` ``, `0b...`, `1_000_000`, `@native`). |
| **Bảo vệ dữ liệu nhạy cảm** | CLI/API tự động cảnh báo nếu phát hiện API key, webhook Discord hoặc password hardcode phía client — khuyến nghị chuyển xác thực/quyền lên server. |

## 2. Ba mức bảo vệ

| Mức | Tên | Lớp được bật |
| --- | --- | --- |
| `weak` | Yếu | đổi tên biến + mã hoá chuỗi + container v3 1 khối (keyed MAC, cipher/field ngẫu nhiên) |
| `normal` | Bình thường | + chuỗi chia nhiều bảng, container nhiều khối xáo trộn, keyed MAC từng khối, opaque guard |
| `strong` | Mạnh mẽ (VM) | **Custom Register VM** (không `loadstring`/`load`), opcode xáo trộn, hằng số mã hóa, keyed MAC từng prototype + silent anti-tamper |

## 3. Dùng CLI

```bash
node main.js script.lua                       # mặc định: strong (VM), ra script.protected.lua
node main.js script.luau out.luau --target luau --stats
node main.js script.lua out.lua --level normal --vm
node main.js script.lua out.lua --level strong --no-vm
node main.js script.lua out.lua --level strong --seed mybuild --manifest
```

Tuỳ chọn:

```
-o, --out <file>        tệp ra (mặc định <input>.protected.lua)
    --level <name>      weak | normal | strong            (mặc định strong)
    --vm                ép dùng Custom Register VM (không loadstring/load)
    --no-vm             tắt VM, dùng container v3 đa hình
    --seed <string>     build tái lập được (cùng seed + cùng input = cùng output)
    --on-tamper <mode>  abort | silent | poison           (mặc định abort)
    --diag              bản dev: lỗi có mã VE3-<MỨC>-CHK / -LOAD / -HOOK
    --no-cff            tắt CFG flattening (khi fallback sang container)
    --manifest          ghi thêm <out>.build.json
    --stats             in báo cáo các lớp
    --target <name>     gợi ý cú pháp: lua51..lua55 | luau | luajit | fivem | glua
    --watermark <text>  giữ để tương thích, bị bỏ qua
```

Phản ứng khi bị can thiệp:

- `abort` (mặc định): script dừng ngay, không in gì thêm.
- `silent`: script im lặng, không chạy gì.
- `poison`: script trả về dữ liệu rỗng thay vì chạy đúng.

## 3. Web UI

```bash
npm run web            # hoặc: node server.js --port 8080
```

Mở `http://127.0.0.1:8080`. Kéo thả tệp `.lua` / `.luau` (hoặc dán code), chọn một trong
ba mức **Yếu / Bình thường / Mạnh mẽ**, bấm **Bảo vệ script** → tải về `.protected.lua`.
Phần "Tùy chọn nâng cao" có seed, chế độ phản ứng và chẩn đoán.

Trang web chạy hoàn toàn cục bộ: script không được gửi đi đâu khác.

API (nếu muốn gọi từ tool khác):

```
POST /api/protect   { code, level, seed?, onTamper?, diag?, filename? }
                    -> { code, filename, stats, ms, manifest }
GET  /api/info      -> phiên bản + danh sách mức
```

Giới hạn payload: 8 MB (đổi bằng `node server.js --max-body 12`). Mỗi lần bảo vệ chạy
trong worker thread có trần bộ nhớ (`--max-mem 1024`, MB) và trần thời gian (`--timeout 300`,
giây); quá ngưỡng thì API trả JSON lỗi rõ ràng (413 / 507 / 504) chứ không làm chết server.
Mọi phản hồi của `/api/*` luôn là JSON — kể cả khi lỗi.

Nếu trên trang web hiện lỗi kết nối: kiểm tra cửa sổ đang chạy `npm run web` còn mở không,
rồi tải lại trang. Tệp vượt 8 MB sẽ được báo ngay trước khi gửi lên server.

## 4. Triển khai lên Vercel

```bash
npm i -g vercel     # nếu chưa có CLI
vercel               # deploy preview
vercel --prod         # deploy production
```

Không cần cấu hình gì thêm: `public/` được Vercel phục vụ làm trang tĩnh, `api/info.js`
và `api/protect.js` trở thành 2 Vercel Function chạy `GET /api/info` và `POST /api/protect`
(cùng định dạng JSON với `server.js`, nên `public/index.html` chạy y hệt trên cả hai).
`vercel.json` đã cấu hình `framework: null`, `outputDirectory: "public"`, thời lượng tối đa
60 giây và loại trừ `test/`, `public/` khỏi bundle Function (không gán cứng `memory` để
tương thích cả gói Hobby lẫn Fluid compute của Vercel).

Khác với `node server.js` chạy cục bộ, nền tảng Vercel tự giới hạn cả phần gửi lên lẫn
phần trả về của một Function (không streaming) ở mức **4.5 MB**, trước khi code của tool
chạy — giới hạn này không thể nâng lên bằng cấu hình thường (Hobby/Pro không streaming).
Vì mức `strong` (flatten CFG + chuỗi theo từng hàm) có thể khiến bản ra lớn gấp tới
~4.75–7.65 lần bản vào tuỳ nội dung (xem `lib/vercel-limits.js`), bản triển khai
trên Vercel giới hạn **mỗi script tối đa 800 KB** và kiểm tra lại kích thước JSON phản hồi
ở ngưỡng 4 MiB. Giao diện web tự đọc giới hạn này qua `/api/info` nên luôn hiển thị
đúng số. Nếu cần xử lý script lớn hơn 800 KB, chạy `node server.js` ở máy cá nhân thay vì bản Vercel.

`api/protect.js` gọi thẳng pipeline (`obfuscate()`), không chạy qua worker thread như
`server.js` cục bộ — bản worker ban đầu dựng lỗi liên tục trên Vercel thật (có thể do môi
trường Lambda nạp `lib/protect-worker.js` khác với kết quả trace cục bộ), nên bỏ hẳn worker
để loại rủi ro đó. Ngoài ra, `api/protect.js` cũng bọc truy cập `req.body` trong `try/catch`
và có fallback đọc stream thô, giúp xử lý JSON lỗi hoặc môi trường Node thuần đều trả JSON gọn.
Nếu `/api/protect` báo lỗi, xem log Function trên Vercel dashboard: lỗi thật (message của
exception) được trả về client trong trường `error`.

## 5. Kiểm thử

```bash
npm test                     # parity + đa hình + chống can thiệp + manifest
node test/stress.js 10       # 10 seed mỗi fixture × mỗi mức
node test/server.js          # API của web server (không cần Lua runtime)
node test/vercel.js          # Vercel Functions + vercel.json (không cần Lua runtime)
node test/edge.js            # edge-case Lua (paren truncation, EOL, setfenv, 200-local, _ENV)
```

Bộ test cần một runtime Lua thật, tìm theo thứ tự: `$LUA`, `lua5.4`, `lua5.3`, `lua5.2`,
`lua5.1`, `lua`, `luajit`. Nếu chưa có:

```bash
LUA=/duong/dan/toi/lua node test/run.js
```

Test đối chiếu: script gốc và bản đã bảo vệ phải in ra **giống hệt nhau**; đổi seed phải
ra bản khác; sửa 1 byte trong bản đã bảo vệ thì không được chạy ra kết quả gốc.

## 6. Kiến trúc

```
lib/presets.js    ba mức và tham số từng lớp
lib/rng.js        RNG tất định theo seed (đa hình mỗi build)
lib/transform.js  đổi tên theo scope, tách chuỗi, opaque guard, flatten CFG
lib/codegen.js    AST -> Lua (in dấu ngoặc đầy đủ để không đổi thứ tự tính toán)
lib/codec.js      mã hoá khối + kiểm tra toàn vẹn
lib/emit.js       sinh runtime Lua cho container và bảng chuỗi
lib/build.js      ghép pipeline + manifest
lib/protect-worker.js  chạy pipeline trong worker thread (giới hạn RAM/thời gian cho server.js cục bộ)
lib/vercel-limits.js  giới hạn kích thước riêng cho bản triển khai Vercel (vì sao khác server.js)
main.js           CLI
server.js         web UI cục bộ (node server.js)
api/info.js       Vercel Function cho GET /api/info
api/protect.js    Vercel Function cho POST /api/protect (gọi trực tiếp obfuscate(), không worker)
vercel.json       cấu hình static outputDirectory + maxDuration Function + excludeFiles
```

Mỗi lần build, các yếu tố sau đều sinh lại từ seed: bảng chữ cái, hệ số trộn, tên biến,
kích thước khối, thứ tự khối, thứ tự nhánh dispatch và dạng so sánh trạng thái. Cùng một
input, hai seed khác nhau ⇒ cấu trúc output khác nhau, không dùng lại được một parser.

## 7. Giới hạn cần biết

- Đây là obfuscator ở tầng source, **không phải VM bytecode**: nó không sinh máy ảo riêng.
- Không che được thứ nằm ngoài script: lời gọi hàm hệ thống, dữ liệu gửi lên server,
  URL, key nằm trong logic — ai hook ở tầng C/engine vẫn thấy.
- Script dùng `goto`/label sẽ tự tắt đổi tên và CFG flattening (hai pass này sẽ phá scope
  của label); công cụ ghi cảnh báo trong `--stats`.
- Cú pháp riêng của Luau (type annotation, `continue`…) không parse được bằng parser Lua
  thuần: khi đó công cụ chỉ bọc container, phần thân giữ nguyên.
- Không có lớp chống dump bộ nhớ kiểu VM: sau khi container giải mã, payload vẫn phải
  được `load()` để chạy.
- Bản triển khai Vercel giới hạn mỗi script 800 KB (nền tảng tự giới hạn phản hồi ở
  4.5 MB, không phải giới hạn do tool đặt ra) — xem mục 4 và `lib/vercel-limits.js`.
  Script lớn hơn vẫn chạy được bằng `node server.js` cục bộ hoặc CLI, không giới hạn này.
