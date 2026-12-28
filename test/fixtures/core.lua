-- test fixture: covers most syntax the pipeline must survive
local M = {}

local names = {"alpha", "beta", "gamma"}
local acc = 0

local function add(a, b)
  local s = a + b
  acc = acc + s
  return s
end

for i = 1, #names do
  local label = "item:" .. names[i] .. "|" .. tostring(i)
  acc = acc + add(i, i * 2)
  io.write(label, "\n")
end

local t = { x = 1, y = 2, ["z key"] = 3, [10] = 4 }
local meta = { __index = function(_, k) return "missing:" .. tostring(k) end }
setmetatable(t, meta)

local mt = { __add = function(a, b) return setmetatable({ v = a.v + b.v }, getmetatable(a)) end }
local v1 = setmetatable({ v = 5 }, mt)
local v2 = setmetatable({ v = 7 }, mt)
local v3 = v1 + v2

local function varargs(...)
  local n = select("#", ...)
  local sum = 0
  for i = 1, n do sum = sum + (select(i, ...) or 0) end
  return n, sum
end

local cn, cs = varargs(1, 2, 3, 4, 5)

local ok, err = pcall(function() error({ code = 42 }) end)

local esc = "tab\thered\nquote\"backslash\\nul\0end"
local uni = "Tiếng Việt có dấu ✓ 日本語"
local long = [[long
string with ]] .. "concat"

local counter = 0
local function mk()
  counter = counter + 1
  return function() counter = counter + 10; return counter end
end
local f1, f2 = mk(), mk()
f1(); f2()

local keys = {}
for k in pairs({ a = 1, b = 2, c = 3 }) do keys[#keys + 1] = k end
table.sort(keys)

local s = string.format("%s=%d/%0.2f", "pi", 3, math.pi)
local rep = string.rep("ab", 3):upper()
local gsubbed = ("hello world"):gsub("o", "0")

print("acc=" .. acc)
print("v3=" .. tostring(v3.v))
print("varargs=" .. cn .. "," .. cs)
print("pcall=" .. tostring(ok) .. "," .. tostring(type(err) == "table" and err.code or err))
print("esc=" .. #esc .. "," .. (esc:find("\0", 1, true) and "nul" or "nonul"))
print("uni=" .. uni)
print("long=" .. #long)
print("closure=" .. counter)
print("keys=" .. table.concat(keys, ","))
print("fmt=" .. s)
print("rep=" .. rep)
print("gsub=" .. gsubbed)
print("tmeta=" .. t.nope)
print("nameof=" .. type(M))

local n = 0
while true do
  n = n + 1
  if n >= 3 then break end
end
print("while=" .. n)

print("DONE")
