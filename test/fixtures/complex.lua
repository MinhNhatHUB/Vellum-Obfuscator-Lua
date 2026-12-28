local Object = {}
Object.__index = Object

function Object.new(name, ...)
  local self = setmetatable({}, Object)
  self.name = name
  self.extra = {...}
  self.n = select("#", ...)
  return self
end

function Object:describe(prefix)
  local parts = {}
  for i = 1, self.n do parts[#parts + 1] = tostring(self.extra[i]) end
  return (prefix or "obj") .. ":" .. self.name .. "[" .. table.concat(parts, ",") .. "]"
end

local function fib(n)
  if n < 2 then return n end
  return fib(n - 1) + fib(n - 2)
end

local function iter(max)
  local i = 0
  return function()
    i = i + 1
    if i <= max then return i, i * i end
  end
end

local sum, count = 0, 0
for i, sq in iter(5) do
  sum = sum + sq
  count = count + 1
end
print("iter=" .. sum .. "/" .. count)

local grid = {}
for r = 1, 4 do
  grid[r] = {}
  for c = 1, 4 do
    if (r + c) % 3 == 0 then
      grid[r][c] = r * c
    elseif r == c then
      grid[r][c] = -r
    else
      grid[r][c] = 0
    end
  end
end

local gsum = 0
for r = 1, #grid do
  for c = 1, #grid[r] do
    gsum = gsum + grid[r][c]
  end
end
print("grid=" .. gsum)

local i = 0
repeat
  i = i + 1
  local doubled = i * 2
  if doubled > 6 then break end
until false
print("repeat=" .. i)

local a, b, c = 1, 2
a, b = b, a
print("swap=" .. a .. b .. tostring(c))

local hex, float, neg = 0xFF, 1.5e3, -2.75
print("nums=" .. hex .. "," .. float .. "," .. neg)

local esc = "a\65b\\c\"d\te\nf"
print("esc=" .. #esc)
local longb = [==[x]]y]==]
print("long=" .. longb)

local obj = Object.new("zed", 1, "two", 3.5)
print(obj:describe("P"))

local t = {1, 2, 3, nil, 5, key = "v", [true] = "t"}
print("tlen=" .. #t .. "," .. tostring(t.key) .. "," .. tostring(t[true]))

local mt = setmetatable({}, {
  __call = function(self, x) return "called:" .. tostring(x) end,
  __tostring = function() return "MT" end,
  __eq = function() return true end,
  __concat = function(x, y) return tostring(x) .. "|" .. tostring(y) end,
})
print("call=" .. mt(7))
print("tostr=" .. tostring(mt))
print("concat=" .. (mt .. "z"))

print("fib=" .. fib(12))

local ok, e = pcall(function() local x = nil; return x.field end)
print("pcall=" .. tostring(ok))

local co = coroutine.create(function(x)
  local y = coroutine.yield(x + 1)
  return y * 2
end)
local _, r1 = coroutine.resume(co, 10)
local _, r2 = coroutine.resume(co, 5)
print("coro=" .. tostring(r1) .. "," .. tostring(r2))

local words = {"b", "a", "c"}
table.sort(words, function(x, y) return x < y end)
print("sorted=" .. table.concat(words))

local big = 0
for k = 1, 200 do big = big + k end
print("big=" .. big)
print("DONE")
