-- advanced fixture: OOP, closures, varargs, coroutines, error handling
local Account = {}
Account.__index = Account

function Account.new(owner, balance)
  local self = setmetatable({}, Account)
  self.owner = owner
  self.balance = balance or 0
  self.log = {}
  return self
end

function Account:deposit(amount)
  if type(amount) ~= "number" or amount <= 0 then
    error("invalid amount: " .. tostring(amount), 2)
  end
  self.balance = self.balance + amount
  table.insert(self.log, ("+%d"):format(amount))
  return self.balance
end

function Account:withdraw(amount)
  if amount > self.balance then
    return nil, "insufficient funds"
  end
  self.balance = self.balance - amount
  table.insert(self.log, ("-%d"):format(amount))
  return self.balance
end

local Savings = setmetatable({}, { __index = Account })
Savings.__index = Savings

function Savings.new(owner, balance, rate)
  local self = Account.new(owner, balance)
  self.rate = rate
  return setmetatable(self, Savings)
end

function Savings:accrue()
  local interest = math.floor(self.balance * self.rate)
  self.balance = self.balance + interest
  return interest
end

local function makeCounters(n)
  local out = {}
  for i = 1, n do
    out[i] = function() return i * i end
  end
  return out
end

local function sum(...)
  local total, count = 0, select("#", ...)
  for i = 1, count do
    local v = select(i, ...)
    total = total + (tonumber(v) or 0)
  end
  return total, count
end

local function range(n)
  return coroutine.wrap(function()
    for i = 1, n do coroutine.yield(i) end
  end)
end

local acc = Account.new("minh", 100)
print("deposit", acc:deposit(50))
print("withdraw", acc:withdraw(30))
print("overdraw", acc:withdraw(999))
print("log", table.concat(acc.log, ","))

local sav = Savings.new("lan", 1000, 0.05)
print("interest", sav:accrue(), sav.balance)
print("savings method", sav:deposit(200))

local counters = makeCounters(3)
print("counter", counters[1](), counters[2](), counters[3]())

print("sum", sum(1, 2, 3, "4", "x"))
local t, n = sum()
print("empty", t, n)

local total = 0
for v in range(5) do total = total + v end
print("range", total)

local ok, err = pcall(function()
  local a = Account.new("x", 10)
  a:deposit(-1)
end)
print("pcall", ok, tostring(err):match("invalid amount") ~= nil)

local words = { "delta", "Alpha", "charlie", "Bravo" }
table.sort(words, function(a, b)
  return a:lower() < b:lower()
end)
print("sorted", table.concat(words, " "))

local map = {}
for _, w in ipairs(words) do
  map[#w] = (map[#w] or 0) + 1
end
local keys = {}
for k in pairs(map) do keys[#keys + 1] = k end
table.sort(keys)
local parts = {}
for _, k in ipairs(keys) do parts[#parts + 1] = k .. "=" .. map[k] end
print("lengths", table.concat(parts, ";"))

local nested = { a = { b = { c = 42 } } }
print("nested", nested.a.b.c, nested["a"]["b"]["c"])

local str = "Hello, World"
print("str", #str, str:upper(), str:sub(1, 5), str:gsub("o", "0"))

local n2 = 0
repeat
  n2 = n2 + 1
  local extra = n2 * 3
  if extra > 10 then break end
until n2 > 100
print("repeat", n2)

local sum2 = 0
for i = 10, 1, -2 do sum2 = sum2 + i end
print("step", sum2)

local count = 0
while count < 5 do
  count = count + 1
  if count == 3 then
    -- skip nothing, just exercise branches
    count = count + 0
  elseif count == 4 then
    count = count + 0
  else
    count = count + 0
  end
end
print("while", count)

print("DONE-ADV")
