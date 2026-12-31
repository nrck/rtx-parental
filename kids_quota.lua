--[[
  kids_quota.lua  (YAMAHA RTX1300 Rev.23.00.20)
  子ども用VLAN (lan1/1, VID11, 172.16.0.0/24) のインターネット利用制限
   - 6:30～20:00 以外は全遮断
   - 暦日ごとに 120 分まで
       ユーザーに登録した端末 … ユーザー単位で合算（複数端末で同時に使っても1分）
       未登録の端末         … MACアドレス単位
   - 延長・ユーザー/端末の登録をコマンドで受け付け（カスタムGUI）
  インターネット出口: tunnel 1 (MAP-E) / NAT descriptor 20000
  配置先: RTFS /lua/kids_quota.lua
  登録情報: RTFS /lua/kids_devices.txt（登録変更時のみ書き込み）
  ※ 192.168.100.0/24（家庭内LAN）宛ては常に許可（時間外・上限到達後も）

  ■ コマンド（syslog に "[kids_cmd] <ID> <コマンド>" として渡す）
    status
    bonus <ユーザー名|MAC|IP> <分>      （マイナスで短縮）
    user add <ユーザー名>
    user del <ユーザー名>
    dev set <MAC> <ユーザー名|-> <ラベル|->
    dev del <MAC>
    ユーザー名・ラベルはURLエンコード済みの文字列（英数字 % - _ . のみ）
  ■ 応答は "[kids_reply] <ID> ..." として syslog に出力し、最後に "end"
]]

------------------------------------------------------------
-- 設定
------------------------------------------------------------
local KIDS_IF        = "lan1/1"
local KIDS_PREFIX    = "172.16.0."
local KIDS_PATTERN   = "172%.16%.0%.%d+"
local NAT_ID         = 20000
local QUOTA_MIN      = 120
local BONUS_MAX      = 240     -- 1日に延長できる上限（分）
local START_HM       = 630     -- 6:30
local END_HM         = 2000    -- 20:00
local INTERVAL       = 60      -- 秒
local ACTIVE_MIN_SESSIONS = 5
local DB_FILE        = "/lua/kids_devices.txt"

local BASE_HEAD      = "160000 160001 160002 160003 160010"  -- 160003: 子ども用画面(HTTP)
local CURFEW_FILTER  = "160090"
local BASE_TAIL      = "160099"

local SLOT_BASE      = 161000
local SLOT_MAX       = 32

-- 集計・遮断の対象外にするIP（ルーター自身）
local EXEMPT_IP = {
  ["172.16.0.1"]   = true,
}

-- 制限対象外のMAC（小文字）
local EXEMPT = {
  -- ["xx:xx:xx:xx:xx:xx"] = true,
}

local CMD_PATTERN    = "%[kids_cmd%]"
local REPLY_TAG      = "[kids_reply]"

------------------------------------------------------------
-- 状態
------------------------------------------------------------
local usage     = {}   -- key -> 利用分数   key = "u:<user>" or "m:<mac>"
local bonus     = {}   -- key -> 当日の延長分数
local reported  = {}
local today     = os.date("%Y%m%d")
local last_sig  = ""
local last_arp  = {}
local last_sess = {}   -- 直近のNATセッション数（status表示・しきい値調整用）
local done_ids  = {}

local users     = {}   -- name -> true
local devices   = {}   -- mac -> { user = name|nil, label = string }

local function log(msg)
  rt.syslog("info", "[kids_quota] " .. msg)
end

local function sorted_keys(t)
  local list = {}
  for k in pairs(t) do list[#list + 1] = k end
  table.sort(list)
  return list
end

local function valid_token(s)
  return s ~= nil and s ~= "" and s ~= "-" and #s <= 120
     and string.match(s, "^[%w%%%-_%.]+$") ~= nil
end

local function valid_mac(s)
  return s ~= nil and string.match(s, "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") ~= nil
end

------------------------------------------------------------
-- 登録情報の読み書き
------------------------------------------------------------
local function load_db()
  users, devices = {}, {}
  local f = io.open(DB_FILE, "r")
  if not f then return end
  local data = f:read("*a") or ""
  f:close()
  for line in string.gmatch(data, "[^\r\n]+") do
    local t, a, b, c = string.match(line, "^(%S+)%s+(%S+)%s*(%S*)%s*(%S*)")
    if t == "U" and valid_token(a) then
      users[a] = true
    elseif t == "D" and valid_mac(a) then
      local u = (b ~= "" and b ~= "-") and b or nil
      devices[string.lower(a)] = { user = u, label = (c ~= "" and c) or "-" }
    end
  end
end

local function save_db()
  local lines = {}
  for _, u in ipairs(sorted_keys(users)) do
    lines[#lines + 1] = "U " .. u
  end
  for _, m in ipairs(sorted_keys(devices)) do
    local d = devices[m]
    lines[#lines + 1] = string.format("D %s %s %s", m, d.user or "-", d.label or "-")
  end
  local f, err = io.open(DB_FILE, "w")
  if not f then
    log("db save failed: " .. tostring(err))
    return false
  end
  f:write(table.concat(lines, "\n") .. "\n")
  f:close()
  return true
end

------------------------------------------------------------
-- 集計
------------------------------------------------------------
local function in_window()
  local hm = tonumber(os.date("%H%M"))
  return hm >= START_HM and hm < END_HM
end

local function key_of(mac)
  local d = devices[mac]
  if d and d.user and users[d.user] then return "u:" .. d.user end
  return "m:" .. mac
end

local function quota_of(key)
  return QUOTA_MIN + (bonus[key] or 0)
end

local function get_arp()
  local map = {}
  local rtn, str = rt.command("show arp")
  if not rtn or not str then return map end
  for line in string.gmatch(str, "[^\r\n]+") do
    local ip, mac = string.match(line,
      "(%d+%.%d+%.%d+%.%d+)%s+(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
    if ip and mac and string.sub(ip, 1, #KIDS_PREFIX) == KIDS_PREFIX
       and not EXEMPT_IP[ip] then
      map[string.lower(mac)] = ip
    end
  end
  return map
end

-- show nat descriptor address の出力は内側アドレスごとに1行:
--   <番号>  <内側アドレス>  <セッション数>  <上限>  <種別>
-- 内側アドレスの直後の数値をセッション数として読む
local function get_sessions()
  local cnt = {}
  local rtn, str = rt.command("show nat descriptor address " .. NAT_ID)
  if not rtn or not str then return cnt end
  for line in string.gmatch(str, "[^\r\n]+") do
    local ip, n = string.match(line, "(" .. KIDS_PATTERN .. ")%s+(%d+)")
    if ip and n then
      cnt[ip] = (cnt[ip] or 0) + tonumber(n)
    end
  end
  return cnt
end

local function apply(curfew, blocked_ips)
  table.sort(blocked_ips)
  local sig = (curfew and "C" or "-") .. table.concat(blocked_ips, ",")
  if sig == last_sig then return end

  local list = { BASE_HEAD }
  if curfew then table.insert(list, CURFEW_FILTER) end
  for i, ip in ipairs(blocked_ips) do
    if i > SLOT_MAX then
      log("slot overflow, ignored: " .. ip)
    else
      local num = SLOT_BASE + i
      rt.command(string.format("ip filter %d reject %s * * * *", num, ip))
      table.insert(list, tostring(num))
    end
  end
  table.insert(list, BASE_TAIL)

  rt.command(string.format("ip %s secure filter in %s",
    KIDS_IF, table.concat(list, " ")))
  last_sig = sig
  log("filter updated: curfew=" .. tostring(curfew) ..
      " blocked=[" .. table.concat(blocked_ips, ",") .. "]")
end

local function check_day()
  local d = os.date("%Y%m%d")
  if d ~= today then
    today, usage, bonus, reported, done_ids = d, {}, {}, {}, {}
    log("daily reset")
  end
end

local function evaluate(count_up)
  check_day()
  local window = in_window()
  local arp    = get_arp()
  last_arp = arp

  if count_up and window then
    local sess   = get_sessions()
    last_sess = sess
    local active = {}
    for mac, ip in pairs(arp) do
      if not EXEMPT[mac] and (sess[ip] or 0) >= ACTIVE_MIN_SESSIONS then
        active[key_of(mac)] = true
      end
    end
    for key in pairs(active) do
      local used = usage[key] or 0
      if used < quota_of(key) then usage[key] = used + INTERVAL / 60 end
    end
  end

  local blocked = {}
  for mac, ip in pairs(arp) do
    if not EXEMPT[mac] then
      local key = key_of(mac)
      if (usage[key] or 0) >= quota_of(key) then
        table.insert(blocked, ip)
        if not reported[key] then
          log(string.format("quota reached: %s %d/%d min", key, usage[key] or 0, quota_of(key)))
          reported[key] = true
        end
      end
    end
  end

  apply(not window, blocked)
end

------------------------------------------------------------
-- コマンド処理
------------------------------------------------------------
local function reply(id, msg)
  rt.syslog("info", REPLY_TAG .. " " .. id .. " " .. msg)
end

local function resolve_key(who)
  if valid_token(who) and users[who] then return "u:" .. who end
  local w = string.lower(who or "")
  if valid_mac(w) then return key_of(w) end
  for mac, ip in pairs(last_arp) do
    if ip == w then return key_of(mac) end
  end
  return nil
end

local function do_status(id)
  reply(id, string.format("W %s %s %d", in_window() and "open" or "closed",
    os.date("%H:%M"), QUOTA_MIN))
  for _, u in ipairs(sorted_keys(users)) do
    local key = "u:" .. u
    reply(id, string.format("U %s %d %d %d", u,
      usage[key] or 0, quota_of(key), bonus[key] or 0))
  end
  local macs = {}
  for m in pairs(devices) do macs[m] = true end
  for m in pairs(last_arp) do
    if not EXEMPT[m] then macs[m] = true end
  end
  for _, m in ipairs(sorted_keys(macs)) do
    local d   = devices[m]
    local key = key_of(m)
    local ip  = last_arp[m]
    reply(id, string.format("D %s %s %s %s %d %d %d %d", m, ip or "-",
      (d and d.user) or "-", (d and d.label) or "-",
      usage[key] or 0, quota_of(key), bonus[key] or 0,
      (ip and last_sess[ip]) or 0))
  end
end

local function process(id, body)
  local w = {}
  for t in string.gmatch(body, "%S+") do w[#w + 1] = t end
  local cmd = w[1]

  if cmd == "status" then
    do_status(id)

  elseif cmd == "bonus" then
    local key = resolve_key(w[2])
    local min = tonumber(w[3] or "")
    if not key then
      reply(id, "error: unknown user or device")
    elseif not min then
      reply(id, "error: minutes required")
    else
      local b = (bonus[key] or 0) + min
      if b > BONUS_MAX then b = BONUS_MAX end
      if b < -QUOTA_MIN then b = -QUOTA_MIN end
      bonus[key] = b
      reported[key] = nil
      evaluate(false)
      log(string.format("bonus: %s %d min -> %d/%d", key, min, usage[key] or 0, quota_of(key)))
      reply(id, string.format("ok %d %d %d", usage[key] or 0, quota_of(key), b))
    end

  elseif cmd == "user" and w[2] == "add" then
    if not valid_token(w[3]) then
      reply(id, "error: invalid user name")
    elseif users[w[3]] then
      reply(id, "error: user already exists")
    else
      users[w[3]] = true
      if save_db() then reply(id, "ok") else reply(id, "error: save failed") end
      evaluate(false)
    end

  elseif cmd == "user" and w[2] == "del" then
    if not users[w[3] or ""] then
      reply(id, "error: unknown user")
    else
      users[w[3]] = nil
      for _, d in pairs(devices) do
        if d.user == w[3] then d.user = nil end
      end
      if save_db() then reply(id, "ok") else reply(id, "error: save failed") end
      evaluate(false)
    end

  elseif cmd == "dev" and w[2] == "set" then
    local mac   = string.lower(w[3] or "")
    local user  = w[4] or "-"
    local label = w[5] or "-"
    if not valid_mac(mac) then
      reply(id, "error: invalid MAC address")
    elseif user ~= "-" and not users[user] then
      reply(id, "error: unknown user")
    elseif label ~= "-" and not valid_token(label) then
      reply(id, "error: invalid label")
    else
      devices[mac] = { user = (user ~= "-") and user or nil, label = label }
      if save_db() then reply(id, "ok") else reply(id, "error: save failed") end
      evaluate(false)
    end

  elseif cmd == "dev" and w[2] == "del" then
    local mac = string.lower(w[3] or "")
    if not devices[mac] then
      reply(id, "error: unknown device")
    else
      devices[mac] = nil
      if save_db() then reply(id, "ok") else reply(id, "error: save failed") end
      evaluate(false)
    end

  else
    reply(id, "error: unknown command")
  end
end

local function handle(line)
  local id, body = string.match(line, CMD_PATTERN .. "%s+(%S+)%s+(.+)$")
  if not id then return end
  if not done_ids[id] then
    done_ids[id] = true
    local ok, err = pcall(process, id, body)
    if not ok then
      log("command error: " .. tostring(err))
      reply(id, "error: " .. tostring(err))
    end
    -- 変更系コマンドは最新の状況もあわせて返す（GUI側の show log を1回で済ませるため）
    if not string.match(body, "^status") then
      pcall(do_status, id)
    end
  end
  reply(id, "end")
end

------------------------------------------------------------
-- メインループ（待ち時間中にコマンドを受け付ける）
------------------------------------------------------------
load_db()
log("start")
local next_tick = os.time()
while true do
  local now = os.time()
  if now >= next_tick then
    local ok, err = pcall(evaluate, true)
    if not ok then log("error: " .. tostring(err)) end
    next_tick = next_tick + INTERVAL
    if next_tick <= now then next_tick = now + INTERVAL end
  end

  local wait = next_tick - os.time()
  if wait < 1 then wait = 1 end
  local cnt, lines = rt.syslogwatch(CMD_PATTERN, 1, wait)
  if cnt and cnt > 0 and type(lines) == "table" then
    for _, line in ipairs(lines) do
      local ok, err = pcall(handle, line)
      if not ok then log("command error: " .. tostring(err)) end
    end
  end
end
