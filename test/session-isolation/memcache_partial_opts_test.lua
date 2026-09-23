-- Proves lua-resty-session 3.10 memcache storage merges a PARTIAL session.memcache table per-field
-- (host/port/pool/timeouts fall back to $session_memcache_* defaults; only prefix overridden).
package.path = "/mclib/?.lua;" .. package.path
ngx = { sleep = function() end, null = {}, var = {
  session_memcache_prefix = "oidc_sessions", session_memcache_host = "memcached", session_memcache_port = "11211",
  session_memcache_connect_timeout = "1000", session_memcache_send_timeout = "1000", session_memcache_read_timeout = "1000",
  session_memcache_uselocking = "off", session_memcache_spinlockwait = "150", session_memcache_maxlockwait = "30",
  session_memcache_pool_timeout = "1000", session_memcache_pool_size = "10",
} }
local timeouts
package.preload["resty.memcached"] = function() return { new = function() return {
  set_timeouts = function(_, c, s, r) timeouts = { c, s, r } end,
  connect = function(_, h, p, o) return true end, set_keepalive = function() return true end,
} end } end
local storage = require("memcache")

-- 1.3.0-9 path: no session.memcache -> defaults
local d = storage.new({})
assert(d.prefix == "oidc_sessions" and d.host == "memcached" and d.port == 11211, "defaults")
assert(d.connect_opts.pool_size == 10 and d.pool_timeout == 1000 and d.uselocking == false)
assert(d:key("abc") == "oidc_sessions:abc")

-- 1.3.0-10 path: partial table, prefix only
local p = storage.new({ memcache = { prefix = "il_sessions" } })
assert(p.prefix == "il_sessions", "prefix override")
assert(p.host == "memcached" and p.port == 11211, "host/port fell back to nginx vars: " .. tostring(p.host) .. ":" .. tostring(p.port))
assert(p.connect_opts.pool_size == 10 and p.pool_timeout == 1000, "pool fell back")
assert(p.uselocking == false and p.spinlockwait == 150 and p.maxlockwait == 30, "locking fell back")
assert(timeouts[1] == 1000 and timeouts[2] == 1000 and timeouts[3] == 1000, "timeouts fell back")
assert(p:key("abc") == "il_sessions:abc")
print("PASS memcache partial opts merges per-field (prefix only overridden)")
