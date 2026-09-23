-- module path: รันได้ทั้งจาก repo root และจาก test/session-isolation
local REPO_ROOT = os.getenv("REPO_ROOT") or (arg and arg[0] and arg[0]:match("^(.*)/test/session%-isolation/") or "../..")
package.path = REPO_ROOT .. "/?.lua;" .. package.path
-- Unit tests for kong-oidc 1.3.0-10 KA patch. Run with: luajit handler_session_opts_test.lua
-- Stubs ngx/kong/resty.* so the plugin modules load outside OpenResty.

local calls = {}
local function reset() calls = { start = {}, redirect = {}, destroy = {}, save = {}, exit = {} } end

-- ngx stub -----------------------------------------------------------------
ngx = {
  DEBUG = "debug", ERR = "err",
  HTTP_UNAUTHORIZED = 401, HTTP_INTERNAL_SERVER_ERROR = 500, HTTP_FORBIDDEN = 403,
  var = { request_uri = "/x" },
  log = function() end,
  decode_base64 = function(s) if s == "%%invalid" then return nil end return "RAW(" .. s .. ")" end,
  redirect = function(to) table.insert(calls.redirect, to); return "REDIRECT" end,
  req = { get_uri_args = function() return {} end },
}
-- kong stub ----------------------------------------------------------------
local current_path = "/x"
kong = {
  request = { get_raw_path = function() return current_path end, get_body = function() return {} end },
  response = { exit = function(c, b) table.insert(calls.exit, c); return "EXIT" end, error = function(c) return "ERR" .. c end },
  log = { err = function() end },
  client = { get_credential = function() return nil end },
}
-- module stubs -------------------------------------------------------------
package.preload["cjson"] = function() return { encode = function() return "" end } end
package.preload["kong.constants"] = function() return { HEADERS = {} } end
package.preload["kong.db.schema.typedefs"] = function() return { no_consumer = {}, protocols_http = {} } end

local fake_status  -- what storage:open(sid) returns
local fake_session
package.preload["resty.session"] = function()
  return {
    start = function(opts)
      table.insert(calls.start, { opts = opts, n = select("#", opts) })
      fake_session = {
        data = {},
        storage = {
          open = function(_, sid) return fake_status end,
          save = function(_, sid, ttl, data) table.insert(calls.save, { sid = sid, data = data }) end,
          destroy = function(_, sid) table.insert(calls.destroy, sid) end,
        },
      }
      return fake_session, false
    end,
  }
end
local authenticate_hook
package.preload["resty.openidc"] = function()
  return { authenticate = function(opts, uri, action, session)
    if authenticate_hook then authenticate_hook(session) end
    return { user = { sub = "u" } }, nil
  end }
end

local utils   = require("kong.plugins.oidc.utils")
local psess   = require("kong.plugins.oidc.session")
local schema  = require("kong.plugins.oidc.schema")
require("kong.plugins.oidc.handler")   -- defines global make_oidc

local function base_config(extra)
  local c = { client_id = "c", client_secret = "s", discovery = "d", logout_path = "/logout",
              header_names = {}, header_claims = {} }
  for k, v in pairs(extra or {}) do c[k] = v end
  return c
end

local function deep_eq(a, b)
  if type(a) ~= "table" or type(b) ~= "table" then return a == b end
  for k, v in pairs(a) do if not deep_eq(v, b[k]) then return false end end
  for k in pairs(b) do if a[k] == nil then return false end end
  return true
end

local passed, failed = 0, 0
local function test(name, fn)
  reset(); fake_status = nil; authenticate_hook = nil; current_path = "/x"
  local ok, err = pcall(fn)
  if ok then passed = passed + 1; print("PASS " .. name)
  else failed = failed + 1; print("FAIL " .. name .. " -> " .. tostring(err)) end
end

-- 1. no new fields => start(nil) exactly like 1.3.0-9's start()
test("unset fields -> start(nil) (1.3.0-9 parity)", function()
  make_oidc(utils.get_options(base_config(), ngx))
  assert(#calls.start == 1)
  assert(calls.start[1].opts == nil, "opts must be nil, got table")
end)

-- 2. legacy session_secret alone => only opts.secret (raw), nothing else
test("session_secret only -> opts = {secret=raw}", function()
  make_oidc(utils.get_options(base_config({ session_secret = "c2VjcmV0" }), ngx))
  assert(deep_eq(calls.start[1].opts, { secret = "RAW(c2VjcmV0)" }), "unexpected opts")
end)

-- 3. all fields => exact shape, memcache table is partial (prefix only)
test("all fields -> exact opts shape", function()
  make_oidc(utils.get_options(base_config({
    session_secret = "c2VjcmV0", session_name = "il_session",
    session_cookie_samesite = "None", session_memcache_prefix = "il_sessions",
  }), ngx))
  local o = calls.start[1].opts
  assert(deep_eq(o, {
    name = "il_session", secret = "RAW(c2VjcmV0)",
    cookie = { samesite = "None" }, memcache = { prefix = "il_sessions" },
  }), "unexpected opts")
  assert(o.memcache.host == nil and o.memcache.port == nil, "host/port must NOT be set (per-field fallback)")
  assert(o.cookie.path == nil and o.cookie.domain == nil, "cookie.path/domain must NOT be set")
end)

-- 4. prefix only => only memcache key
test("session_memcache_prefix only -> opts = {memcache={prefix}}", function()
  make_oidc(utils.get_options(base_config({ session_memcache_prefix = "p" }), ngx))
  assert(deep_eq(calls.start[1].opts, { memcache = { prefix = "p" } }))
end)

-- 5. invalid base64 => decode_secret returns nil + err; get_options passes nil (configure() would 500 earlier)
test("invalid base64 secret -> decode_secret nil,err; no opts.secret", function()
  local raw, err = psess.decode_secret({ session_secret = "%%invalid" })
  assert(raw == nil and err == "session secret could not be decoded", tostring(err))
  make_oidc(utils.get_options(base_config({ session_secret = "%%invalid" }), ngx))
  assert(calls.start[1].opts == nil)
end)

-- 6. custom logout_path honored for sid-mapping delete
test("custom logout_path -> delete_session_mapping on that path", function()
  current_path = "/signout"; fake_status = "logged_in"
  authenticate_hook = nil
  -- pre-seed session data via start hook: emulate an existing id_token
  local orig = package.loaded["resty.session"].start
  package.loaded["resty.session"].start = function(o)
    local s = orig(o); s.data.id_token = { sid = "SID1" }; s.data.authenticated = true; return s
  end
  make_oidc(utils.get_options(base_config({ logout_path = "/signout" }), ngx))
  package.loaded["resty.session"].start = orig
  assert(calls.destroy[1] == "SID1", "expected destroy(SID1), got " .. tostring(calls.destroy[1]))
end)

-- 7. default logout_path unchanged ("/logout"), and "/signout" NOT treated as logout when default
test("default logout_path stays /logout", function()
  current_path = "/signout"; fake_status = "logged_in"
  local orig = package.loaded["resty.session"].start
  package.loaded["resty.session"].start = function(o)
    local s = orig(o); s.data.id_token = { sid = "SID1" }; s.data.authenticated = true; return s
  end
  make_oidc(utils.get_options(base_config(), ngx))
  package.loaded["resty.session"].start = orig
  assert(#calls.destroy == 0, "must not destroy mapping on non-logout path")
  assert(calls.save[1] and calls.save[1].sid == "SID1" and calls.save[1].data == "logged_in")
end)

-- 8. logged_out status => redirect to configured logout_path (not hardcoded /logout)
test("logged_out -> redirect to logout_path", function()
  fake_status = "logged_out"
  local orig = package.loaded["resty.session"].start
  package.loaded["resty.session"].start = function(o)
    local s = orig(o); s.data.id_token = { sid = "SID1" }; return s
  end
  make_oidc(utils.get_options(base_config({ logout_path = "/signout" }), ngx))
  package.loaded["resty.session"].start = orig
  assert(calls.redirect[1] == "/signout", "got " .. tostring(calls.redirect[1]))
end)

-- 9. schema declares the 3 new optional fields; samesite constrained
test("schema has new optional fields", function()
  local fields = {}
  for _, f in ipairs(schema.fields[3].config.fields) do for k, v in pairs(f) do fields[k] = v end end
  assert(fields.session_secret and fields.session_secret.required == false)
  assert(fields.session_name and fields.session_name.type == "string" and fields.session_name.required == false)
  assert(fields.session_memcache_prefix and fields.session_memcache_prefix.required == false)
  local ss = fields.session_cookie_samesite
  assert(ss and ss.required == false and deep_eq(ss.one_of, { "Lax", "Strict", "None" }))
end)

print(string.format("\n%d passed, %d failed", passed, failed))
os.exit(failed == 0 and 0 or 1)
