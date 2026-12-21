local lu = require("luaunit")
TestAudience = require("test.unit.mockable_case"):extend()

function TestAudience:setUp()
  TestAudience.super:setUp()
  package.loaded["resty.openidc"] = nil
  self.module_resty = { openidc = {} }
  package.preload["resty.openidc"] = function()
    return self.module_resty.openidc
  end
  self.headers = { authorization = "Bearer xxx" }
  local function set(name, value) self.headers[name:lower()] = value end
  ngx.req.set_header = set
  kong.service.request.set_header = set
  kong.service.request.clear_header = function(name) set(name, nil) end
  ngx.req.get_headers = function()
    local copy = {}
    for name, value in pairs(self.headers) do copy[name] = value end
    return setmetatable(copy, { __index = function(t, name) return rawget(t, name:lower()) end })
  end
  ngx.encode_base64 = function() return "genuine" end
  ngx.var.uri = "/api"
  self.authenticated_by_session = false
  self.module_resty.openidc.authenticate = function()
    self.authenticated_by_session = true
    return nil, "unauthorized request"
  end
  package.loaded["resty.session"] = { start = function() return { data = {} } end }
  kong.request = { get_raw_path = function() return "/api" end }
  self.handler = require("kong.plugins.oidc.handler")
end

function TestAudience:tearDown()
  package.loaded["resty.session"] = nil
  TestAudience.super:tearDown()
end

function TestAudience:introspect_returns(token)
  token.sub = token.sub or "sub"
  self.module_resty.openidc.introspect = function() return token, nil end
  self.module_resty.openidc.bearer_jwt_verify = function() return token, nil end
end

function TestAudience:access(config)
  local base = { introspection_endpoint = "x", client_id = "agentmate", realm = "kong",
                 userinfo_header_name = "X-Userinfo", validate_audience = "yes" }
  for k, v in pairs(config or {}) do base[k] = v end
  ngx.status = nil
  self.handler:access(base)
end

function TestAudience:assert_rejected()
  lu.assertEquals(ngx.status, 401)
  lu.assertStrContains(ngx.header["WWW-Authenticate"], 'error="invalid_token"')
  lu.assertNil(self.headers["x-resource-owner"])
  lu.assertNil(self.headers["x-userinfo"])
end

function TestAudience:assert_accepted()
  lu.assertNil(ngx.status)
  lu.assertEquals(self.headers["x-resource-owner"], "sub")
  lu.assertFalse(self.authenticated_by_session)
end

function TestAudience:test_rejects_token_of_other_client()
  self:introspect_returns({ aud = "account", azp = "other-portal" })
  self:access()
  self:assert_rejected()
end

function TestAudience:test_rejects_token_without_audience()
  self:introspect_returns({})
  self:access()
  self:assert_rejected()
end

function TestAudience:test_rejects_token_of_other_client_with_jwks()
  self:introspect_returns({ aud = { "account" }, azp = "other-portal" })
  self:access({ use_jwks = "yes" })
  self:assert_rejected()
end

function TestAudience:test_accepts_token_issued_to_client()
  self:introspect_returns({ aud = "account", azp = "agentmate" })
  self:access()
  self:assert_accepted()
end

function TestAudience:test_accepts_introspection_client_id()
  self:introspect_returns({ client_id = "agentmate" })
  self:access()
  self:assert_accepted()
end

function TestAudience:test_accepts_allowed_audience()
  self:introspect_returns({ aud = { "account", "agentmate-api" }, azp = "other-portal" })
  self:access({ bearer_jwt_auth_allowed_auds = { "agentmate-api" } })
  self:assert_accepted()
end

function TestAudience:test_allowed_audiences_replace_client_id()
  self:introspect_returns({ aud = "account", azp = "agentmate" })
  self:access({ bearer_jwt_auth_allowed_auds = { "agentmate-api" } })
  self:assert_rejected()
end

function TestAudience:test_opt_out()
  self:introspect_returns({ aud = "account", azp = "other-portal" })
  self:access({ validate_audience = "no" })
  self:assert_accepted()
end

lu.run()
