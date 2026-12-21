local lu = require("luaunit")
TestHandler = require("test.unit.mockable_case"):extend()

local FORGED = "forged"
local DEFAULTS = { "X-Userinfo", "X-Access-Token", "X-ID-Token", "X-Resource-Owner" }
local CONSUMER = {
  "X-Consumer-ID", "X-Consumer-Custom-ID", "X-Consumer-Username",
  "X-Credential-Identifier", "X-Credential-Username", "X-Anonymous-Consumer"
}

function TestHandler:setUp()
  TestHandler.super:setUp()

  package.loaded["resty.openidc"] = nil
  self.module_resty = { openidc = {} }
  package.preload["resty.openidc"] = function()
    return self.module_resty.openidc
  end

  -- request headers as nginx keeps them: case insensitive, "-" and "_" are different
  self.headers = {}
  local function set(name, value) self.headers[name:lower()] = value end
  ngx.req.set_header = set
  kong.service.request.set_header = set
  kong.service.request.clear_header = function(name) set(name, nil) end
  ngx.req.get_headers = function(max_headers)
    self.max_headers = max_headers
    local copy = {}
    for name, value in pairs(self.headers) do copy[name] = value end
    return setmetatable(copy, { __index = function(t, name) return rawget(t, name:lower()) end })
  end
  ngx.encode_base64 = function() return "genuine" end
  ngx.var.uri = "/"

  package.loaded["resty.session"] = { start = function() return { data = {} } end }
  kong.request = { get_raw_path = function() return "/" end }

  self.handler = require("kong.plugins.oidc.handler")
end

function TestHandler:tearDown()
  package.loaded["resty.session"] = nil
  TestHandler.super:tearDown()
end

function TestHandler:forge(...)
  for _, names in ipairs({ ... }) do
    for _, name in ipairs(names) do
      self.headers[name:lower()] = FORGED
      self.headers[name:lower():gsub("-", "_")] = FORGED
      self.headers[name:lower():gsub("-", "_", 1)] = FORGED
    end
  end
end

function TestHandler:assert_nothing_forged()
  for name, value in pairs(self.headers) do
    lu.assertNotEquals(value, FORGED, name .. " reached the upstream")
  end
end

function TestHandler:mock_bearer_jwt()
  self.headers["authorization"] = "Bearer xxx"
  self.module_resty.openidc.get_discovery_doc = function() return { issuer = "https://oidc" } end
  self.module_resty.openidc.bearer_jwt_verify = function()
    return { sub = "sub111", preferred_username = "ghost", email = "ghost@localhost" }, nil, "xxx"
  end
end

function TestHandler:test_session()
  self.module_resty.openidc.authenticate = function()
    return { user = { sub = "sub", preferred_username = "ghost" }, id_token = { sub = "sub" }, access_token = "TOKEN" }, false
  end
  self:forge(DEFAULTS, CONSUMER)
  self.handler:access({ userinfo_header_name = "X-Userinfo", id_token_header_name = "X-ID-Token",
                        access_token_header_name = "X-Access-Token" })
  self:assert_nothing_forged()
  lu.assertEquals(self.headers, {
    ["x-userinfo"] = "genuine", ["x-id-token"] = "genuine", ["x-access-token"] = "TOKEN",
    ["x-resource-owner"] = "sub", ["x-credential-identifier"] = "ghost"
  })
end

function TestHandler:test_session_with_disabled_headers()
  self.module_resty.openidc.authenticate = function()
    return { user = { sub = "sub", preferred_username = "ghost" }, id_token = { sub = "sub" }, access_token = "TOKEN" }, false
  end
  self:forge(DEFAULTS, CONSUMER)
  self.handler:access({ disable_userinfo_header = "yes", disable_id_token_header = "yes",
                        disable_access_token_header = "yes" })
  lu.assertEquals(self.headers, { ["x-credential-identifier"] = "ghost" })
end

function TestHandler:test_bearer_jwt()
  self:mock_bearer_jwt()
  self:forge(DEFAULTS, CONSUMER, { "X-Email", "X-Absent", "X-User" })
  self.handler:access({ bearer_jwt_auth_enable = "yes", client_id = "aud", userinfo_header_name = "X-User",
                        header_names = { "X-Email", "X-Absent" }, header_claims = { "email", "absent" } })
  lu.assertEquals(self.headers, {
    ["authorization"] = "Bearer xxx", ["x-user"] = "genuine", ["x-email"] = "ghost@localhost",
    ["x-credential-identifier"] = "ghost"
  })
end

function TestHandler:test_header_names_and_claims_length_mismatch()
  self:mock_bearer_jwt()
  self:forge({ "X-Email", "X-Absent" })
  self.handler:access({ bearer_jwt_auth_enable = "yes", client_id = "aud", disable_userinfo_header = "yes",
                        header_names = { "X-Email", "X-Absent" }, header_claims = { "email" } })
  self:assert_nothing_forged()
end

function TestHandler:test_introspection()
  self.headers["authorization"] = "Bearer xxx"
  self.module_resty.openidc.introspect = function()
    return { sub = "sub", preferred_username = "ghost", azp = "kong" }, false
  end
  self:forge(DEFAULTS, CONSUMER)
  self.handler:access({ introspection_endpoint = "x", client_id = "kong", userinfo_header_name = "X-Userinfo" })
  lu.assertEquals(self.headers, {
    ["authorization"] = "Bearer xxx", ["x-userinfo"] = "genuine", ["x-resource-owner"] = "sub",
    ["x-credential-identifier"] = "ghost"
  })
end

function TestHandler:test_filtered_request()
  ngx.var.uri = "/public"
  self.headers["authorization"] = "Basic xxx"
  self:forge(DEFAULTS, CONSUMER, { "X-Email", "X-User" })
  self.handler:access({ ignore_auth_filters = "/public", userinfo_header_name = "X-User",
                        header_names = { "X-Email" }, header_claims = { "email" } })
  lu.assertEquals(self.headers, { ["authorization"] = "Basic xxx" })
end

function TestHandler:test_filtered_request_keeps_consumer_of_earlier_plugin()
  ngx.var.uri = "/public"
  kong.client.get_consumer = function() return { username = "partner" } end
  self:forge(DEFAULTS, CONSUMER)
  self.headers["x-consumer-username"] = "partner"
  self.headers["x-credential-identifier"] = "key"
  for _, name in ipairs({ "x-consumer-id", "x-consumer-custom-id", "x-credential-username", "x-anonymous-consumer" }) do
    self.headers[name] = nil -- cleared by the earlier plugin
  end
  self.handler:access({ ignore_auth_filters = "/public" })
  lu.assertEquals(self.headers, { ["x-consumer-username"] = "partner", ["x-credential-identifier"] = "key" })
end

function TestHandler:test_already_auth_request_removes_credential_username()
  kong.client.get_credential = function() return { id = "key" } end
  self:forge({ "X-Credential-Username" })
  self.handler:access({ skip_already_auth_requests = "yes" })
  lu.assertEquals(self.headers, {})
end

function TestHandler:test_already_auth_request()
  kong.client.get_credential = function() return { id = "key" } end
  self:forge(DEFAULTS, { "X-Email" })
  self.headers["x_consumer_username"] = FORGED
  self.headers["x-consumer-username"] = "partner"
  self.headers["x-credential-identifier"] = "key"
  self.handler:access({ skip_already_auth_requests = "yes", header_names = { "X-Email" }, header_claims = { "email" } })
  lu.assertEquals(self.headers, { ["x-consumer-username"] = "partner", ["x-credential-identifier"] = "key" })
end

function TestHandler:test_authorization_as_access_token_header()
  local config = { access_token_header_name = "Authorization", access_token_as_bearer = "yes",
                   disable_userinfo_header = "yes", ignore_auth_filters = "/public" }

  -- session without access token: the client's value was not verified
  self.module_resty.openidc.authenticate = function() return { user = { sub = "sub" } }, false end
  self.headers["authorization"] = FORGED
  self.handler:access(config)
  lu.assertNil(self.headers["authorization"])

  self.module_resty.openidc.authenticate = function() return { access_token = "TOKEN" }, false end
  self.headers["authorization"] = FORGED
  self.handler:access(config)
  lu.assertEquals(self.headers["authorization"], "Bearer TOKEN")

  ngx.var.uri = "/public"
  self.headers["authorization"] = FORGED
  self.handler:access(config)
  lu.assertNil(self.headers["authorization"])
end

function TestHandler:test_reads_all_headers()
  ngx.var.uri = "/public"
  self.handler:access({ ignore_auth_filters = "/public" })
  lu.assertEquals(self.max_headers, 0)
end


lu.run()
