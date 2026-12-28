local lu = require("luaunit")
TestHandler = require("test.unit.mockable_case"):extend()

function TestHandler:setUp()
  TestHandler.super:setUp()

  ngx.WARN = "warn"
  self.redirected = nil
  ngx.redirect = function(to) self.redirected = to end
  ngx.encode_base64 = function() return "user" end
  ngx.var.uri = "/"
  ngx.var.request_uri = "/prospects?page=2"
  self.destroyed = false
  self.data = {}
  self.told = {} -- sid -> what the provider said of it
  self.storage = {
    open = function(_, sid) return self.told[sid] end,
    save = function(_, sid, _, status) self.told[sid] = status end,
    destroy = function(_, sid) self.told[sid] = nil end,
  }
  self.headers = {}
  kong.service.request.set_header = function(name, value) self.headers[name:lower()] = value end
  ngx.req.set_header = kong.service.request.set_header
  kong.request = { get_raw_path = function() return "/" end }
  package.loaded["resty.session"] = { start = function()
    return { data = self.data, storage = self.storage, destroy = function() self.destroyed = true end }
  end }

  self.answer = { id_token = { sub = "sub" }, access_token = "TOKEN" }
  package.loaded["resty.openidc"] = nil
  package.preload["resty.openidc"] = function()
    return { authenticate = function() return self.answer, nil end }
  end

  self.handler = require("kong.plugins.oidc.handler")
end

function TestHandler:tearDown()
  package.loaded["resty.session"] = nil
  TestHandler.super:tearDown()
end

function TestHandler:access(config)
  config.userinfo_header_name = "X-Userinfo"
  config.id_token_header_name = "X-ID-Token"
  config.access_token_header_name = "X-Access-Token"
  self.handler:access(config)
end

function TestHandler:test_api_answers_401_and_nothing_goes_upstream()
  self:access({ unauth_action = "deny" })
  lu.assertEquals(ngx.status, 401)
  lu.assertNil(self.redirected)
  lu.assertEquals(self.headers, {})
end

function TestHandler:test_page_is_asked_again_without_the_session()
  self:access({ unauth_action = "auth" })
  lu.assertTrue(self.destroyed)
  lu.assertEquals(self.redirected, "/prospects?page=2")
  lu.assertEquals(self.headers, {})
end

function TestHandler:test_page_is_asked_again_also_when_the_provider_has_ended_the_session()
  self.data = { id_token = { sid = "sid" }, authenticated = true }
  self.told = { sid = "logged_out" }
  self:access({ unauth_action = "auth" })
  lu.assertTrue(self.destroyed)
  lu.assertEquals(self.redirected, "/prospects?page=2")
  lu.assertNil(self.told.sid)
end

function TestHandler:test_session_with_a_user_that_the_provider_ended_goes_to_logout()
  self.answer.user = { sub = "sub" }
  self.data = { id_token = { sid = "sid" }, authenticated = true }
  self.told = { sid = "logged_out" }
  self:access({ unauth_action = "auth" })
  lu.assertEquals(self.redirected, "/logout")
  lu.assertFalse(self.destroyed)
end

function TestHandler:test_page_of_another_host_is_not_a_place_to_go()
  for _, uri in ipairs({ "//evil.example/x", "/\\evil.example/x", "///evil.example/x" }) do
    ngx.var.request_uri = uri
    self:access({ unauth_action = "auth" })
    lu.assertEquals(self.redirected, "/evil.example/x")
  end
end

function TestHandler:test_session_with_a_user_goes_on()
  self.answer.user = { sub = "sub" }
  self:access({ unauth_action = "auth" })
  lu.assertNil(ngx.status)
  lu.assertNil(self.redirected)
  lu.assertFalse(self.destroyed)
  lu.assertEquals(self.headers["x-userinfo"], "user")
end

function TestHandler:test_upstream_that_is_not_told_the_user_is_unchanged()
  self:access({ unauth_action = "deny", disable_userinfo_header = "yes" })
  lu.assertNil(ngx.status)
  lu.assertNil(self.redirected)
end


lu.run()
