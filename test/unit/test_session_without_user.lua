local lu = require("luaunit")
TestHandler = require("test.unit.mockable_case"):extend()

function TestHandler:setUp()
  TestHandler.super:setUp()

  ngx.WARN = "warn"
  self.redirected = nil
  ngx.redirect = function(to) self.redirected = to end
  ngx.encode_base64 = function() return "user" end
  ngx.var.uri = "/"
  self.headers = {}
  kong.service.request.set_header = function(name, value) self.headers[name:lower()] = value end
  ngx.req.set_header = kong.service.request.set_header
  kong.request = { get_raw_path = function() return "/" end }
  package.loaded["resty.session"] = { start = function() return { data = {} } end }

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

function TestHandler:test_page_goes_to_logout()
  self:access({ unauth_action = "auth" })
  lu.assertEquals(self.redirected, "/logout")
  lu.assertEquals(self.headers, {})
end

function TestHandler:test_page_goes_to_the_logout_path_of_the_plugin()
  self:access({ unauth_action = "auth", logout_path = "/api/workflow/logout" })
  lu.assertEquals(self.redirected, "/api/workflow/logout")
end

function TestHandler:test_session_with_a_user_goes_on()
  self.answer.user = { sub = "sub" }
  self:access({ unauth_action = "auth" })
  lu.assertNil(ngx.status)
  lu.assertNil(self.redirected)
  lu.assertEquals(self.headers["x-userinfo"], "user")
end

function TestHandler:test_upstream_that_is_not_told_the_user_is_unchanged()
  self:access({ unauth_action = "deny", disable_userinfo_header = "yes" })
  lu.assertNil(ngx.status)
  lu.assertNil(self.redirected)
end


lu.run()
