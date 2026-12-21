local utils = require("kong.plugins.oidc.utils")
local lu = require("luaunit")

TestUtils = require("test.unit.base_case"):extend()


function TestUtils:testRedirectUriPath()
  local ngx = {
    var = {
      scheme = "http",
      host = "1.2.3.4",
      request_uri = ""
    },
    req = {
      get_uri_args = function() return nil end
    }
  }
  ngx.var.request_uri = "/path?some=stuff"
  lu.assertEquals(utils.get_redirect_uri(ngx), "/path/")

  ngx.var.request_uri = "/long/path/"
  lu.assertEquals(utils.get_redirect_uri(ngx), "/long/path")

  ngx.req.get_uri_args = function() return {code = 1}end
  lu.assertEquals(utils.get_redirect_uri(ngx), "/long/path/")
end

local function mockKongRequest(scheme, host, port)
  _G.kong = {
    request = {
      get_forwarded_scheme = function() return scheme end,
      get_forwarded_host = function() return host end,
      get_forwarded_port = function() return port end
    }
  }
end

local function mockNgx(request_uri)
  return {
    var = {request_uri = request_uri},
    req = {get_uri_args = function() return nil end}
  }
end

function TestUtils:tearDown()
  _G.kong = nil
end

function TestUtils:testAbsoluteRedirectUriUsesConfiguredAbsoluteUri()
  mockKongRequest("http", "attacker.example", 80)
  lu.assertEquals(utils.get_absolute_redirect_uri("https://app.example/cb", mockNgx("/path")), "https://app.example/cb")
end

function TestUtils:testAbsoluteRedirectUriFromKongRequest()
  mockKongRequest("https", "app.example", 443)
  lu.assertEquals(utils.get_absolute_redirect_uri(nil, mockNgx("/path?x=1")), "https://app.example/path/")
  lu.assertEquals(utils.get_absolute_redirect_uri("/cb", mockNgx("/path")), "https://app.example/cb")

  mockKongRequest("http", "app.example", 8000)
  lu.assertEquals(utils.get_absolute_redirect_uri("/cb", mockNgx("/path")), "http://app.example:8000/cb")
end

function TestUtils:testOptions()
  mockKongRequest("http", "1.2.3.4", 80)
  local opts = utils.get_options({
    client_id = 1,
    client_secret = 2,
    discovery = "d",
    scope = "openid",
    response_type = "code",
    ssl_verify = "no",
    token_endpoint_auth_method = "client_secret_post",
    introspection_endpoint_auth_method = "client_secret_basic",
    filters = "pattern1,pattern2,pattern3",
    logout_path = "/logout",
    redirect_after_logout_uri = "/login",
    userinfo_header_name = "X-UI",
    id_token_header_name = "X-ID",
    access_token_header_name = "Authorization",
    access_token_as_bearer = "yes",
    disable_userinfo_header = "yes",
    disable_id_token_header = "yes",
    disable_access_token_header = "yes"
  }, {var = {request_uri = "/path"},
    req = {get_uri_args = function() return nil end}})

  lu.assertEquals(opts.client_id, 1)
  lu.assertEquals(opts.client_secret, 2)
  lu.assertEquals(opts.discovery, "d")
  lu.assertEquals(opts.scope, "openid")
  lu.assertEquals(opts.response_type, "code")
  lu.assertEquals(opts.ssl_verify, "no")
  lu.assertEquals(opts.token_endpoint_auth_method, "client_secret_post")
  lu.assertEquals(opts.introspection_endpoint_auth_method, "client_secret_basic")
  lu.assertEquals(opts.redirect_uri, "http://1.2.3.4/path/")
  lu.assertEquals(opts.validate_audience, false)
  lu.assertEquals(opts.logout_path, "/logout")
  lu.assertEquals(opts.redirect_after_logout_uri, "/login")
  lu.assertEquals(opts.userinfo_header_name, "X-UI")
  lu.assertEquals(opts.id_token_header_name, "X-ID")
  lu.assertEquals(opts.access_token_header_name, "Authorization")
  lu.assertEquals(opts.access_token_as_bearer, true)
  lu.assertEquals(opts.disable_userinfo_header, true)
  lu.assertEquals(opts.disable_id_token_header, true)
  lu.assertEquals(opts.disable_access_token_header, true)

  local expectedFilters = {
    "pattern1",
    "pattern2",
    "pattern3"
  }

  lu.assertItemsEquals(expectedFilters, opts.filters)

end

function TestUtils:testCommonItem()
  lu.assertFalse(utils.has_common_item(nil, "aud1"))
  lu.assertTrue(utils.has_common_item("aud1", "aud1"))
  lu.assertFalse(utils.has_common_item("aud1", "aud2"))
  lu.assertFalse(utils.has_common_item({"aud1", "aud2"}, "aud3"))
  lu.assertTrue(utils.has_common_item({"aud1", "aud2"}, "aud2"))
  lu.assertFalse(utils.has_common_item("aud1", {"aud2", "aud3"}))
  lu.assertTrue(utils.has_common_item("aud2", {"aud2", "aud3"}))
  lu.assertTrue(utils.has_common_item({"aud2","aud3","aud4"}, {"aud4", "aud5"}))
  lu.assertFalse(utils.has_common_item({"aud2","aud3","aud4"}, {"aud5", "aud6"}))
end

lu.run()
