local filter = require("kong.plugins.oidc.filter")
local lu = require("luaunit")

TestFilter = require("test.unit.base_case"):extend()

function TestFilter:setUp()
  TestFilter.super:setUp()
  _G.ngx = {
    var = {
      uri = ""
    }
  }
end

function TestFilter:tearDown()
  TestFilter.super:tearDown()
end

local config =  {
  filters = {  "^/pattern1$","^/pattern2$"}
}

function TestFilter:testIgnoreRequestWhenMatchingPattern1()
  ngx.var.uri = "/pattern1"
  lu.assertFalse(filter.shouldProcessRequest(config))
end

function TestFilter:testIgnoreRequestWhenMatchingPattern2()
  ngx.var.uri = "/pattern2"
  lu.assertFalse(filter.shouldProcessRequest(config))
end

function TestFilter:testProcesseRequestWhenNoMatch()
  ngx.var.uri = "/not_matching"
  lu.assertTrue(filter.shouldProcessRequest(config))
end

function TestFilter:testLiteralFilterMatchesPathAndPathsBelow()
  local literal = { filters = { "/health", "/static/" } }
  for _, uri in ipairs({ "/health", "/health/", "/health/live", "/static/", "/static/app.js" }) do
    ngx.var.uri = uri
    lu.assertFalse(filter.shouldProcessRequest(literal), uri)
  end
end

function TestFilter:testLiteralFilterIsNotMatchedElsewhereInThePath()
  local literal = { filters = { "/health", "/static/" } }
  for _, uri in ipairs({ "/api/v2/case-keeper/cases;/health", "/api/health", "/healthz", "/health;x",
                         "/health.json", "/static", "/staticx/app.js", "/api/static/app.js" }) do
    ngx.var.uri = uri
    lu.assertTrue(filter.shouldProcessRequest(literal), uri)
  end
end

function TestFilter:testLiteralFilterHasNoPatternCharacters()
  local literal = { filters = { "/my-path", "/a.b", "/%d" } }
  ngx.var.uri = "/my-path"
  lu.assertFalse(filter.shouldProcessRequest(literal))
  for _, uri in ipairs({ "/mypath", "/myyypath", "/aXb", "/1" }) do
    ngx.var.uri = uri
    lu.assertTrue(filter.shouldProcessRequest(literal), uri)
  end
end

function TestFilter:testProcessRequestWhenTheyAreNoFiltersNil()
  ngx.var.uri = "/pattern1"
  config.filters= nil
  lu.assertTrue(filter.shouldProcessRequest(config))
end

function TestFilter:testProcessRequestWhenTheyAreNoFiltersEmpty()
  ngx.var.uri = "/pattern1"
  config.filters= {}
  lu.assertTrue(filter.shouldProcessRequest(config))
end


lu.run()
