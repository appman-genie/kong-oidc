local M = {}

-- Filters are Lua patterns. An unanchored pattern would match anywhere in the
-- path (e.g. "/health" would also match "/api/secret;/health"), so every filter
-- is anchored to the start of the URI. Use "$" for an exact match.
local function anchor(pattern)
  if pattern:sub(1, 1) == "^" then
    return pattern
  end
  return "^" .. pattern
end

local function shouldIgnoreRequest(patterns)
  if (patterns) then
    for _, pattern in ipairs(patterns) do
      local isMatching = not (string.find(ngx.var.uri, anchor(pattern)) == nil)
      if (isMatching) then return true end
    end
  end
  return false
end

function M.shouldProcessRequest(config)
  return not shouldIgnoreRequest(config.filters)
end

return M
