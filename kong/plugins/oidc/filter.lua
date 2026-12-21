local M = {}

-- A filter starting with "^" is a Lua pattern, used as written.
-- Any other filter is a literal path: it matches that path and the paths below it,
-- "/health" matches "/health" and "/health/live", not "/healthz", "/health;x" or "/api/health".
local function matches(uri, filter)
  if filter:sub(1, 1) == "^" then
    return string.find(uri, filter) ~= nil
  end
  if uri == filter then
    return true
  end
  local prefix = filter:sub(-1) == "/" and filter or filter .. "/"
  return uri:sub(1, #prefix) == prefix
end

local function shouldIgnoreRequest(filters)
  if (filters) then
    local uri = ngx.var.uri
    for _, filter in ipairs(filters) do
      if matches(uri, filter) then return true end
    end
  end
  return false
end

function M.shouldProcessRequest(config)
  return not shouldIgnoreRequest(config.filters)
end

return M
