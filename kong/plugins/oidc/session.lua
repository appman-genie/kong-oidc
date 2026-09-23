local M = {}

-- Returns the raw (base64-decoded) session secret, or nil when not configured.
-- Second return value is an error string when the configured value is not valid base64.
function M.decode_secret(config)
  if not config.session_secret then
    return nil
  end
  local decoded_session_secret = ngx.decode_base64(config.session_secret)
  if not decoded_session_secret then
    return nil, "session secret could not be decoded"
  end
  return decoded_session_secret
end

function M.configure(config)
  if config.session_secret then
    local decoded_session_secret, err = M.decode_secret(config)
    if not decoded_session_secret then
      kong.log.err("Invalid plugin configuration, " .. err)
      return kong.response.error(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
    -- Kept for backward compat: lua-resty-session reads $session_secret once per worker
    -- (defaults memoized). The per-request source of truth is opts.secret in handler.lua.
    ngx.var.session_secret = decoded_session_secret
  end
end

return M
