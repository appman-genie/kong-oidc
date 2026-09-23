local OidcHandler = {
    VERSION = "1.3.0",
    PRIORITY = 1000,
}
local utils = require("kong.plugins.oidc.utils")
local filter = require("kong.plugins.oidc.filter")
local session = require("kong.plugins.oidc.session")


function OidcHandler:access(config)
  local oidcConfig = utils.get_options(config, ngx)

  -- partial support for plugin chaining: allow skipping requests, where higher priority
  -- plugin has already set the credentials. The 'config.anomyous' approach to define
  -- "and/or" relationship between auth plugins is not utilized
  if oidcConfig.skip_already_auth_requests and kong.client.get_credential() then
    ngx.log(ngx.DEBUG, "OidcHandler ignoring already auth request: " .. ngx.var.request_uri)
    return
  end

  if filter.shouldProcessRequest(oidcConfig) then
    session.configure(config)
    handle(oidcConfig)
  else
    ngx.log(ngx.DEBUG, "OidcHandler ignoring request, path: " .. ngx.var.request_uri)
  end

  ngx.log(ngx.DEBUG, "OidcHandler done")
end

function handle(oidcConfig)
  local response

  if oidcConfig.bearer_jwt_auth_enable then
    response = verify_bearer_jwt(oidcConfig)
    if response then
      utils.setCredentials(response)
      utils.injectGroups(response, oidcConfig.groups_claim)
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response })
      if not oidcConfig.disable_userinfo_header then
        utils.injectUser(response, oidcConfig.userinfo_header_name)
      end
      return
    end
  end

  if oidcConfig.introspection_endpoint then
    response = introspect(oidcConfig)
    if response then
      utils.setCredentials(response)
      utils.injectGroups(response, oidcConfig.groups_claim)
      utils.injectUserId(response)
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response })
      if not oidcConfig.disable_userinfo_header then
        utils.injectUser(response, oidcConfig.userinfo_header_name)
      end
    end
  end

  if response == nil then
    response = make_oidc(oidcConfig)
    if response then
      if response.user or response.id_token then
        -- is there any scenario where lua-resty-openidc would not provide id_token?
        utils.setCredentials(response.user or response.id_token)
      end
      if response.user and response.user[oidcConfig.groups_claim]  ~= nil then
        utils.injectGroups(response.user, oidcConfig.groups_claim)
      elseif response.id_token then
        utils.injectGroups(response.id_token, oidcConfig.groups_claim)
      end
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response.user, response.id_token })
      if (not oidcConfig.disable_userinfo_header
          and response.user) then
        utils.injectUser(response.user, oidcConfig.userinfo_header_name)
        utils.injectGroups(response.user, oidcConfig.groups_claim)
        utils.injectUserId(response.user)
      end
      if (not oidcConfig.disable_access_token_header
          and response.access_token) then
        utils.injectAccessToken(response.access_token, oidcConfig.access_token_header_name, oidcConfig.access_token_as_bearer)
      end
      if (not oidcConfig.disable_id_token_header
          and response.id_token) then
        utils.injectIDToken(response.id_token, oidcConfig.id_token_header_name)
      end
    end
  end
end

function delete_session_mapping(session, sid)
  if session.storage:open(sid) then
    session.storage:destroy(sid)
    ngx.log(ngx.DEBUG, "delete_session_mapping: " .. sid)
  end
end

function set_session_mapping(session, sid, status)
  session.storage:save(sid, 0, status)

  ngx.log(ngx.DEBUG, "set_session_mapping sid: " .. sid)
end

-- KA patch (1.3.0-10): per-instance session isolation.
-- lua-resty-session 3.10 memoizes its defaults (name/secret/cookie/storage) once per worker
-- from nginx $session_* vars, so per-plugin values MUST be passed as start(opts).
-- Only keys that are configured are set; each unset key falls back per-field to the
-- memoized defaults (session.new: opts.name/opts.secret/cookie.samesite; memcache storage
-- resolves host/port/pool/... per-field via `config.X or defaults.X`).
-- Returns nil when nothing is configured so start(nil) is byte-for-byte the 1.3.0-9 path.
local function build_session_opts(oidcConfig)
  local opts = {}

  if oidcConfig.session_name then
    opts.name = oidcConfig.session_name
  end
  if oidcConfig.session_secret_raw then
    opts.secret = oidcConfig.session_secret_raw
  end
  if oidcConfig.session_cookie_samesite then
    opts.cookie = { samesite = oidcConfig.session_cookie_samesite }
  end
  if oidcConfig.session_memcache_prefix then
    -- partial table on purpose: memcache storage falls back per-field to $session_memcache_* defaults
    opts.memcache = { prefix = oidcConfig.session_memcache_prefix }
  end

  if next(opts) == nil then
    return nil
  end
  return opts
end

function make_oidc(oidcConfig)
  ngx.log(ngx.DEBUG, "OidcHandler calling authenticate, requested path: " .. ngx.var.request_uri)
  local unauth_action = oidcConfig.unauth_action
  if unauth_action ~= "auth" then
    -- constant for resty.oidc library
    unauth_action = "deny"
  end

  local current_path = kong.request.get_raw_path()
  local logout_path = oidcConfig.logout_path or "/logout"
  local session = require "resty.session".start(build_session_opts(oidcConfig))

  ngx.log(ngx.DEBUG, "current_path: " .. current_path)

  if current_path == "/back-channel-logout" then
    local body = kong.request.get_body()

    local jwt = require "resty.jwt":load_jwt(body.logout_token)

    ngx.log(ngx.DEBUG, "logout-token: " .. jwt.payload.sid)

    set_session_mapping(session, jwt.payload.sid, "logged_out")

    return kong.response.exit(200, "Success")
  end

  if current_path == logout_path then
    if session.data.id_token then
      if session.data.id_token.sid then
        delete_session_mapping(session, session.data.id_token.sid)
      end
    end
  end

  local res, oidc_err = require("resty.openidc").authenticate(oidcConfig, ngx.var.request_uri, unauth_action, session)

  if session.data.id_token then
    local sid = session.data.id_token.sid
    local status = session.storage:open(sid)

    if status == "logged_out" then
      return ngx.redirect(logout_path)
    end

    if sid then
      if session.data.authenticated then
        ngx.log(ngx.DEBUG, "set-session-mapping: " .. sid)

        set_session_mapping(session, sid, "logged_in")
      else
        ngx.log(ngx.DEBUG, "delete-session-mapping: " .. sid)

        delete_session_mapping(session, sid)
      end
    end
  end

  if oidc_err then
    if oidc_err == 'unauthorized request' then
      return kong.response.error(ngx.HTTP_UNAUTHORIZED)
    else
      if oidcConfig.recovery_page_path then
    	  ngx.log(ngx.DEBUG, "Redirecting to recovery page: " .. oidcConfig.recovery_page_path)
        ngx.redirect(oidcConfig.recovery_page_path)
      end
      return kong.response.error(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
  end

  return res
end

function introspect(oidcConfig)
  if utils.has_bearer_access_token() or oidcConfig.bearer_only == "yes" then
    local res, err
    if oidcConfig.use_jwks == "yes" then
      res, err = require("resty.openidc").bearer_jwt_verify(oidcConfig)
    else
      res, err = require("resty.openidc").introspect(oidcConfig)
    end
    if err then
      if oidcConfig.bearer_only == "yes" then
        ngx.header["WWW-Authenticate"] = 'Bearer realm="' .. oidcConfig.realm .. '",error="' .. err .. '"'
        return kong.response.error(ngx.HTTP_UNAUTHORIZED)
      end
      return nil
    end
    if oidcConfig.validate_scope == "yes" then
      local validScope = false
      if res.scope then
        for scope in res.scope:gmatch("([^ ]+)") do
          if scope == oidcConfig.scope then
            validScope = true
            break
          end
        end
      end
      if not validScope then
        kong.log.err("Scope validation failed")
        return kong.response.error(ngx.HTTP_FORBIDDEN)
      end
    end
    ngx.log(ngx.DEBUG, "OidcHandler introspect succeeded, requested path: " .. ngx.var.request_uri)
    return res
  end
  return nil
end

function verify_bearer_jwt(oidcConfig)
  if not utils.has_bearer_access_token() then
    return nil
  end
  -- setup controlled configuration for bearer_jwt_verify
  local opts = {
    accept_none_alg = false,
    accept_unsupported_alg = false,
    token_signing_alg_values_expected = oidcConfig.bearer_jwt_auth_signing_algs,
    discovery = oidcConfig.discovery,
    timeout = oidcConfig.timeout,
    ssl_verify = oidcConfig.ssl_verify
  }

  local discovery_doc, err = require("resty.openidc").get_discovery_doc(opts)
  if err then
    kong.log.err('Discovery document retrieval for Bearer JWT verify failed')
    return nil
  end

  local allowed_auds = oidcConfig.bearer_jwt_auth_allowed_auds or oidcConfig.client_id

  local jwt_validators = require "resty.jwt-validators"
  jwt_validators.set_system_leeway(120)
  local claim_spec = {
    -- mandatory for id token: iss, sub, aud, exp, iat
    iss = jwt_validators.equals(discovery_doc.issuer),
    sub = jwt_validators.required(),
    aud = function(val) return utils.has_common_item(val, allowed_auds) end,
    exp = jwt_validators.is_not_expired(),
    iat = jwt_validators.required(),
    -- optional validations
    nbf = jwt_validators.opt_is_not_before(),
  }

  local json, err, token = require("resty.openidc").bearer_jwt_verify(opts, claim_spec)
  if err then
    kong.log.err('Bearer JWT verify failed: ' .. err)
    return nil
  end

  return json
end

return OidcHandler
