# session-isolation tests (kong-oidc 1.3.0-10)

unit tests แบบ luajit + stub (ไม่ต้องมี Kong รัน) สำหรับ patch per-instance session isolation

```sh
# handler: build_session_opts / logout_path / schema fields
docker run --rm -v "$PWD":/w -w /w/test/session-isolation public.ecr.aws/docker/library/kong:3.9.1 \
  /usr/local/openresty/luajit/bin/luajit handler_session_opts_test.lua

# memcache storage ของ lua-resty-session 3.10 merge opts ต่อ field (ต้องมีไฟล์ memcache.lua ของ 3.10 ที่ /mclib)
docker run --rm -v <dir-with-memcache.lua>:/mclib -v "$PWD":/w -w /w/test/session-isolation \
  public.ecr.aws/docker/library/kong:3.9.1 /usr/local/openresty/luajit/bin/luajit memcache_partial_opts_test.lua
```
