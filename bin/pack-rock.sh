#!/usr/bin/env bash
# pack .all.rock ของ plugin ด้วย luarocks ใน image Kong เดียวกับ PROD (ไม่ต้องมี luarocks บนเครื่อง)
# usage: bin/pack-rock.sh [rockspec]   (default = rockspec เวอร์ชันล่าสุดใน repo)
set -euo pipefail
cd "$(dirname "$0")/.."
SPEC=${1:-$(ls kong-oidc-*.rockspec | sort -V | tail -1)}
IMAGE=${KONG_IMAGE:-public.ecr.aws/docker/library/kong:3.9.1}
mkdir -p dist
docker run --rm --user root -v "$PWD":/src -w /src "$IMAGE" sh -c "
  (command -v zip >/dev/null || (apt-get update -qq && apt-get install -y -qq zip >/dev/null)) &&
  luarocks make --pack-binary-rock --deps-mode=none $SPEC &&
  mv kong-oidc-*.all.rock dist/"
ls -la dist/*.all.rock
echo "→ copy ไป repo kong: cp dist/$(basename "${SPEC%.rockspec}").all.rock ../kong/plugins/ แล้ว bump KONG_PLUGIN_OIDC_VER ใน Dockerfile"
