#!/usr/bin/env bash
# 自动化测试：验证 update.sh 在目标镜像不可用、运行身份不匹配或未明确选择迁移时，
# 均不会停止旧服务，也不会修改宿主机 ./data 目录与 .env；仅在确认目标镜像可用且
# 运行身份为 10001:10001 并经用户明确选择迁移后，才按序停服、迁移并启动新服务。
#
# 用法：sudo ./scripts/update_test.sh

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[x] 本测试需要 root 权限以验证真实 UID/GID 属主与权限位，请使用 sudo 运行" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -x "${REPO_ROOT}/update.sh" ] || { echo "[x] 未找到可执行脚本: ${REPO_ROOT}/update.sh" >&2; exit 1; }
[ -x "${REPO_ROOT}/scripts/migrate-data-uid.sh" ] || { echo "[x] 未找到可执行脚本: ${REPO_ROOT}/scripts/migrate-data-uid.sh" >&2; exit 1; }

WORK_DIR="$(mktemp -d)"
chmod 755 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

fail() {
  echo "[FAIL] $*" >&2
  exit 1
}

pass() {
  echo "[PASS] $*"
}

assert_eq() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" != "$actual" ]; then
    echo "[FAIL] ${label} 不一致" >&2
    echo "--- expected ---" >&2
    printf '%s\n' "$expected" >&2
    echo "--- actual ---" >&2
    printf '%s\n' "$actual" >&2
    exit 1
  fi
}

assert_log_not_contains() {
  local label="$1" log_file="$2" pattern="$3"
  if [ -f "$log_file" ] && grep -Eq "$pattern" "$log_file"; then
    echo "[FAIL] ${label}：不应执行匹配 '${pattern}' 的命令，实际调用记录如下：" >&2
    cat "$log_file" >&2
    exit 1
  fi
}

assert_log_contains() {
  local label="$1" log_file="$2" pattern="$3"
  if [ ! -f "$log_file" ] || ! grep -Eq "$pattern" "$log_file"; then
    echo "[FAIL] ${label}：缺少匹配 '${pattern}' 的命令，实际调用记录如下：" >&2
    [ -f "$log_file" ] && cat "$log_file" >&2 || echo "(empty)" >&2
    exit 1
  fi
}

# 记录目录下每个条目（含目录本身）的 type|uid:gid|mode4|sha256_or_target|relpath
snapshot_tree() {
  local dir="$1"
  local rel full ftype uid gid mode digest
  while IFS= read -r -d '' rel; do
    if [ "$rel" = "." ]; then
      full="$dir"
    else
      full="${dir}/${rel#./}"
    fi
    if [ -L "$full" ]; then
      ftype="l"
      digest="$(readlink "$full" | sha256sum | awk '{print $1}')"
    elif [ -d "$full" ]; then
      ftype="d"
      digest="-"
    elif [ -f "$full" ]; then
      ftype="f"
      digest="$(sha256sum "$full" | awk '{print $1}')"
    else
      ftype="o"
      digest="-"
    fi
    uid="$(stat -c '%u' "$full")"
    gid="$(stat -c '%g' "$full")"
    mode="$(printf '%04o' "$((8#$(stat -c '%a' "$full")))")"
    printf '%s|%s:%s|%s|%s|%s\n' "$ftype" "$uid" "$gid" "$mode" "$digest" "$rel"
  done < <(cd "$dir" && find . -print0 | LC_ALL=C sort -z)
}

setup_case_dir() {
  local case_dir="$1"
  rm -rf "$case_dir"
  mkdir -p "${case_dir}/scripts" "${case_dir}/mockbin"
  cp -p "${REPO_ROOT}/update.sh" "${case_dir}/update.sh"
  cp -p "${REPO_ROOT}/scripts/migrate-data-uid.sh" "${case_dir}/scripts/migrate-data-uid.sh"
  cp -p "${REPO_ROOT}/docker-compose.yml" "${case_dir}/docker-compose.yml"
  cat > "${case_dir}/.env" <<'EOF'
POSTGRES_PASSWORD=testpass
ARTEX_TAG=v0.3.3
EOF

  local data_dir="${case_dir}/data"
  mkdir -p "${data_dir}/traffic/_ca" "${data_dir}/archives/tasks" "${data_dir}/tasks/1"
  printf '0123456789abcdef0123456789abcdef0123456789abcdef\n' > "${data_dir}/jwt.key"
  printf 'PRIVATE-CA-KEY-CONTENT\n' > "${data_dir}/traffic/_ca/mitmproxy-ca.pem"
  printf 'archived payload\n' > "${data_dir}/archives/tasks/run-1.tar"
  printf 'space file content\n' > "${data_dir}/tasks/1/file with spaces.txt"
  ln -s "file with spaces.txt" "${data_dir}/tasks/1/latest-link"

  chown -R 0:0 "$data_dir"
  chmod 750 "$data_dir"
  chmod 600 "${data_dir}/jwt.key"
  chmod 600 "${data_dir}/traffic/_ca/mitmproxy-ca.pem"
  chmod 700 "${data_dir}/archives" "${data_dir}/archives/tasks"
  chmod 600 "${data_dir}/archives/tasks/run-1.tar"
  chmod 755 "${data_dir}/tasks" "${data_dir}/tasks/1"
  chmod 644 "${data_dir}/tasks/1/file with spaces.txt"

  cat > "${case_dir}/mockbin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
LOG_FILE="${MOCK_DOCKER_LOG:?}"
STATE_FILE="${MOCK_SERVICE_STATE:?}"
printf '%s\n' "$*" >> "$LOG_FILE"

if [ "${1:-}" = "compose" ]; then
  shift
  case "${1:-}" in
    version)
      echo "Docker Compose version v5.8.1-mock"
      exit 0
      ;;
    pull)
      if [ "${MOCK_PULL_FAIL:-0}" = "1" ]; then
        echo "Error response from daemon: manifest unknown" >&2
        exit 1
      fi
      exit 0
      ;;
    config)
      if [ "${MOCK_CONFIG_FAIL:-0}" = "1" ]; then
        echo "invalid compose config" >&2
        exit 1
      fi
      local_tag="latest"
      if [ -f .env ] && grep -q '^ARTEX_TAG=' .env; then
        local_tag="$(grep '^ARTEX_TAG=' .env | tail -n 1 | cut -d= -f2-)"
      fi
      cat <<YAML
name: artex
services:
  artex:
    image: ${MOCK_COMPOSE_IMAGE:-autumn27/artex}:${local_tag}
${MOCK_COMPOSE_USER_LINE:-}
  postgres:
    image: postgres:16-alpine
YAML
      exit 0
      ;;
    stop)
      if [ "${MOCK_STOP_FAIL:-0}" = "1" ]; then
        echo "permission denied stopping artex" >&2
        exit 1
      fi
      printf 'stopped\n' > "$STATE_FILE"
      exit 0
      ;;
    ps)
      if [ "$(cat "$STATE_FILE" 2>/dev/null || echo running)" = "running" ]; then
        echo "artex-container-id"
      fi
      exit 0
      ;;
    up)
      printf 'running-new\n' > "$STATE_FILE"
      exit 0
      ;;
  esac
fi

if [ "${1:-}" = "image" ] && [ "${2:-}" = "inspect" ]; then
  if [ "${MOCK_INSPECT_FAIL:-0}" = "1" ]; then
    echo "Error: No such image" >&2
    exit 1
  fi
  printf '%s\n' "${MOCK_IMAGE_USER:-}"
  exit 0
fi

if [ "${1:-}" = "run" ]; then
  if [ "${MOCK_RUN_FAIL:-0}" = "1" ]; then
    echo "Error: cannot run probe container" >&2
    exit 1
  fi
  printf '%s\n' "${MOCK_IMAGE_UID_GID:-}"
  exit 0
fi

echo "unexpected docker command: $*" >&2
exit 1
EOF
  chmod +x "${case_dir}/mockbin/docker"
  printf 'running\n' > "${case_dir}/service.state"
}

# ── 用例 1：目标镜像拉取失败（目标不可用）时，旧服务保持运行，./data 与 .env 均不变 ──
CASE1="${WORK_DIR}/case1"
setup_case_dir "$CASE1"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE1}/data")"
SNAP_ENV_BEFORE="$(cat "${CASE1}/.env")"
set +e
OUT="$(cd "$CASE1" && PATH="${CASE1}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE1}/docker.log" \
  MOCK_SERVICE_STATE="${CASE1}/service.state" \
  MOCK_PULL_FAIL=1 \
  ./update.sh --migrate-data-uid <<< $'1\nv9.9.9-missing\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 1：目标镜像不可用时应返回非零退出码"
assert_eq "用例 1：服务状态应保持 running" "running" "$(cat "${CASE1}/service.state")"
assert_log_not_contains "用例 1：不应停止旧服务" "${CASE1}/docker.log" '^compose stop'
assert_log_not_contains "用例 1：不应重建启动服务" "${CASE1}/docker.log" '^compose up'
assert_eq "用例 1：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE1}/data")"
assert_eq "用例 1：.env 应回滚为原值" "$SNAP_ENV_BEFORE" "$(cat "${CASE1}/.env")"
[ ! -e "${CASE1}/.artex-uid-migration" ] || fail "用例 1：不应生成 .artex-uid-migration"
pass "用例 1：目标镜像不可用（pull 失败）时，旧服务仍在运行且 ./data 与 .env 均不变"

# ── 用例 2：目标镜像 inspect 不可用时，旧服务与 ./data 均不变 ───────────────────────
CASE2="${WORK_DIR}/case2"
setup_case_dir "$CASE2"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE2}/data")"
set +e
OUT="$(cd "$CASE2" && PATH="${CASE2}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE2}/docker.log" \
  MOCK_SERVICE_STATE="${CASE2}/service.state" \
  MOCK_INSPECT_FAIL=1 \
  ./update.sh <<< $'1\n\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 2：docker image inspect 失败时应返回非零退出码"
assert_eq "用例 2：服务状态应保持 running" "running" "$(cat "${CASE2}/service.state")"
assert_log_not_contains "用例 2：不应停止旧服务" "${CASE2}/docker.log" '^compose stop'
assert_log_not_contains "用例 2：不应重建启动服务" "${CASE2}/docker.log" '^compose up'
assert_eq "用例 2：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE2}/data")"
[ ! -e "${CASE2}/.artex-uid-migration" ] || fail "用例 2：不应生成 .artex-uid-migration"
pass "用例 2：目标镜像 inspect 不可用时，旧服务与 ./data 均不变"

# ── 用例 3：显式选择 --migrate-data-uid，但上游镜像运行身份为 root（0:0 不匹配 10001:10001）──
CASE3="${WORK_DIR}/case3"
setup_case_dir "$CASE3"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE3}/data")"
set +e
OUT="$(cd "$CASE3" && PATH="${CASE3}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE3}/docker.log" \
  MOCK_SERVICE_STATE="${CASE3}/service.state" \
  MOCK_COMPOSE_IMAGE="autumn27/artex" \
  MOCK_IMAGE_USER="" \
  ./update.sh --migrate-data-uid <<< $'1\n\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 3：身份不匹配（0:0 != 10001:10001）时应返回非零退出码"
assert_eq "用例 3：服务状态应保持 running" "running" "$(cat "${CASE3}/service.state")"
assert_log_not_contains "用例 3：不应停止旧服务" "${CASE3}/docker.log" '^compose stop'
assert_log_not_contains "用例 3：不应重建启动服务" "${CASE3}/docker.log" '^compose up'
assert_eq "用例 3：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE3}/data")"
[ ! -e "${CASE3}/.artex-uid-migration" ] || fail "用例 3：不应生成 .artex-uid-migration"
pass "用例 3：--migrate-data-uid 下目标镜像为上游 root（0:0）身份不匹配时，旧服务与 ./data 均不变"

# ── 用例 4：目标镜像为其他非 root 身份（1000:1000），默认升级同样身份不匹配，旧服务与 ./data 均不变 ─
CASE4="${WORK_DIR}/case4"
setup_case_dir "$CASE4"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE4}/data")"
set +e
OUT="$(cd "$CASE4" && PATH="${CASE4}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE4}/docker.log" \
  MOCK_SERVICE_STATE="${CASE4}/service.state" \
  MOCK_COMPOSE_IMAGE="custom/artex" \
  MOCK_IMAGE_USER="appuser" \
  MOCK_IMAGE_UID_GID="1000:1000" \
  ./update.sh <<< $'1\n\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 4：目标镜像身份 1000:1000 与 ./data 不匹配时应返回非零退出码"
assert_eq "用例 4：服务状态应保持 running" "running" "$(cat "${CASE4}/service.state")"
assert_log_not_contains "用例 4：不应停止旧服务" "${CASE4}/docker.log" '^compose stop'
assert_log_not_contains "用例 4：不应重建启动服务" "${CASE4}/docker.log" '^compose up'
assert_eq "用例 4：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE4}/data")"
[ ! -e "${CASE4}/.artex-uid-migration" ] || fail "用例 4：不应生成 .artex-uid-migration"
pass "用例 4：目标镜像身份为非预期非 root（1000:1000）时，旧服务与 ./data 均不变"

# ── 用例 5：目标镜像确认为 10001:10001，但默认运行未确认迁移（直接回车取默认 n）时，旧服务与 ./data 均不变 ─
CASE5="${WORK_DIR}/case5"
setup_case_dir "$CASE5"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE5}/data")"
set +e
OUT="$(cd "$CASE5" && PATH="${CASE5}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE5}/docker.log" \
  MOCK_SERVICE_STATE="${CASE5}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh <<< $'1\n\n\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 5：未明确确认迁移（默认 n）时应中止并返回非零退出码"
assert_eq "用例 5：服务状态应保持 running" "running" "$(cat "${CASE5}/service.state")"
assert_log_not_contains "用例 5：不应停止旧服务" "${CASE5}/docker.log" '^compose stop'
assert_log_not_contains "用例 5：不应重建启动服务" "${CASE5}/docker.log" '^compose up'
assert_eq "用例 5：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE5}/data")"
[ ! -e "${CASE5}/.artex-uid-migration" ] || fail "用例 5：不应生成 .artex-uid-migration"
pass "用例 5：目标镜像为 10001:10001 但未明确确认迁移时，旧服务与 ./data 均不变"

# ── 用例 6：默认升级且目标镜像仍为上游 root（0:0）时，不修改 ./data 属主，正常完成上游升级 ─
CASE6="${WORK_DIR}/case6"
setup_case_dir "$CASE6"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE6}/data")"
(cd "$CASE6" && PATH="${CASE6}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE6}/docker.log" \
  MOCK_SERVICE_STATE="${CASE6}/service.state" \
  MOCK_COMPOSE_IMAGE="autumn27/artex" \
  MOCK_IMAGE_USER="" \
  ./update.sh <<< $'1\n\n' >/dev/null)
assert_log_not_contains "用例 6：上游 root 升级不应预先 stop 做迁移" "${CASE6}/docker.log" '^compose stop'
assert_log_contains "用例 6：应先 pull 再 up" "${CASE6}/docker.log" '^compose pull artex$'
assert_log_contains "用例 6：应启动新容器" "${CASE6}/docker.log" '^compose up -d artex$'
assert_eq "用例 6：./data 属主、权限与内容必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE6}/data")"
[ ! -e "${CASE6}/.artex-uid-migration" ] || fail "用例 6：不应生成 .artex-uid-migration"
pass "用例 6：上游 root 镜像默认升级不修改 ./data 属主，正常拉取并启动"

# ── 用例 7：目标镜像可用且确认为 10001:10001，显式 --migrate-data-uid 时先拉取验身份再停服迁移启动 ─
CASE7="${WORK_DIR}/case7"
setup_case_dir "$CASE7"
JWT_SHA_BEFORE="$(sha256sum "${CASE7}/data/jwt.key" | awk '{print $1}')"
(cd "$CASE7" && PATH="${CASE7}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE7}/docker.log" \
  MOCK_SERVICE_STATE="${CASE7}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh --migrate-data-uid <<< $'1\n\n' >/dev/null)

# 验证顺序：pull -> image inspect -> run probe -> stop -> up
PULL_LINE="$(grep -n '^compose pull artex$' "${CASE7}/docker.log" | head -n 1 | cut -d: -f1)"
STOP_LINE="$(grep -n '^compose stop artex$' "${CASE7}/docker.log" | head -n 1 | cut -d: -f1)"
UP_LINE="$(grep -n '^compose up -d artex$' "${CASE7}/docker.log" | head -n 1 | cut -d: -f1)"
[ -n "$PULL_LINE" ] && [ -n "$STOP_LINE" ] && [ -n "$UP_LINE" ] || fail "用例 7：缺少 pull/stop/up 调用"
[ "$PULL_LINE" -lt "$STOP_LINE" ] || fail "用例 7：必须先 pull 再 stop（pull=${PULL_LINE}, stop=${STOP_LINE}）"
[ "$STOP_LINE" -lt "$UP_LINE" ] || fail "用例 7：必须先 stop 再 up（stop=${STOP_LINE}, up=${UP_LINE}）"

assert_eq "用例 7：jwt.key 属主应迁移为 10001:10001" "10001:10001" "$(stat -c '%u:%g' "${CASE7}/data/jwt.key")"
assert_eq "用例 7：jwt.key 权限应保持 0600" "0600" "$(printf '%04o' "$((8#$(stat -c '%a' "${CASE7}/data/jwt.key")))")"
assert_eq "用例 7：jwt.key SHA-256 应完全不变" "$JWT_SHA_BEFORE" "$(sha256sum "${CASE7}/data/jwt.key" | awk '{print $1}')"
assert_eq "用例 7：服务状态应为 running-new" "running-new" "$(cat "${CASE7}/service.state")"
pass "用例 7：目标镜像确认为 10001:10001 且显式 --migrate-data-uid 时按序拉取、校验身份、停服迁移并启动"

# ── 用例 8：镜像运行身份探测失败（无法确认身份）时，旧服务与 ./data 均不变 ──────────
CASE8="${WORK_DIR}/case8"
setup_case_dir "$CASE8"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE8}/data")"
set +e
OUT="$(cd "$CASE8" && PATH="${CASE8}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE8}/docker.log" \
  MOCK_SERVICE_STATE="${CASE8}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_RUN_FAIL=1 \
  ./update.sh --migrate-data-uid <<< $'1\n\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 8：无法探测镜像运行身份时应返回非零退出码"
assert_eq "用例 8：服务状态应保持 running" "running" "$(cat "${CASE8}/service.state")"
assert_log_not_contains "用例 8：不应停止旧服务" "${CASE8}/docker.log" '^compose stop'
assert_log_not_contains "用例 8：不应重建启动服务" "${CASE8}/docker.log" '^compose up'
assert_eq "用例 8：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE8}/data")"
[ ! -e "${CASE8}/.artex-uid-migration" ] || fail "用例 8：不应生成 .artex-uid-migration"
pass "用例 8：镜像运行身份无法确认（probe 失败）时，旧服务与 ./data 均不变"

# ── 用例 9：交互模式下明确输入 y 确认迁移，且目标镜像为 10001:10001 时成功完成迁移与启动 ─
CASE9="${WORK_DIR}/case9"
setup_case_dir "$CASE9"
JWT_SHA_BEFORE="$(sha256sum "${CASE9}/data/jwt.key" | awk '{print $1}')"
(cd "$CASE9" && PATH="${CASE9}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE9}/docker.log" \
  MOCK_SERVICE_STATE="${CASE9}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh <<< $'1\n\ny\n' >/dev/null)
assert_eq "用例 9：jwt.key 属主应迁移为 10001:10001" "10001:10001" "$(stat -c '%u:%g' "${CASE9}/data/jwt.key")"
assert_eq "用例 9：jwt.key 权限应保持 0600" "0600" "$(printf '%04o' "$((8#$(stat -c '%a' "${CASE9}/data/jwt.key")))")"
assert_eq "用例 9：jwt.key SHA-256 应完全不变" "$JWT_SHA_BEFORE" "$(sha256sum "${CASE9}/data/jwt.key" | awk '{print $1}')"
assert_eq "用例 9：服务状态应为 running-new" "running-new" "$(cat "${CASE9}/service.state")"
pass "用例 9：目标镜像确认为 10001:10001 且交互明确输入 y 时按序停服迁移并启动"

# ── 用例 10：--migrate-data-uid 下 ./data 含 10001:10001 0700 不可进入子目录（内含 0:0 密钥）时，检查失败应中止并保留原服务与 .env ─
CASE10="${WORK_DIR}/case10"
setup_case_dir "$CASE10"
rm -rf "${CASE10}/data"
mkdir -p "${CASE10}/data/archives"
printf '0123456789abcdef0123456789abcdef0123456789abcdef\n' > "${CASE10}/data/archives/jwt.key"
chown -R 1000:1000 "$CASE10"
chown 10001:10001 "${CASE10}/data" "${CASE10}/data/archives"
chown 0:0 "${CASE10}/data/archives/jwt.key"
chmod 755 "${CASE10}/data"
chmod 700 "${CASE10}/data/archives"
chmod 600 "${CASE10}/data/archives/jwt.key"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE10}/data")"
SNAP_ENV_BEFORE="$(cat "${CASE10}/.env")"
set +e
OUT="$(cd "$CASE10" && setpriv --reuid=1000 --regid=1000 --clear-groups \
  env PATH="${CASE10}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE10}/docker.log" \
  MOCK_SERVICE_STATE="${CASE10}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh --migrate-data-uid <<< $'1\nv9.9.9-perm1\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 10：find ./data 权限不足失败时应返回非零退出码"
printf '%s\n' "$OUT" | grep -q '检查 ./data 属主失败' || fail "用例 10：应输出检查失败提示，实际输出：${OUT}"
if printf '%s\n' "$OUT" | grep -q '无需迁移'; then
  fail "用例 10：检查失败时绝不能误报无需迁移，实际输出：${OUT}"
fi
assert_eq "用例 10：服务状态应保持 running" "running" "$(cat "${CASE10}/service.state")"
assert_log_not_contains "用例 10：不应停止旧服务" "${CASE10}/docker.log" '^compose stop'
assert_log_not_contains "用例 10：不应重建启动服务" "${CASE10}/docker.log" '^compose up'
assert_eq "用例 10：.env 应回滚为原值" "$SNAP_ENV_BEFORE" "$(cat "${CASE10}/.env")"
assert_eq "用例 10：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE10}/data")"
[ ! -e "${CASE10}/.artex-uid-migration" ] || fail "用例 10：不应生成 .artex-uid-migration"
pass "用例 10：--migrate-data-uid 下 0700 子目录无法读取时中止，保留原服务、.env 与 ./data"

# ── 用例 11：默认模式（10001:10001）下 ./data 本身为 10001:10001 0700（内含 0:0 密钥）导致检查失败时，应中止并保留原服务与 .env ─
CASE11="${WORK_DIR}/case11"
setup_case_dir "$CASE11"
rm -rf "${CASE11}/data"
mkdir -p "${CASE11}/data"
printf '0123456789abcdef0123456789abcdef0123456789abcdef\n' > "${CASE11}/data/jwt.key"
chown -R 1000:1000 "$CASE11"
chown 10001:10001 "${CASE11}/data"
chown 0:0 "${CASE11}/data/jwt.key"
chmod 700 "${CASE11}/data"
chmod 600 "${CASE11}/data/jwt.key"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE11}/data")"
SNAP_ENV_BEFORE="$(cat "${CASE11}/.env")"
set +e
OUT="$(cd "$CASE11" && setpriv --reuid=1000 --regid=1000 --clear-groups \
  env PATH="${CASE11}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE11}/docker.log" \
  MOCK_SERVICE_STATE="${CASE11}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh <<< $'1\nv9.9.9-perm2\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 11：默认模式下 find ./data 权限不足失败时应返回非零退出码"
printf '%s\n' "$OUT" | grep -q '检查 ./data 属主失败' || fail "用例 11：应输出检查失败提示，实际输出：${OUT}"
assert_eq "用例 11：服务状态应保持 running" "running" "$(cat "${CASE11}/service.state")"
assert_log_not_contains "用例 11：不应停止旧服务" "${CASE11}/docker.log" '^compose stop'
assert_log_not_contains "用例 11：不应重建启动服务" "${CASE11}/docker.log" '^compose up'
assert_eq "用例 11：.env 应回滚为原值" "$SNAP_ENV_BEFORE" "$(cat "${CASE11}/.env")"
assert_eq "用例 11：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE11}/data")"
[ ! -e "${CASE11}/.artex-uid-migration" ] || fail "用例 11：不应生成 .artex-uid-migration"
pass "用例 11：默认模式（10001:10001）下 0700 ./data 无法读取时中止，保留原服务、.env 与 ./data"

# ── 用例 12：其他非 root 身份（1000:1000）下 ./data/restricted 为 1000:1000 0700（内含 0:0 密钥）导致检查失败时，应中止并保留原服务与 .env ─
CASE12="${WORK_DIR}/case12"
setup_case_dir "$CASE12"
rm -rf "${CASE12}/data"
mkdir -p "${CASE12}/data/restricted"
printf '0123456789abcdef0123456789abcdef0123456789abcdef\n' > "${CASE12}/data/restricted/jwt.key"
chown -R 2000:2000 "$CASE12"
chown 1000:1000 "${CASE12}/data" "${CASE12}/data/restricted"
chown 0:0 "${CASE12}/data/restricted/jwt.key"
chmod 755 "${CASE12}/data"
chmod 700 "${CASE12}/data/restricted"
chmod 600 "${CASE12}/data/restricted/jwt.key"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE12}/data")"
SNAP_ENV_BEFORE="$(cat "${CASE12}/.env")"
set +e
OUT="$(cd "$CASE12" && setpriv --reuid=2000 --regid=2000 --clear-groups \
  env PATH="${CASE12}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE12}/docker.log" \
  MOCK_SERVICE_STATE="${CASE12}/service.state" \
  MOCK_COMPOSE_IMAGE="custom/artex" \
  MOCK_IMAGE_USER="appuser" \
  MOCK_IMAGE_UID_GID="1000:1000" \
  ./update.sh <<< $'1\nv9.9.9-perm3\n' 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || fail "用例 12：其他非 root 身份下 find ./data 权限不足失败时应返回非零退出码"
printf '%s\n' "$OUT" | grep -q '检查 ./data 属主失败' || fail "用例 12：应输出检查失败提示，实际输出：${OUT}"
assert_eq "用例 12：服务状态应保持 running" "running" "$(cat "${CASE12}/service.state")"
assert_log_not_contains "用例 12：不应停止旧服务" "${CASE12}/docker.log" '^compose stop'
assert_log_not_contains "用例 12：不应重建启动服务" "${CASE12}/docker.log" '^compose up'
assert_eq "用例 12：.env 应回滚为原值" "$SNAP_ENV_BEFORE" "$(cat "${CASE12}/.env")"
assert_eq "用例 12：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE12}/data")"
[ ! -e "${CASE12}/.artex-uid-migration" ] || fail "用例 12：不应生成 .artex-uid-migration"
pass "用例 12：其他非 root 身份（1000:1000）下 0700 子目录无法读取时中止，保留原服务、.env 与 ./data"

# ── 用例 13：正向对照——./data 完整可读且全部已归属 10001:10001 时，报告无需迁移并正常更新启动 ─
CASE13="${WORK_DIR}/case13"
setup_case_dir "$CASE13"
chown -R 10001:10001 "${CASE13}/data"
SNAP_DATA_BEFORE="$(snapshot_tree "${CASE13}/data")"
OUT="$(cd "$CASE13" && PATH="${CASE13}/mockbin:${PATH}" \
  MOCK_DOCKER_LOG="${CASE13}/docker.log" \
  MOCK_SERVICE_STATE="${CASE13}/service.state" \
  MOCK_COMPOSE_IMAGE="creep-crow/artex" \
  MOCK_IMAGE_USER="artex" \
  MOCK_IMAGE_UID_GID="10001:10001" \
  ./update.sh --migrate-data-uid <<< $'1\n\n' 2>&1)"
printf '%s\n' "$OUT" | grep -q '无需迁移' || fail "用例 13：完整扫描确认全部归属 10001:10001 时应报告无需迁移，实际输出：${OUT}"
assert_log_not_contains "用例 13：无需迁移时不应 stop" "${CASE13}/docker.log" '^compose stop'
assert_log_contains "用例 13：应正常启动新容器" "${CASE13}/docker.log" '^compose up -d artex$'
assert_eq "用例 13：./data 必须完全不变" "$SNAP_DATA_BEFORE" "$(snapshot_tree "${CASE13}/data")"
assert_eq "用例 13：服务状态应为 running-new" "running-new" "$(cat "${CASE13}/service.state")"
[ ! -e "${CASE13}/.artex-uid-migration" ] || fail "用例 13：无需迁移时不应生成 .artex-uid-migration"
pass "用例 13：./data 完整可读且全部已归属 10001:10001 时确认无需迁移并正常更新启动"

echo "ALL UPDATE TESTS PASSED"
