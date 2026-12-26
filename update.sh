#!/usr/bin/env bash
# ARTEX 更新脚本：① Docker 更新（拉新镜像重建）  ② 本地编译更新（重建二进制）
# 与 install.sh 对应：install 负责首次落地，update 负责升级到新版本。
# DB 迁移无需手动执行——artex 每次启动都会幂等重跑 schema.sql（含 ADD COLUMN/CREATE
# INDEX IF NOT EXISTS），所以“重启即迁移”。数据（pgdata 卷、auditdata 卷、./data、./skills）不受影响。
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a=""; read -rp "$p${d:+ [$d]}: " a || true; echo "${a:-$d}"; }

TARGET_NONROOT_UID="10001"
TARGET_NONROOT_GID="10001"
TARGET_NONROOT_UID_GID="${TARGET_NONROOT_UID}:${TARGET_NONROOT_GID}"
MIGRATE_DATA_UID=0

usage(){
  cat <<'EOF'
用法: ./update.sh [选项]

选项:
  --migrate-data-uid  显式选择在确认目标镜像以 UID/GID 10001:10001 运行后，
                      停止 artex 并通过 scripts/migrate-data-uid.sh 迁移 ./data 属主。
                      若目标镜像不可用或运行身份不是 10001:10001，将直接中止，
                      保持旧服务与 ./data 目录不变。
  -h, --help          显示此帮助信息
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --migrate-data-uid)
      MIGRATE_DATA_UID=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "未知参数: $1（使用 --help 查看用法）"
      ;;
  esac
done

# 从 docker compose config 规范化 YAML 中提取 services.artex 的指定顶层字段（image / user）
extract_compose_artex_field(){
  local compose_yaml="$1"
  local field="$2"
  awk -v field="$field" '
    /^services:[[:space:]]*$/ { in_services=1; next }
    in_services && /^[^[:space:]]/ { in_services=0; in_artex=0 }
    in_services && /^  artex:[[:space:]]*$/ { in_artex=1; next }
    in_artex && /^  [^[:space:]]/ { in_artex=0 }
    in_artex && $0 ~ ("^    " field ":[[:space:]]*") {
      val=$0
      sub("^    " field ":[[:space:]]*", "", val)
      sub(/[[:space:]]*$/, "", val)
      gsub(/^["'\'']|["'\'']$/, "", val)
      print val
      exit
    }
  ' <<< "$compose_yaml"
}

# 确认目标镜像存在并解析其实际运行身份（uid:gid）；无法确认时返回非零
resolve_target_image_uid_gid(){
  local target_image="$1"
  local compose_user="${2:-}"
  local image_user effective_user probed

  if ! image_user="$(docker image inspect --format '{{.Config.User}}' "$target_image" 2>/dev/null)"; then
    return 1
  fi

  image_user="$(printf '%s' "$image_user" | tr -d '[:space:]')"
  compose_user="$(printf '%s' "$compose_user" | tr -d '[:space:]')"
  effective_user="${compose_user:-$image_user}"

  case "$effective_user" in
    ""|"0"|"0:0"|"root"|"root:root"|"root:0"|"0:root")
      printf '0:0\n'
      return 0
      ;;
  esac

  if [[ "$effective_user" =~ ^[0-9]+:[0-9]+$ ]]; then
    printf '%s\n' "$effective_user"
    return 0
  fi

  if [ -n "$compose_user" ]; then
    if ! probed="$(docker run --rm --user "$compose_user" --entrypoint sh "$target_image" -c 'printf "%s:%s\n" "$(id -u)" "$(id -g)"' 2>/dev/null)"; then
      return 1
    fi
  else
    if ! probed="$(docker run --rm --entrypoint sh "$target_image" -c 'printf "%s:%s\n" "$(id -u)" "$(id -g)"' 2>/dev/null)"; then
      return 1
    fi
  fi

  probed="$(printf '%s' "$probed" | tr -d '[:space:]')"
  if [[ "$probed" =~ ^[0-9]+:[0-9]+$ ]]; then
    printf '%s\n' "$probed"
    return 0
  fi
  return 1
}

# 检查指定目录下是否存在非目标 uid:gid 的条目。
# 返回值：
#   0 = 检查完成，全部条目均匹配目标 uid:gid（未发现不匹配项）
#   1 = 发现至少一个不匹配项
#   2 = 检查失败（如无权限进入子目录、I/O 错误等；详情写入 DATA_UID_CHECK_ERR）
DATA_UID_CHECK_ERR=""
check_data_dir_uid_gid(){
  local dir="$1"
  local expected_uid="$2"
  local expected_gid="$3"
  local err_file out rc=0

  DATA_UID_CHECK_ERR=""
  if ! err_file="$(mktemp)"; then
    DATA_UID_CHECK_ERR="无法创建临时文件以记录 find 错误输出"
    return 2
  fi

  if out="$(find "$dir" \( ! -uid "$expected_uid" -o ! -gid "$expected_gid" \) -print -quit 2>"$err_file")"; then
    rc=0
  else
    rc=$?
  fi

  if [ "$rc" -ne 0 ]; then
    DATA_UID_CHECK_ERR="$(tr '\n' ' ' < "$err_file" | sed 's/[[:space:]]*$//')"
    rm -f "$err_file"
    return 2
  fi
  rm -f "$err_file"

  if [ -n "$out" ]; then
    return 1
  fi
  return 0
}

run_data_uid_migration(){
  [ -x ./scripts/migrate-data-uid.sh ] \
    || die "未找到可执行迁移脚本 ./scripts/migrate-data-uid.sh，已中止升级，原服务仍在运行且 ./data 未被修改"

  info "停止 artex 容器并执行数据卷属主迁移（保留原权限、自动备份并校验 SHA-256）…"
  if ! docker compose stop artex; then
    die "停止 artex 容器失败，已中止升级与数据迁移，./data 未被修改；请检查 Docker 服务状态与权限后重试"
  fi
  if [ "$(id -u)" -eq 0 ]; then
    ./scripts/migrate-data-uid.sh migrate --data-dir ./data
  else
    command -v sudo >/dev/null 2>&1 || die "迁移 ./data 属主需要 root 权限，请以 root 或 sudo 运行 ./scripts/migrate-data-uid.sh migrate --data-dir ./data"
    sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data
  fi
}

# ── 可选：同步仓库到最新代码（compose/脚本/本地编译源码都靠它更新）───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "非 git 工作副本，跳过 git pull"; return; }
  [ "$(ask '拉取最新代码 (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull 未能快进（本地有改动或分支分叉）——请手动处理后重试，本次沿用当前代码"
  fi
}

# ── ① Docker 更新 ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "未检测到 docker / docker compose，请先用 ./install.sh 安装部署"
  [ -f .env ] || die "未找到 .env，请先运行 ./install.sh 完成首次部署"

  local env_backup=""
  restore_env(){
    if [ -n "$env_backup" ] && [ -f "$env_backup" ]; then
      cp -p "$env_backup" .env
      rm -f "$env_backup"
      env_backup=""
    fi
  }
  cleanup_env_backup(){
    if [ -n "$env_backup" ] && [ -f "$env_backup" ]; then
      rm -f "$env_backup"
      env_backup=""
    fi
  }
  trap cleanup_env_backup RETURN

  # 可选：升级到指定版本 tag（不填则沿用 .env 中的 ARTEX_TAG，缺省为 latest）
  local tag; tag="$(ask '目标镜像 tag（回车沿用 .env / latest）' '')"
  if [ -n "$tag" ]; then
    env_backup="$(mktemp)"
    cp -p .env "$env_backup"
    if grep -q '^ARTEX_TAG=' .env; then
      sed -i.bak "s|^ARTEX_TAG=.*|ARTEX_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nARTEX_TAG=%s\n' "$tag" >> .env
    fi
    ok "已将 ARTEX_TAG 设为 ${tag}"
  fi

  # 1) 先拉取目标镜像，再检查其运行身份——在目标版本与运行身份确认之前，
  #    绝不停止现有服务，也绝不修改宿主机 ./data 目录。
  #    只动 artex：postgres 是固定的 16-alpine，不需要跟着升级（拉它纯属浪费带宽，
  #    且大版本变动还会有兼容风险）。artex 声明了 depends_on postgres，所以带服务名
  #    up 时若 pg 没起会自动拉起，已在跑的则原样保留、不重建。
  info "拉取新镜像（仅 artex）…"
  if ! docker compose pull artex; then
    restore_env
    die "拉取 artex 目标镜像失败，已中止升级，原服务仍在运行且 ./data 未被修改；请检查镜像配置、ARTEX_TAG 与网络后重试"
  fi

  local compose_yaml="" target_image="" compose_user="" target_uid_gid=""
  if ! compose_yaml="$(docker compose config 2>/dev/null)"; then
    restore_env
    die "无法解析 docker compose config，已中止升级，原服务仍在运行且 ./data 未被修改"
  fi
  target_image="$(extract_compose_artex_field "$compose_yaml" "image")"
  compose_user="$(extract_compose_artex_field "$compose_yaml" "user")"
  if [ -z "$target_image" ]; then
    restore_env
    die "无法从 docker compose config 确认 artex 目标镜像名称，已中止升级，原服务仍在运行且 ./data 未被修改"
  fi

  if ! target_uid_gid="$(resolve_target_image_uid_gid "$target_image" "$compose_user")"; then
    restore_env
    die "目标镜像 ${target_image} 不可用或无法确认其运行身份，已中止升级，原服务仍在运行且 ./data 未被修改"
  fi
  info "已确认目标镜像 ${target_image} 的运行身份为 UID:GID ${target_uid_gid}"

  # 2) 仅在目标镜像可用且运行身份已确认的前提下，将宿主机 ./data 迁移保留为明确选择的步骤。
  local migrated=0
  if [ "$MIGRATE_DATA_UID" -eq 1 ]; then
    if [ "$target_uid_gid" != "$TARGET_NONROOT_UID_GID" ]; then
      restore_env
      die "目标镜像 ${target_image} 的运行身份为 ${target_uid_gid}，与非 root 迁移目标 ${TARGET_NONROOT_UID_GID} 不匹配；已中止升级，原服务仍在运行且 ./data 未被修改"
    fi
    if [ -d ./data ]; then
      local check_rc=0
      check_data_dir_uid_gid ./data "$TARGET_NONROOT_UID" "$TARGET_NONROOT_GID" || check_rc=$?
      case "$check_rc" in
        0)
          info "./data 全部条目已归属 ${TARGET_NONROOT_UID_GID}，无需迁移"
          ;;
        1)
          run_data_uid_migration
          migrated=1
          ;;
        *)
          restore_env
          die "检查 ./data 属主失败（无法确认目录内是否仍有非 ${TARGET_NONROOT_UID_GID} 属主文件），已中止升级，原服务与设置均保持不变。${DATA_UID_CHECK_ERR:+错误详情：${DATA_UID_CHECK_ERR}。}请以具有完整读取权限的用户（如 sudo）重试"
          ;;
      esac
    fi
  elif [ -d ./data ]; then
    if [ "$target_uid_gid" = "$TARGET_NONROOT_UID_GID" ]; then
      local check_rc=0
      check_data_dir_uid_gid ./data "$TARGET_NONROOT_UID" "$TARGET_NONROOT_GID" || check_rc=$?
      case "$check_rc" in
        0)
          ;;
        1)
          warn "目标镜像 ${target_image} 以非 root 身份 (${TARGET_NONROOT_UID_GID}) 运行，但 ./data 仍包含非 ${TARGET_NONROOT_UID_GID} 属主的历史文件。"
          warn "为保护现有服务与数据，脚本不会自动修改 ./data 属主。"
          if [ "$(ask "确认停止 artex 并将 ./data 属主迁移为 ${TARGET_NONROOT_UID_GID}（保留原权限、自动备份并校验）? (y/n)" n)" = y ]; then
            run_data_uid_migration
            migrated=1
          else
            restore_env
            info "如需手动迁移，请依次执行："
            info "  docker compose stop artex"
            info "  sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data"
            info "  docker compose up -d artex"
            die "未确认迁移 ./data 属主，已中止升级，原服务仍在运行且 ./data 未被修改（也可在确认后运行 ./update.sh --migrate-data-uid）"
          fi
          ;;
        *)
          restore_env
          die "检查 ./data 属主失败（无法确认目录内是否仍有非 ${TARGET_NONROOT_UID_GID} 属主文件），已中止升级，原服务与设置均保持不变。${DATA_UID_CHECK_ERR:+错误详情：${DATA_UID_CHECK_ERR}。}请以具有完整读取权限的用户（如 sudo）重试"
          ;;
      esac
    elif [ "$target_uid_gid" != "0:0" ]; then
      local target_uid="${target_uid_gid%%:*}"
      local target_gid="${target_uid_gid##*:}"
      local check_rc=0
      check_data_dir_uid_gid ./data "$target_uid" "$target_gid" || check_rc=$?
      case "$check_rc" in
        0)
          ;;
        1)
          restore_env
          die "目标镜像 ${target_image} 的运行身份为 ${target_uid_gid}，与 ./data 现有属主不匹配且非本仓库非 root 目标 ${TARGET_NONROOT_UID_GID}；已中止升级，原服务仍在运行且 ./data 未被修改"
          ;;
        *)
          restore_env
          die "检查 ./data 属主失败（无法确认目录内是否全部匹配目标运行身份 ${target_uid_gid}），已中止升级，原服务与设置均保持不变。${DATA_UID_CHECK_ERR:+错误详情：${DATA_UID_CHECK_ERR}。}请以具有完整读取权限的用户（如 sudo）重试"
          ;;
      esac
    fi
  fi

  info "重建并启动（artex 重启时自动迁移 schema）…"
  docker compose up -d artex
  ok "更新完成 → http://localhost:8787"
  info "查看日志：docker compose logs -f artex"
  if [ "$migrated" -eq 1 ]; then
    info "若升级后需要回退数据卷属主或恢复备份：sudo ./scripts/migrate-data-uid.sh rollback --data-dir ./data"
  fi
  info "清理旧镜像（可选）：docker image prune -f"
}

# ── ② 本地编译更新 ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "未检测到 Go（>=1.26）：https://go.dev/dl/"
  [ -f config.json ] || warn "未找到 config.json——若首次部署请改用 ./install.sh"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "重建前端静态产物…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "重新编译内嵌单二进制…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "未检测到 npm：编译**不内嵌前端**的后端（前端需另跑 npm run dev）"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "编译完成 → ./artex"
  warn "请重启正在运行的 artex 进程以生效（重启时会自动迁移 schema）"
}

echo "=============================="
echo "  ARTEX 更新"
echo "  1) Docker 更新（拉新镜像重建）"
echo "  2) 本地更新（go 重新编译）"
echo "=============================="
case "$(ask '选择' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "无效选择" ;;
esac
