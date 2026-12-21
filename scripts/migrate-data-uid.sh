#!/usr/bin/env bash
# ARTEX 数据卷 UID/GID 升级迁移、完整性验证与失败回退脚本
#
# 背景：
#   加固后的 Docker 镜像默认以非 root 用户 artex (UID 10001, GID 10001) 运行。
#   docker-compose.yml 将宿主机 ./data 绑定挂载到容器 /app/data，镜像构建阶段的
#   chown 对宿主机已有数据无效；旧版本由 root (0:0) 创建的目录与敏感密钥文件
#   （如 0600 的 jwt.key、0700/0600 的归档与 CA 密钥）在升级后可能不可读或不可写。
#
# 原则：
#   1. 仅变更属主（chown -h，不跟随符号链接），绝不放宽任何文件或目录权限（不执行 chmod 放权）。
#   2. 迁移前自动记录完整元数据与 SHA-256 清单，并生成保留属主与权限的备份归档（0700/0600）。
#   3. 迁移后自动逐项校验文件存在性、类型、UID:GID、原始权限位完全一致、SHA-256 数据完整性、
#      敏感文件权限严格性及目标 UID 读写可用性。
#   4. 迁移或校验任一步骤失败时自动回滚到原始属主；升级后如需人工回退，支持仅回退属主或
#      从已校验备份归档完整恢复数据（--restore-files）。
#
# 用法：
#   sudo ./scripts/migrate-data-uid.sh migrate  [--data-dir ./data] [--uid 10001] [--gid 10001] [--backup-dir DIR] [--dry-run] [--allow-running]
#   sudo ./scripts/migrate-data-uid.sh verify   [--data-dir ./data] [--uid 10001] [--gid 10001] [--manifest FILE | --backup-dir DIR]
#   sudo ./scripts/migrate-data-uid.sh rollback [--data-dir ./data] [--backup-dir DIR] [--restore-files] [--allow-running]

set -euo pipefail

# 确保脚本创建的所有备份目录与清单文件仅对属主可见，避免泄露 jwt.key 等敏感文件。
umask 077

DEFAULT_DATA_DIR="./data"
DEFAULT_UID="10001"
DEFAULT_GID="10001"
DEFAULT_BACKUP_ROOT="./.artex-uid-migration"

info() { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
err()  { printf '[x] %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() {
  cat <<'EOF'
用法:
  migrate-data-uid.sh <migrate|verify|rollback> [选项]

子命令:
  migrate    备份并记录数据完整性清单，在不放宽任何文件权限的前提下将属主迁移到目标 UID:GID，
             随后自动校验完整性；若任一步骤失败则自动回滚属主。
  verify     校验数据目录的 UID:GID、权限位保留情况、SHA-256 完整性、敏感文件权限严格性，
             以及目标 UID 的实际读写探测。
  rollback   从迁移备份清单恢复原始 UID:GID 并复验完整性；加 --restore-files 可从已校验的
             tar 备份完整恢复文件内容与权限。

选项:
  --data-dir DIR      目标数据目录（默认: ./data）
  --uid UID           目标数字 UID（默认: 10001）
  --gid GID           目标数字 GID（默认: 10001）
  --backup-dir DIR    指定备份目录（migrate 默认在 ./.artex-uid-migration/<timestamp> 创建；
                      verify/rollback 默认读取 ./.artex-uid-migration/LATEST）
  --manifest FILE     verify 指定清单文件路径（默认从 --backup-dir/manifest.tsv 读取）
  --dry-run           migrate 仅预览需要变更属主的条目，不修改磁盘
  --restore-files     rollback 从 data-backup.tar.gz 完整恢复文件（默认仅恢复属主并校验）
  --allow-running     跳过 artex 容器运行态检测（仅在确认无写入时使用）
  -h, --help          显示此帮助
EOF
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少必需命令: $1"
}

check_platform_tools() {
  for c in find stat sha256sum tar base64 chown chmod mktemp; do
    require_cmd "$c"
  done
  # 校验 GNU stat 语法支持
  if ! stat -c '%u' / >/dev/null 2>&1; then
    die "当前 stat 不支持 GNU -c 格式（请在 Linux 宿主机或安装 GNU coreutils 后执行）"
  fi
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

normalize_mode() {
  printf '%04o' "$((8#$1))"
}

b64_encode() {
  printf '%s' "$1" | base64 -w 0 2>/dev/null || printf '%s' "$1" | base64 | tr -d '\n'
}

b64_decode() {
  printf '%s' "$1" | base64 -d
}

resolve_abs_path() {
  local p="$1"
  if command -v realpath >/dev/null 2>&1; then
    realpath -m "$p"
  else
    (cd "$(dirname "$p")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$p")")
  fi
}

entry_path() {
  local base="$1" rel="$2"
  if [ "$rel" = "." ]; then
    printf '%s' "$base"
  else
    printf '%s/%s' "$base" "${rel#./}"
  fi
}

is_sensitive_relpath() {
  local rel="$1"
  local name="${rel##*/}"
  case "$name" in
    jwt.key|*.key|mitmproxy-ca.pem)
      return 0
      ;;
  esac
  return 1
}

has_compose_file() {
  local dir="$1"
  [ -f "${dir}/docker-compose.yml" ] \
    || [ -f "${dir}/docker-compose.yaml" ] \
    || [ -f "${dir}/compose.yml" ] \
    || [ -f "${dir}/compose.yaml" ]
}

check_container_stopped() {
  local allow_running="$1"
  local data_dir="${2:-}"
  [ "$allow_running" -eq 1 ] && return 0

  local compose_dir=""
  if has_compose_file "."; then
    compose_dir="."
  elif [ -n "$data_dir" ] && has_compose_file "$(dirname "$data_dir")"; then
    compose_dir="$(dirname "$data_dir")"
  else
    return 0
  fi

  if ! command -v docker >/dev/null 2>&1; then
    die "检测到 Compose 配置文件，但未找到 docker 命令，无法确认 artex 容器是否已停止。为避免并发写入损坏数据已中止操作，原数据目录未被修改；请检查 Docker 环境，或在确认服务已停止后使用 --allow-running。"
  fi

  local compose_err_file compose_err
  compose_err_file="$(mktemp)"
  if ! (cd "$compose_dir" && docker compose version >/dev/null 2>"$compose_err_file"); then
    compose_err="$(tr '\n' ' ' < "$compose_err_file" | sed 's/[[:space:]]*$//')"
    rm -f "$compose_err_file"
    die "检测到 Compose 配置文件，但 docker compose 不可用${compose_err:+ (${compose_err})}，无法确认 artex 容器是否已停止。为避免并发写入损坏数据已中止操作，原数据目录未被修改；请检查 Docker 服务状态与权限，或在确认服务已停止后使用 --allow-running。"
  fi

  local running=""
  if ! running="$(cd "$compose_dir" && docker compose ps -q --status running artex 2>"$compose_err_file")"; then
    compose_err="$(tr '\n' ' ' < "$compose_err_file" | sed 's/[[:space:]]*$//')"
    rm -f "$compose_err_file"
    die "无法查询 artex 容器运行状态（docker compose ps 失败）${compose_err:+: ${compose_err}}。为避免并发写入损坏数据已中止操作，原数据目录未被修改；请检查 Docker 服务状态与权限，或在确认服务已停止后使用 --allow-running。"
  fi
  rm -f "$compose_err_file"

  if [ -n "$running" ]; then
    die "检测到 artex 容器正在运行 (${running})。请先执行 'docker compose stop artex' 停止服务后再迁移或回滚，以免写入竞争损坏数据。"
  fi
}

# 生成清单：每行格式为
# <type>\t<uid>\t<gid>\t<mode4>\t<size>\t<digest>\t<b64_relpath>
generate_manifest() {
  local data_dir="$1" manifest_file="$2"
  : > "$manifest_file"
  chmod 600 "$manifest_file"

  local rel full ftype uid gid raw_mode mode size digest b64
  while IFS= read -r -d '' rel; do
    full="$(entry_path "$data_dir" "$rel")"
    if [ -L "$full" ]; then
      ftype="l"
    elif [ -d "$full" ]; then
      ftype="d"
    elif [ -f "$full" ]; then
      ftype="f"
    else
      ftype="o"
    fi

    uid="$(stat -c '%u' "$full")"
    gid="$(stat -c '%g' "$full")"
    raw_mode="$(stat -c '%a' "$full")"
    mode="$(normalize_mode "$raw_mode")"
    size="$(stat -c '%s' "$full")"

    case "$ftype" in
      f)
        digest="$(sha256sum "$full" | awk '{print $1}')"
        ;;
      l)
        digest="$(readlink "$full" | sha256sum | awk '{print $1}')"
        ;;
      *)
        digest="-"
        ;;
    esac

    b64="$(b64_encode "$rel")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$ftype" "$uid" "$gid" "$mode" "$size" "$digest" "$b64" >> "$manifest_file"
  done < <(cd "$data_dir" && find . -print0 | LC_ALL=C sort -z)
}

check_sensitive_mode() {
  local rel="$1" ftype="$2" mode="$3"
  [ "$ftype" = "f" ] || return 0
  local mode_num=$((8#$mode))
  if is_sensitive_relpath "$rel"; then
    if (( (mode_num & 0077) != 0 )); then
      err "敏感文件权限过宽: ${rel} (mode=${mode}，要求不得包含 group/other 权限位，如 0600)"
      return 1
    fi
  fi
  if (( (mode_num & 0002) != 0 )); then
    err "文件存在全局可写权限 (world-writable): ${rel} (mode=${mode})"
    return 1
  fi
  return 0
}

probe_uid_access() {
  local data_dir="$1" target_uid="$2" target_gid="$3"
  local runner=()
  if [ "$(id -u)" -eq "$target_uid" ] && [ "$(id -g)" -eq "$target_gid" ]; then
    runner=()
  elif [ "$(id -u)" -eq 0 ] && command -v setpriv >/dev/null 2>&1; then
    runner=(setpriv --reuid="$target_uid" --regid="$target_gid" --clear-groups)
  else
    warn "跳过目标 UID (${target_uid}:${target_gid}) 实时读写探测（需要 root + setpriv 或以目标 UID 运行）"
    return 0
  fi

  if ! (cd "$data_dir" && "${runner[@]}" sh -c 'test -r . && test -w . && test -x .'); then
    err "UID ${target_uid}:${target_gid} 无法读写或进入目录: ${data_dir}"
    return 1
  fi

  if [ -f "${data_dir}/jwt.key" ]; then
    if ! (cd "$data_dir" && "${runner[@]}" sh -c 'head -c 1 ./jwt.key >/dev/null'); then
      err "UID ${target_uid}:${target_gid} 无法读取密钥文件: ${data_dir}/jwt.key"
      return 1
    fi
  fi

  if ! (cd "$data_dir" && "${runner[@]}" sh -c '
    p="$(mktemp ./.artex-uid-probe.XXXXXX)" || exit 1
    rm -f "$p"
  '); then
    err "UID ${target_uid}:${target_gid} 无法在 ${data_dir} 创建并清理临时探针文件"
    return 1
  fi

  ok "目标 UID ${target_uid}:${target_gid} 读写与密钥访问探测通过"
  return 0
}

# mode_expect_uid:
#   "target"   -> 校验所有条目属主为 expect_uid:expect_gid
#   "original" -> 校验所有条目属主恢复为清单中记录的原始 uid:gid
verify_against_manifest() {
  local data_dir="$1" manifest_file="$2" uid_mode="$3" expect_uid="${4:-}" expect_gid="${5:-}"
  [ -f "$manifest_file" ] || die "清单文件不存在: $manifest_file"

  local errors=0 checked=0
  local ftype orig_uid orig_gid orig_mode orig_size orig_digest b64 rel full
  local cur_type cur_uid cur_gid cur_mode cur_digest want_uid want_gid

  while IFS=$'\t' read -r ftype orig_uid orig_gid orig_mode orig_size orig_digest b64; do
    [ -n "$ftype" ] || continue
    rel="$(b64_decode "$b64")"
    full="$(entry_path "$data_dir" "$rel")"
    checked=$((checked + 1))

    if [ ! -e "$full" ] && [ ! -L "$full" ]; then
      err "缺少文件/目录: ${rel}"
      errors=$((errors + 1))
      continue
    fi

    if [ -L "$full" ]; then
      cur_type="l"
    elif [ -d "$full" ]; then
      cur_type="d"
    elif [ -f "$full" ]; then
      cur_type="f"
    else
      cur_type="o"
    fi

    if [ "$cur_type" != "$ftype" ]; then
      err "文件类型变化: ${rel} (期望=${ftype}, 实际=${cur_type})"
      errors=$((errors + 1))
      continue
    fi

    cur_uid="$(stat -c '%u' "$full")"
    cur_gid="$(stat -c '%g' "$full")"
    cur_mode="$(normalize_mode "$(stat -c '%a' "$full")")"

    if [ "$uid_mode" = "target" ]; then
      want_uid="$expect_uid"
      want_gid="$expect_gid"
    else
      want_uid="$orig_uid"
      want_gid="$orig_gid"
    fi

    if [ "$cur_uid" != "$want_uid" ] || [ "$cur_gid" != "$want_gid" ]; then
      err "属主不匹配: ${rel} (期望=${want_uid}:${want_gid}, 实际=${cur_uid}:${cur_gid})"
      errors=$((errors + 1))
    fi

    if [ "$cur_type" != "l" ] && [ "$cur_mode" != "$orig_mode" ]; then
      err "权限位发生变化: ${rel} (原始=${orig_mode}, 当前=${cur_mode})"
      errors=$((errors + 1))
    fi

    if ! check_sensitive_mode "$rel" "$cur_type" "$cur_mode"; then
      errors=$((errors + 1))
    fi

    case "$cur_type" in
      f)
        cur_digest="$(sha256sum "$full" | awk '{print $1}')"
        if [ "$cur_digest" != "$orig_digest" ]; then
          err "SHA-256 校验失败: ${rel} (原始=${orig_digest}, 当前=${cur_digest})"
          errors=$((errors + 1))
        fi
        ;;
      l)
        cur_digest="$(readlink "$full" | sha256sum | awk '{print $1}')"
        if [ "$cur_digest" != "$orig_digest" ]; then
          err "符号链接目标变化: ${rel}"
          errors=$((errors + 1))
        fi
        ;;
    esac
  done < "$manifest_file"

  if [ "$errors" -ne 0 ]; then
    err "完整性校验失败：共检查 ${checked} 项，发现 ${errors} 处异常"
    return 1
  fi

  ok "完整性与权限校验通过：共校验 ${checked} 项（SHA-256、文件权限位、属主均符合预期）"
  return 0
}

verify_standalone() {
  local data_dir="$1" expect_uid="$2" expect_gid="$3"
  local errors=0 checked=0
  local rel full cur_type cur_uid cur_gid cur_mode

  while IFS= read -r -d '' rel; do
    full="$(entry_path "$data_dir" "$rel")"
    checked=$((checked + 1))
    if [ -L "$full" ]; then
      cur_type="l"
    elif [ -d "$full" ]; then
      cur_type="d"
    elif [ -f "$full" ]; then
      cur_type="f"
    else
      cur_type="o"
    fi
    cur_uid="$(stat -c '%u' "$full")"
    cur_gid="$(stat -c '%g' "$full")"
    cur_mode="$(normalize_mode "$(stat -c '%a' "$full")")"

    if [ "$cur_uid" != "$expect_uid" ] || [ "$cur_gid" != "$expect_gid" ]; then
      err "属主不匹配: ${rel} (期望=${expect_uid}:${expect_gid}, 实际=${cur_uid}:${cur_gid})"
      errors=$((errors + 1))
    fi

    if ! check_sensitive_mode "$rel" "$cur_type" "$cur_mode"; then
      errors=$((errors + 1))
    fi
  done < <(cd "$data_dir" && find . -print0 | LC_ALL=C sort -z)

  if [ "$errors" -ne 0 ]; then
    err "目录权限与属主审计失败：共检查 ${checked} 项，发现 ${errors} 处异常"
    return 1
  fi
  ok "目录属主与敏感文件权限审计通过：共检查 ${checked} 项"
  return 0
}

restore_ownership_from_manifest() {
  local data_dir="$1" manifest_file="$2"
  local ftype orig_uid orig_gid orig_mode orig_size orig_digest b64 rel full
  local failures=0

  while IFS=$'\t' read -r ftype orig_uid orig_gid orig_mode orig_size orig_digest b64; do
    [ -n "$ftype" ] || continue
    rel="$(b64_decode "$b64")"
    full="$(entry_path "$data_dir" "$rel")"
    if [ -e "$full" ] || [ -L "$full" ]; then
      if ! chown -h "${orig_uid}:${orig_gid}" "$full"; then
        err "恢复属主失败: ${rel} -> ${orig_uid}:${orig_gid}"
        failures=$((failures + 1))
      fi
    fi
  done < "$manifest_file"

  [ "$failures" -eq 0 ]
}

resolve_backup_dir() {
  local backup_dir="$1"
  if [ -n "$backup_dir" ]; then
    printf '%s' "$backup_dir"
    return 0
  fi
  if [ -f "${DEFAULT_BACKUP_ROOT}/LATEST" ]; then
    cat "${DEFAULT_BACKUP_ROOT}/LATEST"
    return 0
  fi
  die "未指定 --backup-dir 且未找到 ${DEFAULT_BACKUP_ROOT}/LATEST"
}

validate_migrate_backup_dir() {
  local data_dir="$1"
  local backup_dir="$2"
  local raw_backup_dir="${3:-$backup_dir}"

  local data_prefix="${data_dir%/}/"
  if [ "$backup_dir" = "$data_dir" ] || [[ "$backup_dir" == "${data_prefix}"* ]]; then
    die "备份目录不能是数据目录本身或其子目录: ${backup_dir}（数据目录: ${data_dir}），以免备份文件被纳入迁移扫描或破坏数据树"
  fi

  if [ -L "$raw_backup_dir" ] && [ ! -e "$raw_backup_dir" ]; then
    die "备份路径是悬空符号链接，拒绝写入: ${raw_backup_dir}"
  fi

  if [ -e "$backup_dir" ] && [ ! -d "$backup_dir" ]; then
    die "备份路径已存在且不是目录，拒绝覆盖: ${backup_dir}"
  fi

  if [ -d "$backup_dir" ]; then
    local existing_entry=""
    if ! existing_entry="$(find "$backup_dir" -mindepth 1 -maxdepth 1 -print -quit)"; then
      die "无法检查备份目录是否为空: ${backup_dir}"
    fi
    if [ -n "$existing_entry" ]; then
      die "备份目录非空，拒绝复用以免覆盖原有回退清单与归档: ${backup_dir}（请指定新的空目录或不传 --backup-dir 以使用独立时间戳目录）"
    fi
  fi
}

read_meta_data_dir() {
  local meta_file="$1"
  [ -f "$meta_file" ] || return 1

  local raw_val="" found=0 line=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      DATA_DIR=*)
        raw_val="${line#DATA_DIR=}"
        found=1
        ;;
    esac
  done < "$meta_file"

  [ "$found" -eq 1 ] && [ -n "$raw_val" ] || return 1

  local parsed=""
  if [[ "$raw_val" == \'*\' ]]; then
    parsed="${raw_val#\'}"
    parsed="${parsed%\'}"
  elif [[ "$raw_val" == \"*\" ]]; then
    parsed="${raw_val#\"}"
    parsed="${parsed%\"}"
  else
    IFS= read parsed <<< "$raw_val" || true
  fi

  [ -n "$parsed" ] || return 1
  printf '%s' "$parsed"
}

validate_rollback_backup_target() {
  local data_dir="$1"
  local backup_dir="$2"
  local meta_file="${backup_dir}/meta.env"

  [ -f "$meta_file" ] || die "备份目录缺少元数据文件，无法确认备份归属，已中止回滚: ${meta_file}（原数据目录未被修改）"

  local recorded_data_dir=""
  if ! recorded_data_dir="$(read_meta_data_dir "$meta_file")" || [ -z "$recorded_data_dir" ]; then
    die "备份元数据缺少或无法解析 DATA_DIR，无法确认备份归属，已中止回滚: ${meta_file}（原数据目录未被修改）"
  fi

  local canonical_recorded=""
  canonical_recorded="$(resolve_abs_path "$recorded_data_dir")"
  if [ "$canonical_recorded" != "$data_dir" ]; then
    die "备份归属与目标数据目录不匹配，已中止回滚以防跨目录误恢复：备份 ${backup_dir} 记录的 DATA_DIR 为 ${canonical_recorded}，当前目标为 ${data_dir}。请使用 --backup-dir 指定对应目录的备份。"
  fi
}

cmd_migrate() {
  local data_dir="$DEFAULT_DATA_DIR"
  local target_uid="$DEFAULT_UID"
  local target_gid="$DEFAULT_GID"
  local backup_dir=""
  local dry_run=0
  local allow_running=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --data-dir)      data_dir="$2"; shift 2 ;;
      --uid)           target_uid="$2"; shift 2 ;;
      --gid)           target_gid="$2"; shift 2 ;;
      --backup-dir)    backup_dir="$2"; shift 2 ;;
      --dry-run)       dry_run=1; shift ;;
      --allow-running) allow_running=1; shift ;;
      -h|--help)       usage; exit 0 ;;
      *)               die "未知参数: $1" ;;
    esac
  done

  is_uint "$target_uid" || die "--uid 必须为非负整数: $target_uid"
  is_uint "$target_gid" || die "--gid 必须为非负整数: $target_gid"
  [ -d "$data_dir" ] || die "数据目录不存在: $data_dir"

  data_dir="$(resolve_abs_path "$data_dir")"

  if [ "$dry_run" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "迁移属主需要 root 权限，请使用 sudo 运行：sudo $0 migrate --data-dir \"$data_dir\" --uid $target_uid --gid $target_gid"
  fi

  if [ "$dry_run" -eq 0 ]; then
    check_container_stopped "$allow_running" "$data_dir"
  fi

  if [ -n "$backup_dir" ]; then
    local raw_backup_dir="$backup_dir"
    backup_dir="$(resolve_abs_path "$backup_dir")"
    validate_migrate_backup_dir "$data_dir" "$backup_dir" "$raw_backup_dir"
  fi

  # 统计待变更条目数
  local total=0 to_change=0 rel full cur_uid cur_gid cur_mode
  while IFS= read -r -d '' rel; do
    full="$(entry_path "$data_dir" "$rel")"
    total=$((total + 1))
    cur_uid="$(stat -c '%u' "$full")"
    cur_gid="$(stat -c '%g' "$full")"
    if [ "$cur_uid" != "$target_uid" ] || [ "$cur_gid" != "$target_gid" ]; then
      to_change=$((to_change + 1))
      if [ "$dry_run" -eq 1 ]; then
        cur_mode="$(normalize_mode "$(stat -c '%a' "$full")")"
        printf '  [dry-run] %s (%s:%s -> %s:%s, mode=%s 保持不变)\n' \
          "$rel" "$cur_uid" "$cur_gid" "$target_uid" "$target_gid" "$cur_mode"
      fi
    fi
  done < <(cd "$data_dir" && find . -print0 | LC_ALL=C sort -z)

  if [ "$dry_run" -eq 1 ]; then
    info "dry-run 完成：共扫描 ${total} 项，需变更属主 ${to_change} 项（不修改任何权限位与文件内容）"
    return 0
  fi

  if [ "$to_change" -eq 0 ]; then
    ok "所有条目（共 ${total} 项）已归属 ${target_uid}:${target_gid}，无需变更属主"
    verify_standalone "$data_dir" "$target_uid" "$target_gid"
    probe_uid_access "$data_dir" "$target_uid" "$target_gid"
    return 0
  fi

  if [ -z "$backup_dir" ]; then
    local ts raw_backup_dir suffix=0
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    raw_backup_dir="${DEFAULT_BACKUP_ROOT}/${ts}"
    while [ -e "$raw_backup_dir" ] || [ -L "$raw_backup_dir" ]; do
      suffix=$((suffix + 1))
      raw_backup_dir="${DEFAULT_BACKUP_ROOT}/${ts}-${suffix}"
    done
    backup_dir="$(resolve_abs_path "$raw_backup_dir")"
    validate_migrate_backup_dir "$data_dir" "$backup_dir" "$raw_backup_dir"
  fi

  mkdir -p "$backup_dir"
  chmod 700 "$backup_dir"
  if [ -d "$DEFAULT_BACKUP_ROOT" ]; then
    chmod 700 "$DEFAULT_BACKUP_ROOT" || true
  fi

  local manifest_file="${backup_dir}/manifest.tsv"
  local archive_file="${backup_dir}/data-backup.tar.gz"
  local archive_sha="${backup_dir}/data-backup.tar.gz.sha256"
  local meta_file="${backup_dir}/meta.env"

  info "记录迁移前元数据与 SHA-256 清单 → ${manifest_file}"
  generate_manifest "$data_dir" "$manifest_file"

  info "创建保留属主与权限的数据备份 → ${archive_file}"
  tar --numeric-owner -p -czf "$archive_file" -C "$data_dir" .
  chmod 600 "$archive_file"
  (cd "$backup_dir" && sha256sum "data-backup.tar.gz" > "data-backup.tar.gz.sha256")
  chmod 600 "$archive_sha"
  (cd "$backup_dir" && sha256sum -c "data-backup.tar.gz.sha256" >/dev/null)
  ok "备份归档校验通过（SHA-256 已写入 ${archive_sha}）"

  cat > "$meta_file" <<EOF
DATA_DIR=$(printf '%q' "$data_dir")
TARGET_UID=${target_uid}
TARGET_GID=${target_gid}
CREATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
  chmod 600 "$meta_file"

  mkdir -p "$DEFAULT_BACKUP_ROOT"
  chmod 700 "$DEFAULT_BACKUP_ROOT"
  printf '%s\n' "$backup_dir" > "${DEFAULT_BACKUP_ROOT}/LATEST"
  chmod 600 "${DEFAULT_BACKUP_ROOT}/LATEST"

  info "开始迁移属主（共 ${to_change}/${total} 项）→ ${target_uid}:${target_gid}（仅 chown -h，不放宽权限）"
  local migrate_ok=1
  local ftype orig_uid orig_gid orig_mode orig_size orig_digest b64
  while IFS=$'\t' read -r ftype orig_uid orig_gid orig_mode orig_size orig_digest b64; do
    [ -n "$ftype" ] || continue
    rel="$(b64_decode "$b64")"
    full="$(entry_path "$data_dir" "$rel")"
    if [ "$orig_uid" != "$target_uid" ] || [ "$orig_gid" != "$target_gid" ]; then
      if ! chown -h "${target_uid}:${target_gid}" "$full"; then
        err "chown -h 失败: ${rel}"
        migrate_ok=0
        break
      fi
    fi
  done < "$manifest_file"

  if [ "$migrate_ok" -eq 1 ]; then
    info "执行迁移后数据完整性、权限位与目标 UID 访问验证…"
    if ! verify_against_manifest "$data_dir" "$manifest_file" "target" "$target_uid" "$target_gid"; then
      migrate_ok=0
    elif ! probe_uid_access "$data_dir" "$target_uid" "$target_gid"; then
      migrate_ok=0
    fi
  fi

  if [ "$migrate_ok" -ne 1 ]; then
    warn "迁移或校验失败，正在自动回滚到原始属主…"
    if restore_ownership_from_manifest "$data_dir" "$manifest_file" \
      && verify_against_manifest "$data_dir" "$manifest_file" "original"; then
      ok "自动回滚完成，原始属主、权限位与数据完整性已恢复"
    else
      err "自动回滚未完全成功，请使用备份归档手动恢复: $0 rollback --data-dir \"$data_dir\" --backup-dir \"$backup_dir\" --restore-files"
    fi
    exit 1
  fi

  ok "迁移完成！备份与清单已保存在: ${backup_dir}"
  info "如需回退属主：sudo $0 rollback --data-dir \"$data_dir\" --backup-dir \"$backup_dir\""
  info "如需回退并恢复备份文件：sudo $0 rollback --data-dir \"$data_dir\" --backup-dir \"$backup_dir\" --restore-files"
}

cmd_verify() {
  local data_dir="$DEFAULT_DATA_DIR"
  local target_uid="$DEFAULT_UID"
  local target_gid="$DEFAULT_GID"
  local backup_dir=""
  local manifest_file=""

  while [ $# -gt 0 ]; do
    case "$1" in
      --data-dir)   data_dir="$2"; shift 2 ;;
      --uid)        target_uid="$2"; shift 2 ;;
      --gid)        target_gid="$2"; shift 2 ;;
      --backup-dir) backup_dir="$2"; shift 2 ;;
      --manifest)   manifest_file="$2"; shift 2 ;;
      -h|--help)    usage; exit 0 ;;
      *)            die "未知参数: $1" ;;
    esac
  done

  is_uint "$target_uid" || die "--uid 必须为非负整数: $target_uid"
  is_uint "$target_gid" || die "--gid 必须为非负整数: $target_gid"
  [ -d "$data_dir" ] || die "数据目录不存在: $data_dir"
  data_dir="$(resolve_abs_path "$data_dir")"

  if [ -z "$manifest_file" ]; then
    if [ -n "$backup_dir" ]; then
      backup_dir="$(resolve_abs_path "$backup_dir")"
      if [ -f "${backup_dir}/meta.env" ]; then
        local recorded_dir=""
        if recorded_dir="$(read_meta_data_dir "${backup_dir}/meta.env")" && [ -n "$recorded_dir" ]; then
          recorded_dir="$(resolve_abs_path "$recorded_dir")"
          if [ "$recorded_dir" != "$data_dir" ]; then
            die "备份归属与目标数据目录不匹配：备份 ${backup_dir} 记录的 DATA_DIR 为 ${recorded_dir}，当前目标为 ${data_dir}"
          fi
        fi
      fi
      manifest_file="${backup_dir}/manifest.tsv"
    elif [ -f "${DEFAULT_BACKUP_ROOT}/LATEST" ]; then
      local latest_dir="" latest_recorded=""
      latest_dir="$(cat "${DEFAULT_BACKUP_ROOT}/LATEST")"
      if [ -f "${latest_dir}/manifest.tsv" ]; then
        if [ -f "${latest_dir}/meta.env" ] \
          && latest_recorded="$(read_meta_data_dir "${latest_dir}/meta.env")" \
          && [ -n "$latest_recorded" ]; then
          latest_recorded="$(resolve_abs_path "$latest_recorded")"
          if [ "$latest_recorded" = "$data_dir" ]; then
            manifest_file="${latest_dir}/manifest.tsv"
          else
            warn "LATEST 备份 (${latest_dir}) 归属 ${latest_recorded}，与目标目录 ${data_dir} 不一致，跳过该清单"
          fi
        else
          manifest_file="${latest_dir}/manifest.tsv"
        fi
      fi
    fi
  fi

  if [ -n "$manifest_file" ] && [ -f "$manifest_file" ]; then
    info "使用清单 ${manifest_file} 校验数据完整性、权限位与属主…"
    verify_against_manifest "$data_dir" "$manifest_file" "target" "$target_uid" "$target_gid"
  else
    warn "未提供迁移清单，仅执行属主与敏感文件权限审计（不含历史 SHA-256 对比）"
    verify_standalone "$data_dir" "$target_uid" "$target_gid"
  fi

  probe_uid_access "$data_dir" "$target_uid" "$target_gid"
}

cmd_rollback() {
  local data_dir="$DEFAULT_DATA_DIR"
  local backup_dir=""
  local restore_files=0
  local allow_running=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --data-dir)      data_dir="$2"; shift 2 ;;
      --backup-dir)    backup_dir="$2"; shift 2 ;;
      --restore-files) restore_files=1; shift ;;
      --allow-running) allow_running=1; shift ;;
      -h|--help)       usage; exit 0 ;;
      *)               die "未知参数: $1" ;;
    esac
  done

  [ "$(id -u)" -eq 0 ] || die "回滚属主/恢复备份需要 root 权限，请使用 sudo 运行"
  data_dir="$(resolve_abs_path "$data_dir")"
  check_container_stopped "$allow_running" "$data_dir"

  backup_dir="$(resolve_backup_dir "$backup_dir")"
  backup_dir="$(resolve_abs_path "$backup_dir")"

  validate_rollback_backup_target "$data_dir" "$backup_dir"

  local manifest_file="${backup_dir}/manifest.tsv"
  local archive_file="${backup_dir}/data-backup.tar.gz"
  local archive_sha="${backup_dir}/data-backup.tar.gz.sha256"

  [ -f "$manifest_file" ] || die "未找到备份清单: $manifest_file"

  if [ "$restore_files" -eq 1 ]; then
    [ -f "$archive_file" ] || die "未找到备份归档: $archive_file"
    [ -f "$archive_sha" ] || die "未找到备份归档校验文件: $archive_sha"

    info "校验备份归档 SHA-256…"
    (cd "$backup_dir" && sha256sum -c "data-backup.tar.gz.sha256" >/dev/null)
    ok "备份归档 SHA-256 校验通过"

    local parent_dir base_name stage_dir failed_copy ts
    parent_dir="$(dirname "$data_dir")"
    base_name="$(basename "$data_dir")"
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    stage_dir="$(mktemp -d "${parent_dir}/.${base_name}.rollback-stage.XXXXXX")"
    chmod 700 "$stage_dir"

    info "解压备份归档至暂存目录并保留原始属主与权限…"
    if ! tar --numeric-owner -p -xzf "$archive_file" -C "$stage_dir"; then
      rm -rf "$stage_dir"
      die "解压备份归档失败"
    fi

    info "校验暂存目录内容与迁移前清单一致性…"
    if ! verify_against_manifest "$stage_dir" "$manifest_file" "original"; then
      rm -rf "$stage_dir"
      die "备份解压结果未通过完整性校验，已中止替换以保护当前数据"
    fi

    failed_copy="${parent_dir}/${base_name}.pre-rollback.${ts}"
    if [ -e "$data_dir" ]; then
      mv "$data_dir" "$failed_copy"
    fi
    if ! mv "$stage_dir" "$data_dir"; then
      if [ -e "$failed_copy" ]; then
        mv "$failed_copy" "$data_dir" || true
      fi
      die "切换回滚目录失败，已恢复原目录"
    fi

    ok "已从备份完整恢复 ${data_dir}（原目录已保留在 ${failed_copy} 供排查）"
  else
    [ -d "$data_dir" ] || die "数据目录不存在: $data_dir"
    info "根据清单 ${manifest_file} 恢复原始属主（不修改权限位与文件内容）…"
    restore_ownership_from_manifest "$data_dir" "$manifest_file" || die "恢复属主过程中发生错误"
  fi

  info "复验回滚后的原始属主、权限位与 SHA-256 完整性…"
  verify_against_manifest "$data_dir" "$manifest_file" "original"
  ok "回滚验证完成！如需回退镜像版本，请在 .env 设置旧版 ARTEX_TAG 后执行 docker compose up -d artex"
}

main() {
  check_platform_tools
  if [ $# -lt 1 ]; then
    usage
    exit 1
  fi
  local subcmd="$1"
  shift
  case "$subcmd" in
    migrate)  cmd_migrate "$@" ;;
    verify)   cmd_verify "$@" ;;
    rollback) cmd_rollback "$@" ;;
    -h|--help) usage ;;
    *)        die "未知子命令: $subcmd（可用: migrate | verify | rollback）" ;;
  esac
}

main "$@"
