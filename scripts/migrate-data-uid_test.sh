#!/usr/bin/env bash
# 自动化测试：验证 scripts/migrate-data-uid.sh 在迁移前拒绝重用非空备份目录、
# 数据目录本身及其子目录，并确保原备份内容、属主、权限及原数据目录完全不变。
#
# 用法：sudo ./scripts/migrate-data-uid_test.sh

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[x] 本测试需要 root 权限以验证真实 UID/GID 属主与权限位，请使用 sudo 运行" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MIGRATE_SCRIPT="${SCRIPT_DIR}/migrate-data-uid.sh"
[ -x "$MIGRATE_SCRIPT" ] || { echo "[x] 未找到可执行脚本: $MIGRATE_SCRIPT" >&2; exit 1; }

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

snapshot_single_path() {
  local p="$1"
  local uid gid mode digest
  uid="$(stat -c '%u' "$p")"
  gid="$(stat -c '%g' "$p")"
  mode="$(printf '%04o' "$((8#$(stat -c '%a' "$p")))")"
  if [ -f "$p" ]; then
    digest="$(sha256sum "$p" | awk '{print $1}')"
  else
    digest="-"
  fi
  printf '%s:%s|%s|%s\n' "$uid" "$gid" "$mode" "$digest"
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

setup_fixture_data() {
  local data_dir="$1"
  rm -rf "$data_dir"
  mkdir -p "${data_dir}/traffic/_ca" "${data_dir}/archives/tasks" "${data_dir}/tasks/1" "${data_dir}/empty-sub"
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
  chmod 755 "${data_dir}/tasks" "${data_dir}/tasks/1" "${data_dir}/empty-sub"
  chmod 644 "${data_dir}/tasks/1/file with spaces.txt"
}

cd "$WORK_DIR"
DATA_DIR="${WORK_DIR}/data"
setup_fixture_data "$DATA_DIR"

# ── 用例 1：首次迁移至新备份目录成功 ────────────────────────────────────
BACKUP_1="${WORK_DIR}/backup-first"
"$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$BACKUP_1" >/dev/null
[ -f "${BACKUP_1}/manifest.tsv" ] || fail "首次迁移未生成 manifest.tsv"
[ -f "${BACKUP_1}/data-backup.tar.gz" ] || fail "首次迁移未生成 data-backup.tar.gz"
[ -f "${BACKUP_1}/data-backup.tar.gz.sha256" ] || fail "首次迁移未生成 data-backup.tar.gz.sha256"
pass "用例 1：首次迁移至新 --backup-dir 成功"

# ── 用例 2：第二次迁移复用非空备份目录被拒绝，原备份内容/属主/权限与数据目录完全不变 ─
# 故意调整原备份目录的权限与属主（0750, 10001:10001），以验证脚本绝不会先执行 chmod 700 或覆盖文件
chmod 750 "$BACKUP_1"
chown 10001:10001 "$BACKUP_1"
chown 10001:10001 "${BACKUP_1}/manifest.tsv"
chmod 640 "${BACKUP_1}/manifest.tsv"

# 在数据目录新增一个 root:root 文件，确保本次迁移确实存在待变更条目（to_change > 0）
printf 'new root file\n' > "${DATA_DIR}/tasks/1/new-root.txt"
chown 0:0 "${DATA_DIR}/tasks/1/new-root.txt"
chmod 600 "${DATA_DIR}/tasks/1/new-root.txt"

before_backup1="$(snapshot_tree "$BACKUP_1")"
before_data="$(snapshot_tree "$DATA_DIR")"
before_latest="$(cat "${WORK_DIR}/.artex-uid-migration/LATEST")"

if out="$("$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$BACKUP_1" 2>&1)"; then
  fail "用例 2：复用非空 --backup-dir 应当失败，但脚本返回 0"
fi
echo "$out" | grep -q "备份目录非空" || fail "用例 2：报错信息未提示备份目录非空: $out"

after_backup1="$(snapshot_tree "$BACKUP_1")"
after_data="$(snapshot_tree "$DATA_DIR")"
after_latest="$(cat "${WORK_DIR}/.artex-uid-migration/LATEST")"

assert_eq "用例 2 原备份目录快照（内容/属主/权限）" "$before_backup1" "$after_backup1"
assert_eq "用例 2 数据目录快照" "$before_data" "$after_data"
assert_eq "用例 2 LATEST 指针" "$before_latest" "$after_latest"
pass "用例 2：复用非空 --backup-dir 被拒绝，原备份内容、属主和权限完全不变"

# ── 用例 3：仅包含隐藏文件（dotfile）的非空目录同样被拒绝，内容/属主/权限不变 ──
HIDDEN_BACKUP="${WORK_DIR}/backup-hidden"
mkdir -p "$HIDDEN_BACKUP"
printf 'keep me\n' > "${HIDDEN_BACKUP}/.keep"
chown -R 10001:10001 "$HIDDEN_BACKUP"
chmod 755 "$HIDDEN_BACKUP"
chmod 640 "${HIDDEN_BACKUP}/.keep"

before_hidden="$(snapshot_tree "$HIDDEN_BACKUP")"
before_data="$(snapshot_tree "$DATA_DIR")"

if "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$HIDDEN_BACKUP" >/dev/null 2>&1; then
  fail "用例 3：仅含隐藏文件的非空目录应当被拒绝"
fi

assert_eq "用例 3 隐藏文件目录快照（内容/属主/权限）" "$before_hidden" "$(snapshot_tree "$HIDDEN_BACKUP")"
assert_eq "用例 3 数据目录快照" "$before_data" "$(snapshot_tree "$DATA_DIR")"
pass "用例 3：仅含隐藏文件的非空 --backup-dir 被拒绝且内容/属主/权限不变"

# ── 用例 4：--backup-dir 为数据目录本身、已有空子目录、不存在的嵌套子目录或指向数据树的符号链接 ─
before_data="$(snapshot_tree "$DATA_DIR")"

if out="$("$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$DATA_DIR" 2>&1)"; then
  fail "用例 4a：--backup-dir 为数据目录本身应当被拒绝"
fi
echo "$out" | grep -q "数据目录本身或其子目录" || fail "用例 4a：错误信息不符: $out"
assert_eq "用例 4a 数据目录快照" "$before_data" "$(snapshot_tree "$DATA_DIR")"

if "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "${DATA_DIR}/empty-sub" >/dev/null 2>&1; then
  fail "用例 4b：--backup-dir 为数据目录内已有空子目录应当被拒绝"
fi
assert_eq "用例 4b 数据目录快照（含空子目录权限/属主）" "$before_data" "$(snapshot_tree "$DATA_DIR")"

if "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "${DATA_DIR}/nested/new-backup" >/dev/null 2>&1; then
  fail "用例 4c：--backup-dir 为数据目录内不存在的嵌套子目录应当被拒绝"
fi
[ ! -e "${DATA_DIR}/nested" ] || fail "用例 4c：不应在数据目录内创建 nested 目录"
assert_eq "用例 4c 数据目录快照" "$before_data" "$(snapshot_tree "$DATA_DIR")"

SYMLINK_INTO_DATA="${WORK_DIR}/link-into-data"
ln -s "${DATA_DIR}/via-symlink" "$SYMLINK_INTO_DATA"
if "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$SYMLINK_INTO_DATA" >/dev/null 2>&1; then
  fail "用例 4d：指向数据目录子路径的符号链接应当被拒绝"
fi
[ ! -e "${DATA_DIR}/via-symlink" ] || fail "用例 4d：不应通过符号链接在数据目录内创建子目录"
assert_eq "用例 4d 数据目录快照" "$before_data" "$(snapshot_tree "$DATA_DIR")"
pass "用例 4：数据目录本身、已有/新建子目录及指向数据树的符号链接均被拒绝且零写入"

# ── 用例 5：--backup-dir 指向已存在的普通文件时被拒绝且原文件不变 ──────────
REGULAR_FILE="${WORK_DIR}/existing-file"
printf 'important file\n' > "$REGULAR_FILE"
chown 10001:10001 "$REGULAR_FILE"
chmod 640 "$REGULAR_FILE"
before_file="$(snapshot_single_path "$REGULAR_FILE")"

if "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$REGULAR_FILE" >/dev/null 2>&1; then
  fail "用例 5：--backup-dir 为已存在普通文件时应当被拒绝"
fi
assert_eq "用例 5 原文件快照（内容/属主/权限）" "$before_file" "$(snapshot_single_path "$REGULAR_FILE")"
assert_eq "用例 5 数据目录快照" "$before_data" "$(snapshot_tree "$DATA_DIR")"
pass "用例 5：已存在普通文件作为 --backup-dir 被拒绝且内容/属主/权限不变"

# ── 用例 6：同前缀兄弟目录（${DATA_DIR}-backup）与预先创建的空目录均可正常迁移 ─
SIBLING_BACKUP="${DATA_DIR}-backup"
mkdir -p "$SIBLING_BACKUP"
"$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR" --backup-dir "$SIBLING_BACKUP" >/dev/null
[ -f "${SIBLING_BACKUP}/manifest.tsv" ] || fail "用例 6：同前缀兄弟空目录迁移未生成 manifest.tsv"
[ "$(stat -c '%u:%g' "${DATA_DIR}/tasks/1/new-root.txt")" = "10001:10001" ] || fail "用例 6：新文件未迁移到 10001:10001"
assert_eq "用例 6 原首次备份仍完好不变" "$before_backup1" "$(snapshot_tree "$BACKUP_1")"
pass "用例 6：同前缀兄弟空目录迁移成功且历史备份完好"

# ── 用例 7：确认首次备份仍可正常执行 rollback --restore-files ──────────────
# 恢复首次备份目录权限为 0700/0600 并执行完整回退验证
chmod 700 "$BACKUP_1"
chmod 600 "${BACKUP_1}/manifest.tsv"
"$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR" --backup-dir "$BACKUP_1" --restore-files >/dev/null
[ ! -e "${DATA_DIR}/tasks/1/new-root.txt" ] || fail "用例 7：rollback --restore-files 未恢复到首次迁移前状态"
[ "$(stat -c '%u:%g:%a' "${DATA_DIR}/jwt.key")" = "0:0:600" ] || fail "用例 7：jwt.key 属主或权限未恢复"
pass "用例 7：未被覆盖的原首次备份仍可正常完成 rollback --restore-files"

# ── 用例 8：跨目录回滚保护（依次迁移两个独立目录后，误选备份时两边均不变） ──
CROSS_WORK="${WORK_DIR}/cross-rollback"
mkdir -p "$CROSS_WORK"
chmod 755 "$CROSS_WORK"
DATA_DIR_A="${CROSS_WORK}/data dir A"
DATA_DIR_B="${CROSS_WORK}/data-dir-B"
setup_fixture_data "$DATA_DIR_A"
setup_fixture_data "$DATA_DIR_B"
printf 'distinct-secret-A-0123456789abcdef0123456789abcdef\n' > "${DATA_DIR_A}/jwt.key"
printf 'distinct-secret-B-fedcba9876543210fedcba9876543210\n' > "${DATA_DIR_B}/jwt.key"
printf 'only-in-A\n' > "${DATA_DIR_A}/tasks/1/marker-a.txt"
printf 'only-in-B\n' > "${DATA_DIR_B}/tasks/1/marker-b.txt"
chown 0:0 "${DATA_DIR_A}/jwt.key" "${DATA_DIR_A}/tasks/1/marker-a.txt" \
  "${DATA_DIR_B}/jwt.key" "${DATA_DIR_B}/tasks/1/marker-b.txt"
chmod 600 "${DATA_DIR_A}/jwt.key" "${DATA_DIR_B}/jwt.key"
chmod 644 "${DATA_DIR_A}/tasks/1/marker-a.txt" "${DATA_DIR_B}/tasks/1/marker-b.txt"

(
  cd "$CROSS_WORK"
  "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR_A" >/dev/null
  BACKUP_A="$(cat "${CROSS_WORK}/.artex-uid-migration/LATEST")"
  "$MIGRATE_SCRIPT" migrate --data-dir "$DATA_DIR_B" >/dev/null
  BACKUP_B="$(cat "${CROSS_WORK}/.artex-uid-migration/LATEST")"

  [ "$BACKUP_A" != "$BACKUP_B" ] || fail "用例 8：两次默认迁移不应共用同一备份目录: $BACKUP_A"

  before_a="$(snapshot_tree "$DATA_DIR_A")"
  before_b="$(snapshot_tree "$DATA_DIR_B")"
  before_backup_a="$(snapshot_tree "$BACKUP_A")"
  before_backup_b="$(snapshot_tree "$BACKUP_B")"

  # 8a: 共享 LATEST 指向 B，对 A 执行默认属主回滚应中止且两边均不变
  if out="$("$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_A" 2>&1)"; then
    fail "用例 8a：LATEST 指向 B 时对 A 执行默认 rollback 应当失败"
  fi
  echo "$out" | grep -q "备份归属与目标数据目录不匹配" || fail "用例 8a：报错信息未说明归属不匹配: $out"
  assert_eq "用例 8a 目录 A 快照" "$before_a" "$(snapshot_tree "$DATA_DIR_A")"
  assert_eq "用例 8a 目录 B 快照" "$before_b" "$(snapshot_tree "$DATA_DIR_B")"
  assert_eq "用例 8a 备份 A 快照" "$before_backup_a" "$(snapshot_tree "$BACKUP_A")"
  assert_eq "用例 8a 备份 B 快照" "$before_backup_b" "$(snapshot_tree "$BACKUP_B")"

  # 8b: 共享 LATEST 指向 B，对 A 执行默认 --restore-files 回滚应中止且无暂存/切换残留，两边均不变
  if out="$("$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_A" --restore-files 2>&1)"; then
    fail "用例 8b：LATEST 指向 B 时对 A 执行默认 rollback --restore-files 应当失败"
  fi
  echo "$out" | grep -q "备份归属与目标数据目录不匹配" || fail "用例 8b：报错信息未说明归属不匹配: $out"
  assert_eq "用例 8b 目录 A 快照" "$before_a" "$(snapshot_tree "$DATA_DIR_A")"
  assert_eq "用例 8b 目录 B 快照" "$before_b" "$(snapshot_tree "$DATA_DIR_B")"
  if find "$CROSS_WORK" -maxdepth 1 \( -name '*.pre-rollback.*' -o -name '.*.rollback-stage.*' \) | grep -q .; then
    fail "用例 8b：中止回滚后不应残留暂存或 pre-rollback 目录"
  fi

  # 8c: 显式传入错误的 --backup-dir（将 B 的备份用于 A）同样应中止且两边均不变
  if out="$("$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_A" --backup-dir "$BACKUP_B" --restore-files 2>&1)"; then
    fail "用例 8c：显式传入 B 的备份对 A 执行回滚应当失败"
  fi
  echo "$out" | grep -q "备份归属与目标数据目录不匹配" || fail "用例 8c：报错信息未说明归属不匹配: $out"
  assert_eq "用例 8c 目录 A 快照" "$before_a" "$(snapshot_tree "$DATA_DIR_A")"
  assert_eq "用例 8c 目录 B 快照" "$before_b" "$(snapshot_tree "$DATA_DIR_B")"

  # 8d: 备份目录缺少 meta.env 时应 fail-closed 中止且两边均不变
  NO_META_BACKUP="${CROSS_WORK}/backup-no-meta"
  cp -a "$BACKUP_A" "$NO_META_BACKUP"
  rm -f "${NO_META_BACKUP}/meta.env"
  if out="$("$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_A" --backup-dir "$NO_META_BACKUP" 2>&1)"; then
    fail "用例 8d：缺少 meta.env 的备份应当被拒绝"
  fi
  echo "$out" | grep -q "缺少元数据文件" || fail "用例 8d：报错信息未提示缺少元数据文件: $out"
  assert_eq "用例 8d 目录 A 快照" "$before_a" "$(snapshot_tree "$DATA_DIR_A")"
  assert_eq "用例 8d 目录 B 快照" "$before_b" "$(snapshot_tree "$DATA_DIR_B")"

  # 8e: 显式指定 A 自身对应的备份可正常回滚 A（含路径带空格），同时 B 完全不变
  "$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_A" --backup-dir "$BACKUP_A" >/dev/null
  [ "$(stat -c '%u:%g:%a' "${DATA_DIR_A}/jwt.key")" = "0:0:600" ] || fail "用例 8e：目录 A 属主或权限未正确回滚"
  [ -f "${DATA_DIR_A}/tasks/1/marker-a.txt" ] || fail "用例 8e：目录 A 原文件丢失"
  assert_eq "用例 8e 目录 B 在回滚 A 后应完全不变" "$before_b" "$(snapshot_tree "$DATA_DIR_B")"

  # 8f: 默认 LATEST 仍指向 B，对 B 执行默认回滚可正常成功
  "$MIGRATE_SCRIPT" rollback --data-dir "$DATA_DIR_B" >/dev/null
  [ "$(stat -c '%u:%g:%a' "${DATA_DIR_B}/jwt.key")" = "0:0:600" ] || fail "用例 8f：目录 B 默认回滚失败"
  [ -f "${DATA_DIR_B}/tasks/1/marker-b.txt" ] || fail "用例 8f：目录 B 原文件丢失"
)
pass "用例 8：跨目录默认/显式误选回滚均在改动前中止且两边完全不变，匹配备份可正常回滚"

echo "ALL TESTS PASSED"
