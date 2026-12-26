#!/bin/sh
# ARTEX 守护启动脚本（Linux / macOS / Docker ENTRYPOINT）
#
# 用法：
#   ./start.sh                       前台运行（Ctrl-C 停止）
#   nohup ./start.sh >artex.log 2>&1 &   后台常驻
#   ./start.sh -addr :9000           额外参数原样透传给 artex
#
# 它只做一件事：把 artex 跑起来，进程退出后按退出码决定要不要再拉起。
#
#   0      用户正常停止        → 退出循环
#   75     程序请求重启        → 立刻重跑（页面点了"一键更新"或"回滚"）
#   其他   崩溃                → 退避后重跑（1→2→4…最多 60 秒）
#
# 刻意不在这里做下载、SHA256 校验或换装：那些逻辑在 sh 和 bat 上要写两套，
# 而它们恰恰是最不能出错的一环——一旦换上跑不起来的二进制，本脚本会忠实地
# 反复拉起它，用户只能上机器手工救。所以校验/换装全部留在 Go 里（selfupdate 包），
# 由 artex 自己在启动时完成，脚本保持傻瓜化。
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] 找不到可执行文件 $BIN" >&2; exit 1; }

# 解析数据目录（与 cmd/artex/main.go 默认值一致：可执行文件同级 ./data，可被 -data/--data 覆盖）
resolve_data_dir() {
	dir="./data"
	while [ $# -gt 0 ]; do
		case "$1" in
			-data|--data)
				if [ $# -ge 2 ]; then
					dir="$2"
					shift 2
					continue
				fi
				;;
			-data=*|--data=*)
				dir="${1#*=}"
				;;
		esac
		shift
	done
	printf '%s' "$dir"
}

# 启动前权限预检：若数据目录已存在（例如 Docker 挂载了旧版 root 创建的 ./data），
# 在进入守护循环前快速失败并给出明确的迁移命令，避免无限崩溃重试或静默丢失旧 jwt.key。
preflight_data_dir() {
	data_dir="$1"
	[ -e "$data_dir" ] || return 0

	uid_gid="$(id -u):$(id -g)"
	if [ ! -d "$data_dir" ] || [ ! -r "$data_dir" ] || [ ! -w "$data_dir" ] || [ ! -x "$data_dir" ]; then
		echo "[artex] 数据目录 $data_dir 当前对用户 ($uid_gid) 不可读写。" >&2
		echo "[artex] 若刚从旧版 root 容器升级到非 root (UID/GID 10001)，请在宿主机停止容器后执行：" >&2
		echo "[artex]   sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data" >&2
		echo "[artex] （该脚本会保留原文件权限、自动备份并校验 SHA-256，切勿使用 chmod 777 放宽权限）" >&2
		exit 1
	fi

	if [ -e "$data_dir/jwt.key" ] && [ ! -r "$data_dir/jwt.key" ]; then
		echo "[artex] 密钥文件 $data_dir/jwt.key 当前对用户 ($uid_gid) 不可读，已中止启动以防覆盖旧密钥。" >&2
		echo "[artex] 请在宿主机停止容器后执行属主迁移（保留 0600 权限）：" >&2
		echo "[artex]   sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data" >&2
		exit 1
	fi

	for sub in tasks transcripts traffic archives audit; do
		sub_path="$data_dir/$sub"
		if [ -d "$sub_path" ]; then
			if [ ! -r "$sub_path" ] || [ ! -w "$sub_path" ] || [ ! -x "$sub_path" ]; then
				echo "[artex] 数据子目录 $sub_path 当前对用户 ($uid_gid) 不可读写。" >&2
				echo "[artex] 请在宿主机停止容器后执行属主迁移：" >&2
				echo "[artex]   sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data" >&2
				exit 1
			fi
		fi
	done

	legacy_audit="$data_dir/audit/export-redaction-audit.jsonl"
	if [ -e "$legacy_audit" ] && [ ! -r "$legacy_audit" ]; then
		echo "[artex] 历史导出脱敏审计日志 $legacy_audit 当前对用户 ($uid_gid) 不可读，无法完成启动迁移。" >&2
		echo "[artex] 请在宿主机停止容器后执行属主迁移（保留 0600 权限）：" >&2
		echo "[artex]   sudo ./scripts/migrate-data-uid.sh migrate --data-dir ./data" >&2
		exit 1
	fi
}

preflight_audit_dir() {
	audit_dir="$1"
	if [ ! -e "$audit_dir" ] && [ ! -L "$audit_dir" ]; then
		return 0
	fi

	uid_gid="$(id -u):$(id -g)"
	if [ ! -d "$audit_dir" ] || [ ! -r "$audit_dir" ] || [ ! -w "$audit_dir" ] || [ ! -x "$audit_dir" ]; then
		echo "[artex] 审计目录 $audit_dir 当前对用户 ($uid_gid) 不可读写。" >&2
		echo "[artex] 如使用 Docker 绑定挂载，请确保宿主机目录归属 10001:10001 且权限为 0700：" >&2
		echo "[artex]   sudo chown -R 10001:10001 <宿主机审计目录> && sudo chmod 700 <宿主机审计目录>" >&2
		exit 1
	fi

	audit_file="$audit_dir/export-redaction-audit.jsonl"
	if [ -L "$audit_file" ] || { [ -e "$audit_file" ] && { [ ! -f "$audit_file" ] || [ ! -r "$audit_file" ] || [ ! -w "$audit_file" ]; }; }; then
		echo "[artex] 导出脱敏审计日志 $audit_file 当前对用户 ($uid_gid) 不可读写或不是常规文件。" >&2
		echo "[artex] 请修正属主与权限（保留 0600 权限，切勿使用 chmod 777）：" >&2
		echo "[artex]   sudo chown 10001:10001 <宿主机审计目录>/export-redaction-audit.jsonl && sudo chmod 600 <宿主机审计目录>/export-redaction-audit.jsonl" >&2
		exit 1
	fi
}

preflight_data_dir "$(resolve_data_dir "$@")"
preflight_audit_dir "./audit"

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# 转发停止信号给 artex 本体。
#
# Docker 下这是必需的：docker stop 只把 SIGTERM 发给 PID 1（也就是本脚本），
# 不会发给子进程。不转发的话 artex 收不到信号、做不了优雅关闭，10 秒后被 SIGKILL
# 硬杀，正在跑的任务直接断在半路。
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# 信号会打断 wait 并让它返回 >128。此时子进程其实还在做优雅关闭，
	# 必须再 wait 一次才能拿到它真正的退出码。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] 已停止"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] 正常退出"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/回滚已就绪：重跑后 artex 会在启动时完成换装（见 selfupdate.Bootstrap）。
			echo "[artex] 请求重启（应用新版本）…"
			delay=1
			;;
		*)
			echo "[artex] 异常退出 (code=$code)，${delay}s 后重启" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
