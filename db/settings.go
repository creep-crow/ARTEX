package db

import (
	"context"
	"database/sql"
	"slices"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	_, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// SetSettingsAudited atomically updates one or more settings keys and appends
// a redacted config.updated governance audit event in the same SQL transaction.
func (d *DB) SetSettingsAudited(ctx context.Context, updates map[string]string, audit GovernanceAuditInput) error {
	if len(updates) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	keys := make([]string, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	before := make(map[string]string, len(keys))
	after := make(map[string]string, len(keys))
	for _, k := range keys {
		var cur string
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1 FOR UPDATE`, k).Scan(&cur)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		before[k] = cur
		after[k] = updates[k]
		if _, err := tx.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, k, updates[k]); err != nil {
			return err
		}
	}

	beforeSnap, err := marshalSnapshot(RedactSettingsMap(before))
	if err != nil {
		return err
	}
	afterSnap, err := marshalSnapshot(RedactSettingsMap(after))
	if err != nil {
		return err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "settings",
		ResourceID:     "global",
		Action:         "config.updated",
		Actor:          audit.Actor,
		ActorRole:      audit.ActorRole,
		Reason:         audit.Reason,
		BeforeSnapshot: beforeSnap,
		AfterSnapshot:  afterSnap,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertSettingIfAbsent 只在 key 尚未存在时写入，已存在则原样保留并返回 inserted=false。
// 给 auth.password_hash 这类"只允许首次设置"的键用：判定落在数据库的主键约束上，
// 调用方先 GetSetting 再写的那种检查就只是快速失败路径——读出错或并发撞车时，
// 已有的值也不会被 ON CONFLICT DO UPDATE 顺手覆盖掉。
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
