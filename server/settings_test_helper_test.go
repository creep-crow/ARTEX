package server

import (
	"fmt"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/artex/traffic"
)

// Test-only settings helpers that persist directly to PostgreSQL and update
// in-memory Manager state via private apply* helpers without going through
// HTTP auth or audited putSettings flows.

func testSetConcurrency(m *Manager, enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

func testSetTrafficEnabled(m *Manager, on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.applyTrafficEnabled(on)
	return nil
}

func testSetLLMRecordRedactPatterns(m *Manager, raw string) error {
	r, err := redact.New(redact.ParsePatterns(raw))
	if err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingLLMRecordRedactPatterns, raw); err != nil {
		return err
	}
	m.applyLLMRecordRedactPatterns(r, raw)
	return nil
}

func testSetLLMRecordMaxCaptureBytes(m *Manager, limit int) error {
	if limit < minLLMRecordMaxCaptureBytes {
		return fmt.Errorf("llm_record_max_capture_bytes 必须 >= %d", minLLMRecordMaxCaptureBytes)
	}
	if err := m.pg.SetSetting(settingLLMRecordMaxCaptureBytes, strconv.Itoa(limit)); err != nil {
		return err
	}
	m.applyLLMRecordMaxCaptureBytes(limit)
	return nil
}

func testSetArchiveIncludeLLMRecords(m *Manager, on bool) error {
	return m.pg.SetBool(settingArchiveIncludeLLMRecords, on)
}

func testSetRetentionDays(m *Manager, key string, days int) error {
	if err := pgdb.ValidateRetentionDays(days); err != nil {
		return fmt.Errorf("%s 需在 0 到 %d 天之间", key, pgdb.MaxRetentionDays)
	}
	return m.pg.SetSetting(key, strconv.Itoa(days))
}

func testSetRetentionPruneIntervalMinutes(m *Manager, mins int) error {
	if mins < 1 || mins > 24*60 {
		return fmt.Errorf("retention_prune_interval_minutes 需在 1 到 1440 分钟之间")
	}
	return m.pg.SetSetting(settingRetentionPruneInterval, strconv.Itoa(mins))
}

func testSetWebSearch(m *Manager, on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
	}
	if proxy != nil {
		if err := m.pg.SetSetting(settingWebSearchProxy, strings.TrimSpace(*proxy)); err != nil {
			return err
		}
	}
	m.applyWebSearch(on, backend, braveKey, tavilyKey, proxy)
	return nil
}

func testSetGlobalProxy(m *Manager, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	return m.applyGlobalProxy(raw)
}
