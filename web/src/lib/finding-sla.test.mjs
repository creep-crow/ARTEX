import {
  assigneeInitials,
  computeFindingSLASummary,
  DEFAULT_FINDING_SLA_POLICY,
  formatDateInputValue,
  slaPolicyDaysForSeverity,
} from "./finding-sla.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

describe("finding-sla helpers", () => {
  const now = new Date("2026-12-22T12:00:00Z");

  it("computes overdue summary for open findings past due", () => {
    const res = computeFindingSLASummary("in_progress", "2026-12-20T12:00:00Z", now);
    assert.equal(res.state, "overdue");
    assert.equal(res.daysDelta, -2);
    assert.equal(res.shortLabel, "逾期 2 天");
  });

  it("computes due_soon summary within 3 days", () => {
    const res = computeFindingSLASummary("confirmed", "2026-12-24T12:00:00Z", now);
    assert.equal(res.state, "due_soon");
    assert.equal(res.daysDelta, 2);
    assert.equal(res.shortLabel, "剩 2 天");
  });

  it("computes on_track summary beyond 3 days", () => {
    const res = computeFindingSLASummary("pending", "2027-01-10T12:00:00Z", now);
    assert.equal(res.state, "on_track");
    assert.equal(res.daysDelta, 19);
  });

  it("treats closed statuses as closed regardless of due date", () => {
    const res = computeFindingSLASummary("fixed", "2026-12-01T00:00:00Z", now);
    assert.equal(res.state, "closed");
    assert.equal(res.shortLabel, "已关闭");
  });

  it("resolves default and custom SLA policy days", () => {
    assert.equal(slaPolicyDaysForSeverity("critical"), DEFAULT_FINDING_SLA_POLICY.critical);
    assert.equal(slaPolicyDaysForSeverity("high"), 30);
    assert.equal(slaPolicyDaysForSeverity("medium"), 90);
    assert.equal(slaPolicyDaysForSeverity("low"), 120);
    assert.equal(slaPolicyDaysForSeverity("high", { critical: 3, high: 14, medium: 45, low: 60 }), 14);
  });

  it("formats initials and date input values", () => {
    assert.equal(assigneeInitials("Alice Chen"), "AC");
    assert.equal(assigneeInitials("", "bob"), "BO");
    assert.equal(formatDateInputValue("2026-12-20T12:00:00Z"), "2026-12-20");
  });
});
