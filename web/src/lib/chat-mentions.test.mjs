import {
  activeMention,
  formatMentionAnnouncement,
  mentionKinds,
  mentionSearch,
  mentionToken,
  selectedMentions,
} from "./chat-mentions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("mention trigger supports Chinese and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("已选 @[漏洞#1 X]", 12), null);
  assert.deepEqual(activeMention("查看@漏洞 后面的文字", 5), { start: 2, end: 5, query: "漏洞" });
  assert.equal(activeMention("@漏洞\n下一行", 8), null);
});

test("categories, Chinese aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("漏").categories[0].kind, "finding");
  assert.equal(mentionSearch("漏洞").kind, "finding");
  assert.equal(mentionSearch("漏洞SQL注入").query, "SQL注入");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("接口 GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("tokens roundtrip labels and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: 12, label: "标题[1]\n描述" });
  const second = mentionToken({ kind: "ip", id: 13, label: "192.0.2.1" });
  const value = `分析 ${first} 和 ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].label, "漏洞 #12 · 标题（1） 描述");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});

test("formatMentionAnnouncement announces counts and active option and clamps index", () => {
  assert.equal(
    formatMentionAnnouncement({
      open: false,
      categories: mentionKinds,
      items: [],
      activeIndex: 0,
      loading: false,
    }),
    "",
  );

  assert.equal(
    formatMentionAnnouncement({
      open: true,
      categories: mentionKinds.slice(0, 3),
      items: [],
      activeIndex: 1,
      loading: false,
    }),
    "共 3 个引用类型，当前选中 资产，第 2 项",
  );

  assert.equal(
    formatMentionAnnouncement({
      open: true,
      categories: [],
      items: [
        { kind: "finding", id: 7, label: "SQL 注入", description: "login" },
        { kind: "ip", id: 8, label: "192.0.2.1", description: "edge" },
      ],
      activeIndex: 5,
      loading: false,
      hasMore: true,
    }),
    "共 2 条匹配记录，可继续加载更多，当前选中 IP 192.0.2.1 #8，第 2 项",
  );

  assert.equal(
    formatMentionAnnouncement({
      open: true,
      categories: [],
      items: [],
      activeIndex: 0,
      loading: true,
    }),
    "",
  );

  assert.equal(
    formatMentionAnnouncement({
      open: true,
      categories: [],
      items: [],
      activeIndex: 0,
      loading: false,
      error: "network error",
    }),
    "",
  );
});
