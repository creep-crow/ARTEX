package report

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type htmlReportData struct {
	Title        string
	GeneratedAt  string
	TotalCount   int
	SeverityRows []htmlSeverityRow
	Findings     []htmlFindingView
}

type htmlSeverityRow struct {
	Key     string
	Label   string
	Count   int
	Percent string
	BarPct  int
}

type htmlFindingView struct {
	Index           int
	ID              int64
	Title           string
	VulnClass       string
	SeverityKey     string
	SeverityLabel   string
	Status          string
	StatusLabel     string
	TaskDescription string
	CreatedAt       string
	Assets          []string
	Summary         string
	Evidence        string
	ReportHTML      template.HTML
	EvidenceVersion int64
	ReportStale     bool
	TrafficBindings []htmlTrafficView
}

type htmlTrafficView struct {
	Index  int
	ID     int64
	Role   string
	Method string
	URL    string
	Status int
	Note   string
}

func severityDisplay(sev string) (key, label string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case db.SeverityCritical:
		return "critical", "严重 (Critical)"
	case db.SeverityHigh:
		return "high", "高危 (High)"
	case db.SeverityMedium:
		return "medium", "中危 (Medium)"
	case db.SeverityLow:
		return "low", "低危 (Low)"
	default:
		return "info", "信息 (Info)"
	}
}

func statusDisplay(status string) string {
	switch strings.TrimSpace(status) {
	case "", db.FindingPending:
		return "待处理 (pending)"
	case db.FindingInProgress:
		return "处理中 (in_progress)"
	case db.FindingConfirmed:
		return "已确认 (confirmed)"
	case db.FindingResolved:
		return "已处理 (resolved)"
	case db.FindingFixed:
		return "已修复 (fixed)"
	case db.FindingFalsePositive:
		return "误报 (false_positive)"
	case db.FindingIgnored:
		return "忽略 (ignored)"
	case db.FindingDuplicate:
		return "重复 (duplicate)"
	case db.FindingRiskAccepted:
		return "风险接受 (risk_accepted)"
	default:
		return status
	}
}

// FindingsHTML renders a batch of findings and their resolved assets into a
// single self-contained, offline-readable, print-ready HTML5 report with
// embedded CSS, XSS-safe escaping, and default-on redaction.
func FindingsHTML(fs []*db.DBFinding, assets map[int64]*db.Asset, generatedAt time.Time) ([]byte, error) {
	return FindingsHTMLWithOptions(fs, assets, generatedAt, DefaultExportOptions())
}

// FindingsHTMLWithOptions renders findings into HTML5 using the given export options.
func FindingsHTMLWithOptions(fs []*db.DBFinding, assets map[int64]*db.Asset, generatedAt time.Time, opts ExportOptions) ([]byte, error) {
	redactor := redactorFor(opts)
	redactedFS, redactedAssets := redactor.RedactFindings(fs, assets)
	items := filterNonNilFindings(redactedFS)
	sortFindingsForExport(items)

	counts := map[string]int{}
	views := make([]htmlFindingView, 0, len(items))
	for _, f := range items {
		sevKey, sevLabel := severityDisplay(f.Severity)
		counts[sevKey]++

		var assetLabels []string
		seenAsset := make(map[string]bool)
		for _, aid := range f.AssetIDs {
			if a := redactedAssets[aid]; a != nil {
				lbl := assetDisplayLabelWithRedactor(a, redactor)
				if lbl != "" && !seenAsset[lbl] {
					seenAsset[lbl] = true
					assetLabels = append(assetLabels, lbl)
				}
			}
		}

		traffic := make([]htmlTrafficView, 0, len(f.TrafficBindings))
		for ti, b := range f.TrafficBindings {
			traffic = append(traffic, htmlTrafficView{
				Index:  ti + 1,
				ID:     b.ID,
				Role:   nz(b.Role, "supporting"),
				Method: b.Snapshot.Method,
				URL:    redactor.RedactURL(strings.TrimSpace(b.Snapshot.URL)),
				Status: b.Snapshot.Status,
				Note:   strings.TrimSpace(b.Note),
			})
		}

		createdStr := "-"
		if !f.CreatedAt.IsZero() {
			createdStr = f.CreatedAt.Format("2006-01-02 15:04:05")
		}

		rep := strings.TrimSpace(f.Report)
		views = append(views, htmlFindingView{
			Index:           len(views) + 1,
			ID:              f.ID,
			Title:           findingTitle(f),
			VulnClass:       f.VulnClass,
			SeverityKey:     sevKey,
			SeverityLabel:   sevLabel,
			Status:          nz(f.Status, db.FindingPending),
			StatusLabel:     statusDisplay(f.Status),
			TaskDescription: strings.TrimSpace(f.TaskDescription),
			CreatedAt:       createdStr,
			Assets:          assetLabels,
			Summary:         strings.TrimSpace(f.Summary),
			Evidence:        strings.TrimSpace(f.Evidence),
			ReportHTML:      renderSafeMarkdown(rep),
			EvidenceVersion: f.EvidenceVersion,
			ReportStale:     rep != "" && f.EvidenceVersion != f.ReportEvidenceVersion,
			TrafficBindings: traffic,
		})
	}

	total := len(views)
	sevDefs := []struct{ key, label string }{
		{"critical", "严重 (Critical)"},
		{"high", "高危 (High)"},
		{"medium", "中危 (Medium)"},
		{"low", "低危 (Low)"},
	}
	if counts["info"] > 0 {
		sevDefs = append(sevDefs, struct{ key, label string }{"info", "信息 / 其他 (Info)"})
	}
	sevRows := make([]htmlSeverityRow, 0, len(sevDefs))
	for _, sd := range sevDefs {
		c := counts[sd.key]
		pct := 0.0
		if total > 0 {
			pct = float64(c) * 100.0 / float64(total)
		}
		sevRows = append(sevRows, htmlSeverityRow{
			Key:     sd.key,
			Label:   sd.label,
			Count:   c,
			Percent: fmt.Sprintf("%.1f%%", pct),
			BarPct:  int(pct + 0.5),
		})
	}

	genStr := "-"
	if !generatedAt.IsZero() {
		genStr = generatedAt.Format("2006-01-02 15:04:05")
	}

	data := htmlReportData{
		Title:        "ARTEX 漏洞发现汇总报告",
		GeneratedAt:  genStr,
		TotalCount:   total,
		SeverityRows: sevRows,
		Findings:     views,
	}

	var buf bytes.Buffer
	if err := findingsHTMLTemplate.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// --- Pure-Go, XSS-safe Markdown-to-HTML renderer ---

var (
	reMDHeading    = regexp.MustCompile(`^(#{1,6})\s+(.+)$`)
	reMDOrdered    = regexp.MustCompile(`^\d+\.\s+(.+)$`)
	reMDHR         = regexp.MustCompile(`^(\s*[-*_]\s*){3,}$`)
	reMDTableSep   = regexp.MustCompile(`^\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$`)
	reMDInlineCode = regexp.MustCompile("`([^`]+)`")
	reMDLink       = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	reMDBold       = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reMDStrike     = regexp.MustCompile(`~~([^~]+)~~`)
	reMDItalic     = regexp.MustCompile(`\*([^*\n]+)\*`)
)

// renderSafeMarkdown converts Markdown text into safe HTML. All raw HTML in the
// input is escaped first so untrusted tags/scripts can never execute.
func renderSafeMarkdown(src string) template.HTML {
	src = strings.TrimSpace(strings.ReplaceAll(src, "\r\n", "\n"))
	if src == "" {
		return ""
	}
	lines := strings.Split(src, "\n")
	var out strings.Builder

	i := 0
	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if trimmed == "" {
			i++
			continue
		}

		// Fenced code block
		if strings.HasPrefix(trimmed, "```") {
			i++
			var codeLines []string
			for i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```") {
				codeLines = append(codeLines, lines[i])
				i++
			}
			if i < len(lines) {
				i++ // consume closing fence
			}
			out.WriteString("<pre><code>")
			out.WriteString(html.EscapeString(strings.Join(codeLines, "\n")))
			out.WriteString("</code></pre>\n")
			continue
		}

		// Horizontal rule
		if reMDHR.MatchString(trimmed) {
			out.WriteString("<hr>\n")
			i++
			continue
		}

		// Heading (shifted to h4-h6 to stay beneath finding h3)
		if m := reMDHeading.FindStringSubmatch(trimmed); m != nil {
			level := min(len(m[1])+3, 6)
			fmt.Fprintf(&out, "<h%d>%s</h%d>\n", level, renderInlineMarkdown(m[2]), level)
			i++
			continue
		}

		// Markdown table (header + separator row)
		if strings.Contains(trimmed, "|") && i+1 < len(lines) && reMDTableSep.MatchString(strings.TrimSpace(lines[i+1])) {
			headers := splitMDTableRow(trimmed)
			i += 2
			out.WriteString(`<div class="table-wrap"><table class="md-table"><thead><tr>`)
			for _, h := range headers {
				out.WriteString("<th>")
				out.WriteString(renderInlineMarkdown(h))
				out.WriteString("</th>")
			}
			out.WriteString("</tr></thead><tbody>")
			for i < len(lines) {
				rowLine := strings.TrimSpace(lines[i])
				if rowLine == "" || !strings.Contains(rowLine, "|") {
					break
				}
				cells := splitMDTableRow(rowLine)
				out.WriteString("<tr>")
				for ci := 0; ci < len(headers); ci++ {
					cell := ""
					if ci < len(cells) {
						cell = cells[ci]
					}
					out.WriteString("<td>")
					out.WriteString(renderInlineMarkdown(cell))
					out.WriteString("</td>")
				}
				out.WriteString("</tr>")
				i++
			}
			out.WriteString("</tbody></table></div>\n")
			continue
		}

		// Blockquote
		if strings.HasPrefix(trimmed, ">") {
			var qLines []string
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">") {
				q := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i]), ">"))
				qLines = append(qLines, renderInlineMarkdown(q))
				i++
			}
			out.WriteString("<blockquote><p>")
			out.WriteString(strings.Join(qLines, "<br>"))
			out.WriteString("</p></blockquote>\n")
			continue
		}

		// Unordered list
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			out.WriteString("<ul>\n")
			for i < len(lines) {
				lt := strings.TrimSpace(lines[i])
				if strings.HasPrefix(lt, "- ") {
					fmt.Fprintf(&out, "<li>%s</li>\n", renderInlineMarkdown(strings.TrimPrefix(lt, "- ")))
					i++
				} else if strings.HasPrefix(lt, "* ") {
					fmt.Fprintf(&out, "<li>%s</li>\n", renderInlineMarkdown(strings.TrimPrefix(lt, "* ")))
					i++
				} else {
					break
				}
			}
			out.WriteString("</ul>\n")
			continue
		}

		// Ordered list
		if reMDOrdered.MatchString(trimmed) {
			out.WriteString("<ol>\n")
			for i < len(lines) {
				lt := strings.TrimSpace(lines[i])
				if m := reMDOrdered.FindStringSubmatch(lt); m != nil {
					fmt.Fprintf(&out, "<li>%s</li>\n", renderInlineMarkdown(m[1]))
					i++
				} else {
					break
				}
			}
			out.WriteString("</ol>\n")
			continue
		}

		// Paragraph
		var pLines []string
		for i < len(lines) {
			lt := strings.TrimSpace(lines[i])
			if lt == "" || strings.HasPrefix(lt, "```") || strings.HasPrefix(lt, ">") ||
				strings.HasPrefix(lt, "- ") || strings.HasPrefix(lt, "* ") ||
				reMDHeading.MatchString(lt) || reMDOrdered.MatchString(lt) || reMDHR.MatchString(lt) {
				break
			}
			pLines = append(pLines, renderInlineMarkdown(lt))
			i++
		}
		if len(pLines) > 0 {
			out.WriteString("<p>")
			out.WriteString(strings.Join(pLines, "<br>"))
			out.WriteString("</p>\n")
		}
	}

	return template.HTML(out.String())
}

func splitMDTableRow(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	row = strings.TrimSuffix(row, "|")
	parts := strings.Split(row, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isSafeLinkURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "mailto:")
}

func renderInlineMarkdown(raw string) string {
	// Escape all HTML first so no untrusted tags can ever pass through.
	escaped := html.EscapeString(raw)

	// Extract inline code spans first so markdown syntax inside code is untouched.
	var codeSpans []string
	escaped = reMDInlineCode.ReplaceAllStringFunc(escaped, func(m string) string {
		inner := m[1 : len(m)-1]
		idx := len(codeSpans)
		codeSpans = append(codeSpans, "<code>"+inner+"</code>")
		return fmt.Sprintf("\x00CODE%d\x00", idx)
	})

	// Safe links: only allow http://, https://, mailto:
	escaped = reMDLink.ReplaceAllStringFunc(escaped, func(m string) string {
		sub := reMDLink.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		label, href := sub[1], sub[2]
		if !isSafeLinkURL(href) {
			return label
		}
		return fmt.Sprintf(`<a href="%s" rel="noopener noreferrer">%s</a>`, href, label)
	})

	escaped = reMDBold.ReplaceAllString(escaped, "<strong>$1</strong>")
	escaped = reMDStrike.ReplaceAllString(escaped, "<del>$1</del>")
	escaped = reMDItalic.ReplaceAllString(escaped, "<em>$1</em>")

	for idx, span := range codeSpans {
		escaped = strings.ReplaceAll(escaped, fmt.Sprintf("\x00CODE%d\x00", idx), span)
	}
	return escaped
}

var findingsHTMLTemplate = template.Must(template.New("findings-report").Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{{.Title}}</title>
  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --subtle: #64748b;
      --code-bg: #f1f5f9;
      --critical: #dc2626;
      --critical-bg: #fef2f2;
      --critical-border: #fecaca;
      --high: #ea580c;
      --high-bg: #fff7ed;
      --high-border: #fed7aa;
      --medium: #ca8a04;
      --medium-bg: #fefce8;
      --medium-border: #fef08a;
      --low: #2563eb;
      --low-bg: #eff6ff;
      --low-border: #bfdbfe;
      --info: #475569;
      --info-bg: #f1f5f9;
      --info-border: #cbd5e1;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      padding: 28px 20px 48px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB",
        "Microsoft YaHei", "Noto Sans CJK SC", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      font-size: 14px;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }

    .container {
      max-width: 1040px;
      margin: 0 auto;
    }

    .report-header {
      background: var(--surface);
      border: 1px solid var(--border);
      border-top: 4px solid #0f172a;
      border-radius: 10px;
      padding: 24px 28px;
      margin-bottom: 20px;
    }

    .report-header h1 {
      margin: 0 0 8px;
      font-size: 24px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .header-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 16px 28px;
      color: var(--muted);
      font-size: 13px;
    }

    .header-meta strong {
      color: var(--text);
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px 24px;
      margin-bottom: 20px;
    }

    .section-title {
      margin: 0 0 14px;
      font-size: 17px;
      font-weight: 700;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border);
    }

    .table-wrap {
      width: 100%;
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      table-layout: fixed;
      font-size: 13px;
    }

    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
      overflow-wrap: anywhere;
    }

    thead th {
      background: #f8fafc;
      color: var(--muted);
      font-weight: 600;
      border-bottom: 2px solid var(--border);
    }

    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      line-height: 1.4;
      border: 1px solid transparent;
      white-space: nowrap;
    }

    .sev-critical { color: var(--critical); background: var(--critical-bg); border-color: var(--critical-border); }
    .sev-high { color: var(--high); background: var(--high-bg); border-color: var(--high-border); }
    .sev-medium { color: var(--medium); background: var(--medium-bg); border-color: var(--medium-border); }
    .sev-low { color: var(--low); background: var(--low-bg); border-color: var(--low-border); }
    .sev-info { color: var(--info); background: var(--info-bg); border-color: var(--info-border); }

    .bar-track {
      width: 100%;
      height: 8px;
      background: #e2e8f0;
      border-radius: 999px;
      overflow: hidden;
    }

    .bar-fill {
      height: 100%;
      border-radius: 999px;
    }
    .bar-critical { background: var(--critical); }
    .bar-high { background: var(--high); }
    .bar-medium { background: var(--medium); }
    .bar-low { background: var(--low); }
    .bar-info { background: var(--info); }

    a {
      color: #1d4ed8;
      text-decoration: none;
    }
    a:hover {
      text-decoration: underline;
    }

    .empty-state {
      text-align: center;
      padding: 36px 20px;
      color: var(--subtle);
      font-size: 14px;
    }

    .finding-section {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 22px 26px;
      margin-bottom: 20px;
    }

    .finding-header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 12px;
      margin-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }

    .finding-header h3 {
      margin: 0;
      font-size: 17px;
      line-height: 1.4;
      word-break: break-word;
    }

    .finding-id {
      color: var(--subtle);
      font-size: 12px;
      white-space: nowrap;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    .meta-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 20px;
      background: #f8fafc;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      margin-bottom: 16px;
      font-size: 13px;
    }

    .meta-item {
      word-break: break-word;
      overflow-wrap: anywhere;
    }

    .meta-item.full {
      grid-column: 1 / -1;
    }

    .meta-label {
      color: var(--subtle);
      font-weight: 600;
      margin-right: 6px;
    }

    .asset-list {
      display: inline-flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 2px;
    }

    .asset-chip {
      display: inline-block;
      padding: 1px 8px;
      border-radius: 6px;
      background: #eef2ff;
      color: #3730a3;
      border: 1px solid #c7d2fe;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      word-break: break-all;
    }

    .sub-heading {
      margin: 16px 0 8px;
      font-size: 14px;
      font-weight: 700;
      color: var(--text);
    }

    .summary-text {
      margin: 0;
      white-space: pre-wrap;
      word-break: break-word;
    }

    pre {
      margin: 8px 0 12px;
      padding: 12px 14px;
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      font-size: 12px;
      line-height: 1.55;
      white-space: pre-wrap;
      word-break: break-all;
      overflow-wrap: anywhere;
    }

    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      font-size: 12px;
      background: var(--code-bg);
      padding: 1px 5px;
      border-radius: 4px;
    }

    pre code {
      background: transparent;
      padding: 0;
      border-radius: 0;
    }

    .md-body h4, .md-body h5, .md-body h6 {
      margin: 14px 0 6px;
      font-size: 14px;
      font-weight: 700;
    }
    .md-body p { margin: 6px 0 10px; }
    .md-body ul, .md-body ol { margin: 6px 0 10px; padding-left: 22px; }
    .md-body li { margin: 3px 0; }
    .md-body blockquote {
      margin: 8px 0 12px;
      padding: 8px 14px;
      border-left: 3px solid #94a3b8;
      background: #f8fafc;
      color: var(--muted);
    }
    .md-body hr {
      border: none;
      border-top: 1px solid var(--border);
      margin: 14px 0;
    }

    .stale-notice {
      padding: 8px 12px;
      margin: 8px 0 10px;
      border-radius: 6px;
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #92400e;
      font-size: 12px;
    }

    .report-footer {
      text-align: center;
      color: var(--subtle);
      font-size: 12px;
      margin-top: 24px;
    }

    @media print {
      @page {
        size: A4;
        margin: 14mm 12mm;
      }
      body {
        background: #ffffff;
        padding: 0;
        font-size: 12px;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      .container {
        max-width: none;
      }
      .report-header, .card, .finding-section {
        box-shadow: none;
        border-radius: 4px;
      }
      .finding-section {
        break-before: page;
        page-break-before: always;
      }
      .finding-header, .meta-grid, tr, blockquote {
        break-inside: avoid;
        page-break-inside: avoid;
      }
      thead {
        display: table-header-group;
      }
      .table-wrap {
        overflow: visible;
      }
      a {
        color: var(--text);
        text-decoration: none;
      }
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="report-header">
      <h1>{{.Title}}</h1>
      <div class="header-meta">
        <span>生成时间：<strong>{{.GeneratedAt}}</strong></span>
        <span>发现总数：<strong>{{.TotalCount}}</strong> 个</span>
      </div>
    </header>

    <section class="card">
      <h2 class="section-title">严重等级分布</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 28%;">严重等级</th>
              <th style="width: 16%;">数量</th>
              <th style="width: 16%;">占比</th>
              <th style="width: 40%;">分布</th>
            </tr>
          </thead>
          <tbody>
            {{range .SeverityRows}}
            <tr>
              <td><span class="badge sev-{{.Key}}">{{.Label}}</span></td>
              <td>{{.Count}}</td>
              <td>{{.Percent}}</td>
              <td>
                <div class="bar-track">
                  <div class="bar-fill bar-{{.Key}}" style="width: {{.BarPct}}%;"></div>
                </div>
              </td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    </section>

    {{if eq .TotalCount 0}}
    <section class="card">
      <div class="empty-state">无匹配的漏洞发现。</div>
    </section>
    {{else}}
    <section class="card">
      <h2 class="section-title">漏洞索引</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 7%;">#</th>
              <th style="width: 16%;">严重等级</th>
              <th style="width: 31%;">漏洞名称</th>
              <th style="width: 16%;">类别</th>
              <th style="width: 14%;">状态</th>
              <th style="width: 16%;">发现时间</th>
            </tr>
          </thead>
          <tbody>
            {{range .Findings}}
            <tr>
              <td>{{.Index}}</td>
              <td><span class="badge sev-{{.SeverityKey}}">{{.SeverityLabel}}</span></td>
              <td><a href="#finding-{{.ID}}">{{.Title}}</a></td>
              <td>{{if .VulnClass}}{{.VulnClass}}{{else}}-{{end}}</td>
              <td>{{.StatusLabel}}</td>
              <td>{{.CreatedAt}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    </section>

    {{range .Findings}}
    <section class="finding-section" id="finding-{{.ID}}">
      <div class="finding-header">
        <div>
          <span class="badge sev-{{.SeverityKey}}">{{.SeverityLabel}}</span>
          <h3>{{.Index}}. {{.Title}}</h3>
        </div>
        <span class="finding-id">Finding #{{.ID}}</span>
      </div>

      <div class="meta-grid">
        <div class="meta-item"><span class="meta-label">漏洞类别：</span>{{if .VulnClass}}{{.VulnClass}}{{else}}未分类{{end}}</div>
        <div class="meta-item"><span class="meta-label">处置状态：</span>{{.StatusLabel}}</div>
        <div class="meta-item"><span class="meta-label">发现时间：</span>{{.CreatedAt}}</div>
        <div class="meta-item"><span class="meta-label">所属任务：</span>{{if .TaskDescription}}{{.TaskDescription}}{{else}}-{{end}}</div>
        {{if .Assets}}
        <div class="meta-item full">
          <span class="meta-label">目标资产：</span>
          <span class="asset-list">
            {{range .Assets}}<span class="asset-chip">{{.}}</span>{{end}}
          </span>
        </div>
        {{end}}
      </div>

      {{if .Summary}}
      <div class="sub-heading">概述</div>
      <p class="summary-text">{{.Summary}}</p>
      {{end}}

      {{if .Evidence}}
      <div class="sub-heading">证据 / PoC</div>
      <pre><code>{{.Evidence}}</code></pre>
      {{end}}

      {{if .ReportHTML}}
      <div class="sub-heading">详细报告</div>
      <div class="md-body">{{.ReportHTML}}</div>
      {{end}}

      {{if or .TrafficBindings .ReportStale}}
      <div class="sub-heading">关联流量证据（版本 {{.EvidenceVersion}}，共 {{len .TrafficBindings}} 条）</div>
      {{if .ReportStale}}
      <div class="stale-notice">提示：关联流量证据已变更，详细报告待更新。</div>
      {{end}}
      {{if .TrafficBindings}}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 10%;">证据ID</th>
              <th style="width: 14%;">角色</th>
              <th style="width: 10%;">方法</th>
              <th style="width: 38%;">URL</th>
              <th style="width: 10%;">状态码</th>
              <th style="width: 18%;">备注</th>
            </tr>
          </thead>
          <tbody>
            {{range .TrafficBindings}}
            <tr>
              <td>#{{.ID}}</td>
              <td>{{.Role}}</td>
              <td><code>{{.Method}}</code></td>
              <td><code>{{.URL}}</code></td>
              <td>{{.Status}}</td>
              <td>{{if .Note}}{{.Note}}{{else}}-{{end}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
      {{end}}
      {{end}}
    </section>
    {{end}}
    {{end}}

    <footer class="report-footer">
      Generated by ARTEX Security Scanner · {{.GeneratedAt}}
    </footer>
  </div>
</body>
</html>
`))
