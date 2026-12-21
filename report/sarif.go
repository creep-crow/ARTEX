package report

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	sarifSchemaURI  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion    = "2.1.0"
	artexToolName   = "ARTEX"
	artexToolInfoUI = "https://github.com/Autumn-27/artex"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name,omitempty"`
	ShortDescription     *sarifMessage    `json:"shortDescription,omitempty"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name string `json:"name,omitempty"`
	Kind string `json:"kind,omitempty"`
}

type sarifTrafficEvidence struct {
	ID         int64  `json:"id"`
	SnapshotID string `json:"snapshotId,omitempty"`
	Role       string `json:"role,omitempty"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	Status     int    `json:"status,omitempty"`
	Note       string `json:"note,omitempty"`
}

// sarifSeverityMapping maps an ARTEX severity string to a SARIF result level
// ("error", "warning", "note") and a CVSS-style security-severity string
// ("0.0" - "10.0") recognized by GitHub Code Scanning and CI tools.
func sarifSeverityMapping(severity string) (level string, securitySeverity string, rank int) {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case db.SeverityCritical:
		return "error", "9.0", 0
	case db.SeverityHigh:
		return "error", "7.5", 1
	case db.SeverityMedium:
		return "warning", "5.0", 2
	case db.SeverityLow:
		return "note", "3.0", 3
	default:
		return "note", "0.0", 4
	}
}

// sanitizeExportURL masks sensitive components (userinfo credentials and
// token/signature/credential query or fragment parameters) in URLs using the
// shared traffic redaction engine.
func sanitizeExportURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	return traffic.RedactURL(trimmed)
}

// assetURI returns a clean URI/identifier string suitable for SARIF
// artifactLocation.uri (without HTTP method prefix).
func assetURI(a *db.Asset) string {
	return assetURIWithRedactor(a, traffic.DefaultExportRedactor())
}

func assetURIWithRedactor(a *db.Asset, redactor traffic.ExportRedactor) string {
	if a == nil {
		return ""
	}
	switch {
	case strings.TrimSpace(a.URL) != "":
		return redactor.RedactURL(strings.TrimSpace(a.URL))
	case strings.TrimSpace(a.Domain) != "":
		d := strings.TrimSpace(a.Domain)
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", d, *a.Port)
		}
		return d
	case strings.TrimSpace(a.IP) != "":
		ip := strings.TrimSpace(a.IP)
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", ip, *a.Port)
		}
		return ip
	case strings.TrimSpace(a.AppName) != "":
		return strings.TrimSpace(a.AppName)
	case strings.TrimSpace(a.BundleID) != "":
		return strings.TrimSpace(a.BundleID)
	case strings.TrimSpace(a.ServiceName) != "":
		return strings.TrimSpace(a.ServiceName)
	case strings.TrimSpace(a.RootDomain) != "":
		return strings.TrimSpace(a.RootDomain)
	default:
		return fmt.Sprintf("asset://%d", a.ID)
	}
}

// assetDisplayLabel renders a compact human-readable label for an asset with
// sensitive URL parts masked.
func assetDisplayLabel(a *db.Asset) string {
	return assetDisplayLabelWithRedactor(a, traffic.DefaultExportRedactor())
}

func assetDisplayLabelWithRedactor(a *db.Asset, redactor traffic.ExportRedactor) string {
	if a == nil {
		return ""
	}
	if u := redactor.RedactURL(strings.TrimSpace(a.URL)); u != "" {
		if m := strings.TrimSpace(a.Method); m != "" {
			return m + " " + u
		}
		return u
	}
	return assetURIWithRedactor(a, redactor)
}

func sarifRuleID(vulnClass string) string {
	vc := strings.TrimSpace(vulnClass)
	if vc == "" {
		return "ARTEX-UNCATEGORIZED"
	}
	return vc
}

// FindingsSARIF converts ARTEX findings and resolved asset metadata into an
// OASIS SARIF 2.1.0 JSON document suitable for GitHub Code Scanning and CI
// security pipelines, with redaction enabled by default.
func FindingsSARIF(fs []*db.DBFinding, assets map[int64]*db.Asset, generatedAt time.Time, toolVersion string) ([]byte, error) {
	return FindingsSARIFWithOptions(fs, assets, generatedAt, toolVersion, DefaultExportOptions())
}

// FindingsSARIFWithOptions converts ARTEX findings and resolved asset metadata
// into an OASIS SARIF 2.1.0 JSON document using the given export options.
func FindingsSARIFWithOptions(fs []*db.DBFinding, assets map[int64]*db.Asset, generatedAt time.Time, toolVersion string, opts ExportOptions) ([]byte, error) {
	redactor := redactorFor(opts)
	redactedFS, redactedAssets := redactor.RedactFindings(fs, assets)
	items := filterNonNilFindings(redactedFS)
	sortFindingsForExport(items)

	rules := make([]sarifRule, 0)
	ruleIndexByID := make(map[string]int)
	ruleRankByID := make(map[string]int)
	results := make([]sarifResult, 0, len(items))

	for _, f := range items {
		level, secSev, rank := sarifSeverityMapping(f.Severity)
		rID := sarifRuleID(f.VulnClass)

		ruleIdx, exists := ruleIndexByID[rID]
		if !exists {
			ruleIdx = len(rules)
			ruleIndexByID[rID] = ruleIdx
			ruleRankByID[rID] = rank
			tags := []string{"security"}
			if vc := strings.TrimSpace(f.VulnClass); vc != "" {
				tags = append(tags, vc)
			}
			rules = append(rules, sarifRule{
				ID:               rID,
				Name:             rID,
				ShortDescription: &sarifMessage{Text: nz(f.VulnClass, "Uncategorized Finding")},
				DefaultConfiguration: &sarifRuleConfig{
					Level: level,
				},
				Properties: map[string]any{
					"security-severity": secSev,
					"tags":              tags,
				},
			})
		} else if rank < ruleRankByID[rID] {
			// Escalate rule default severity to the highest severity seen for this VulnClass.
			ruleRankByID[rID] = rank
			rules[ruleIdx].DefaultConfiguration = &sarifRuleConfig{Level: level}
			rules[ruleIdx].Properties["security-severity"] = secSev
		}

		title := findingTitle(f)
		summary := strings.TrimSpace(f.Summary)
		msgText := title
		if summary != "" && summary != title {
			msgText = title + ": " + summary
		}

		// Resolve locations from anchored assets; fall back to traffic binding URLs.
		var locations []sarifLocation
		var assetURIs []string
		seenURI := make(map[string]bool)

		for _, aid := range f.AssetIDs {
			a := redactedAssets[aid]
			if a == nil {
				continue
			}
			uri := assetURIWithRedactor(a, redactor)
			if uri == "" || seenURI[uri] {
				continue
			}
			seenURI[uri] = true
			assetURIs = append(assetURIs, uri)
			loc := sarifLocation{
				PhysicalLocation: &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			}
			if a.Type != "" || a.Method != "" {
				loc.LogicalLocations = []sarifLogicalLocation{
					{
						Name: assetDisplayLabelWithRedactor(a, redactor),
						Kind: nz(a.Type, "asset"),
					},
				}
			}
			locations = append(locations, loc)
		}

		var trafficRefs []sarifTrafficEvidence
		for _, b := range f.TrafficBindings {
			safeURL := redactor.RedactURL(strings.TrimSpace(b.Snapshot.URL))
			trafficRefs = append(trafficRefs, sarifTrafficEvidence{
				ID:         b.ID,
				SnapshotID: b.SnapshotID,
				Role:       b.Role,
				Method:     b.Snapshot.Method,
				URL:        safeURL,
				Status:     b.Snapshot.Status,
				Note:       strings.TrimSpace(b.Note),
			})
			if len(assetURIs) == 0 {
				if safeURL != "" && !seenURI[safeURL] {
					seenURI[safeURL] = true
					locations = append(locations, sarifLocation{
						PhysicalLocation: &sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{URI: safeURL},
						},
					})
				}
			}
		}

		props := map[string]any{
			"findingId":         f.ID,
			"title":             title,
			"vulnClass":         f.VulnClass,
			"severity":          nz(f.Severity, "info"),
			"security-severity": secSev,
			"status":            nz(f.Status, db.FindingPending),
			"summary":           summary,
		}
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			props["taskDescription"] = desc
		}
		if !f.CreatedAt.IsZero() {
			props["createdAt"] = f.CreatedAt.UTC().Format(time.RFC3339)
		}
		if len(assetURIs) > 0 {
			props["assets"] = assetURIs
		}
		if ev := strings.TrimSpace(f.Evidence); ev != "" {
			props["evidence"] = ev
		}
		if len(trafficRefs) > 0 {
			props["trafficEvidence"] = trafficRefs
		}

		res := sarifResult{
			RuleID:    rID,
			RuleIndex: ruleIdx,
			Level:     level,
			Message:   sarifMessage{Text: msgText},
			Locations: locations,
			PartialFingerprints: map[string]string{
				"artexFindingId": strconv.FormatInt(f.ID, 10),
			},
			Properties: props,
		}
		results = append(results, res)
	}

	inv := sarifInvocation{
		ExecutionSuccessful: true,
	}
	if !generatedAt.IsZero() {
		inv.EndTimeUTC = generatedAt.UTC().Format(time.RFC3339)
	}

	logDoc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           artexToolName,
						Version:        nz(toolVersion, "dev"),
						InformationURI: artexToolInfoUI,
						Rules:          rules,
					},
				},
				Invocations: []sarifInvocation{inv},
				Results:     results,
			},
		},
	}

	out, err := json.MarshalIndent(logDoc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
