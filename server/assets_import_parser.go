package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"gopkg.in/yaml.v3"
)

const (
	importMaxBytes      = 10 << 20 // 10 MB upload / remote spec limit
	importMaxAssets     = 5000     // cap imported assets per request (matches syncMaxPerType)
	importRemoteTimeout = 15 * time.Second
	importMaxRedirects  = 5
)

// allowPrivateFetchForTest is strictly for unit tests using httptest.NewServer on loopback.
var allowPrivateFetchForTest bool

// ImportParam describes one parsed endpoint parameter (metadata only, never runtime values).
type ImportParam struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
}

// ImportService describes a parsed HTTP service origin.
type ImportService struct {
	URL       string `json:"url"`
	PageTitle string `json:"page_title,omitempty"`
	Status    string `json:"status"` // "new" | "existing"
}

// ImportEndpoint describes a parsed HTTP endpoint.
type ImportEndpoint struct {
	URL    string        `json:"url"`
	Method string        `json:"method"`
	Params []ImportParam `json:"params,omitempty"`
	Status string        `json:"status"` // "new" | "existing"
}

// ImportError describes a non-fatal per-line or per-path validation error.
type ImportError struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// ImportParseResult holds the normalized output of parsing any supported source.
type ImportParseResult struct {
	DetectedFormat string           `json:"detected_format"`
	DetectedLabel  string           `json:"detected_label"`
	Services       []ImportService  `json:"services"`
	Endpoints      []ImportEndpoint `json:"endpoints"`
	Errors         []ImportError    `json:"errors"`
	Truncated      bool             `json:"truncated"`
	TotalBeforeCap int              `json:"total_before_cap"`
}

var httpMethods = map[string]bool{
	"GET":     true,
	"POST":    true,
	"PUT":     true,
	"PATCH":   true,
	"DELETE":  true,
	"HEAD":    true,
	"OPTIONS": true,
	"TRACE":   true,
}

var httpMethodOrder = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}

// parseImportContent auto-detects (or uses manual format) and parses raw bytes into
// deduplicated HTTP services and endpoints plus per-entry validation errors.
func parseImportContent(raw []byte, format, filename, baseURL string) (*ImportParseResult, error) {
	if len(raw) > importMaxBytes {
		return nil, fmt.Errorf("导入内容超过 %d MB 大小限制", importMaxBytes>>20)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})) // strip UTF-8 BOM
	if len(trimmed) == 0 {
		return nil, errors.New("导入内容为空")
	}

	baseURL = strings.TrimSpace(baseURL)
	if baseURL != "" {
		if _, err := validateBaseURL(baseURL); err != nil {
			return nil, fmt.Errorf("基础 URL 无效: %w", err)
		}
	}

	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" || format == "auto" {
		format = detectImportFormat(trimmed, filename)
	}

	var (
		res *ImportParseResult
		err error
	)
	switch format {
	case "openapi":
		res, err = parseOpenAPI(trimmed, baseURL)
	case "swagger":
		res, err = parseSwagger2(trimmed, baseURL)
	case "postman":
		res, err = parsePostman(trimmed, baseURL)
	case "csv":
		res, err = parseCSVList(trimmed, baseURL)
	case "urls", "url", "list":
		res, err = parseURLList(trimmed, baseURL)
	default:
		return nil, fmt.Errorf("不支持的导入格式: %s（支持 auto、openapi、swagger、postman、urls、csv）", format)
	}
	if err != nil {
		return nil, err
	}

	applyImportCap(res)
	return res, nil
}

func validateBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return nil, fmt.Errorf("无效 URL %q: %w", redactURLForError(raw), ue.Err)
		}
		return nil, fmt.Errorf("无效 URL %q", redactURLForError(raw))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("仅支持 http 或 https 协议: %s", redactURLForError(raw))
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("缺少主机名: %s", redactURLForError(raw))
	}
	return u, nil
}

func detectImportFormat(trimmed []byte, filename string) string {
	// Try structured document first (JSON or YAML object).
	if doc, ok := decodeStructuredDoc(trimmed); ok {
		if v := asString(doc["openapi"]); strings.HasPrefix(v, "3.") {
			return "openapi"
		}
		if v := asString(doc["swagger"]); strings.HasPrefix(v, "2.") {
			return "swagger"
		}
		if info := asMap(doc["info"]); info != nil {
			schema := strings.ToLower(asString(info["schema"]))
			if asString(info["_postman_id"]) != "" || strings.Contains(schema, "postman") {
				return "postman"
			}
			if _, hasItem := doc["item"]; hasItem {
				return "postman"
			}
		}
		// Fallback for OpenAPI/Swagger specs missing version string but having paths
		if _, hasPaths := doc["paths"]; hasPaths {
			if _, hasSwaggerHost := doc["host"]; hasSwaggerHost {
				return "swagger"
			}
			return "openapi"
		}
	}

	// CSV detection by filename or header/content shape.
	if strings.EqualFold(filepath.Ext(strings.TrimSpace(filename)), ".csv") {
		return "csv"
	}
	for line := range strings.SplitSeq(string(trimmed), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		if looksLikeCSVLine(l) {
			return "csv"
		}
		break
	}
	return "urls"
}

func looksLikeCSVLine(line string) bool {
	if !strings.Contains(line, ",") {
		return false
	}
	r := csv.NewReader(strings.NewReader(line))
	r.FieldsPerRecord = -1
	cols, err := r.Read()
	if err != nil || len(cols) < 2 {
		return false
	}
	for _, c := range cols {
		lc := strings.ToLower(strings.TrimSpace(c))
		if lc == "url" || lc == "endpoint" || lc == "method" || lc == "target" || lc == "path" {
			return true
		}
		if strings.HasPrefix(lc, "http://") || strings.HasPrefix(lc, "https://") {
			return true
		}
	}
	return false
}

func decodeStructuredDoc(data []byte) (map[string]any, bool) {
	if len(data) == 0 {
		return nil, false
	}
	// Fast path for JSON objects.
	if data[0] == '{' {
		var m map[string]any
		if err := json.Unmarshal(data, &m); err == nil && m != nil {
			return m, true
		}
	}
	// YAML 1.2 (also handles JSON). Avoid mistaking a plain URL list (e.g. "https://a.com")
	// for a YAML mapping ("https": "//a.com") by rejecting single-key scheme maps.
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, false
	}
	m := asMap(v)
	if len(m) == 0 {
		return nil, false
	}
	if _, hasHTTP := m["http"]; hasHTTP && len(m) <= 2 {
		return nil, false
	}
	if _, hasHTTPS := m["https"]; hasHTTPS && len(m) <= 2 {
		return nil, false
	}
	return m, true
}

// ---------- Accumulator for deduplicated services & endpoints ----------

type importBuilder struct {
	svcOrder []string
	svcs     map[string]*ImportService
	epOrder  []db.EndpointLookupKey
	eps      map[db.EndpointLookupKey]*ImportEndpoint
	errors   []ImportError
}

func newImportBuilder() *importBuilder {
	return &importBuilder{
		svcs: make(map[string]*ImportService),
		eps:  make(map[db.EndpointLookupKey]*ImportEndpoint),
	}
}

func (b *importBuilder) addService(origin, title string) {
	norm := db.NormalizeURL(origin)
	if norm == "" {
		return
	}
	if existing, ok := b.svcs[norm]; ok {
		if existing.PageTitle == "" && title != "" {
			existing.PageTitle = title
		}
		return
	}
	b.svcOrder = append(b.svcOrder, norm)
	b.svcs[norm] = &ImportService{
		URL:       norm,
		PageTitle: title,
		Status:    "new",
	}
}

func (b *importBuilder) addEndpoint(rawURL, method string, params []ImportParam) {
	norm := db.NormalizeURL(rawURL)
	method = strings.ToUpper(strings.TrimSpace(method))
	if norm == "" || method == "" {
		return
	}
	key := db.EndpointLookupKey{URL: norm, Method: method}
	if existing, ok := b.eps[key]; ok {
		existing.Params = mergeImportParams(existing.Params, params)
		return
	}
	b.epOrder = append(b.epOrder, key)
	b.eps[key] = &ImportEndpoint{
		URL:    norm,
		Method: method,
		Params: mergeImportParams(nil, params),
		Status: "new",
	}
}

func (b *importBuilder) addError(location string, line int, msg string) {
	b.errors = append(b.errors, ImportError{
		Location: location,
		Line:     line,
		Message:  msg,
	})
}

func (b *importBuilder) build(format, label string) *ImportParseResult {
	services := make([]ImportService, 0, len(b.svcOrder))
	for _, k := range b.svcOrder {
		services = append(services, *b.svcs[k])
	}
	endpoints := make([]ImportEndpoint, 0, len(b.epOrder))
	for _, k := range b.epOrder {
		endpoints = append(endpoints, *b.eps[k])
	}
	errs := b.errors
	if errs == nil {
		errs = []ImportError{}
	}
	return &ImportParseResult{
		DetectedFormat: format,
		DetectedLabel:  label,
		Services:       services,
		Endpoints:      endpoints,
		Errors:         errs,
		TotalBeforeCap: len(services) + len(endpoints),
	}
}

func mergeImportParams(base, incoming []ImportParam) []ImportParam {
	if len(base) == 0 && len(incoming) == 0 {
		return nil
	}
	type pk struct{ loc, name string }
	seen := make(map[pk]int, len(base)+len(incoming))
	out := make([]ImportParam, 0, len(base)+len(incoming))
	appendOne := func(p ImportParam) {
		p.Location = strings.ToLower(strings.TrimSpace(p.Location))
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			return
		}
		if p.Location == "" {
			p.Location = "query"
		}
		k := pk{p.Location, p.Name}
		if idx, ok := seen[k]; ok {
			if out[idx].Type == "" && p.Type != "" {
				out[idx].Type = p.Type
			}
			return
		}
		seen[k] = len(out)
		out = append(out, p)
	}
	for _, p := range base {
		appendOne(p)
	}
	for _, p := range incoming {
		appendOne(p)
	}
	return out
}

func applyImportCap(res *ImportParseResult) {
	total := len(res.Services) + len(res.Endpoints)
	res.TotalBeforeCap = total
	if total <= importMaxAssets {
		return
	}
	res.Truncated = true
	if len(res.Services) >= importMaxAssets {
		res.Services = res.Services[:importMaxAssets]
		res.Endpoints = []ImportEndpoint{}
		return
	}
	rem := importMaxAssets - len(res.Services)
	if len(res.Endpoints) > rem {
		res.Endpoints = res.Endpoints[:rem]
	}
}

// ---------- OpenAPI 3.0 / 3.1 Parser ----------

func parseOpenAPI(data []byte, baseURLOverride string) (*ImportParseResult, error) {
	doc, ok := decodeStructuredDoc(data)
	if !ok {
		return nil, errors.New("无法解析 OpenAPI 文档（需有效的 JSON 或 YAML 对象）")
	}
	version := asString(doc["openapi"])
	label := "OpenAPI 3.0"
	if strings.HasPrefix(version, "3.1") {
		label = "OpenAPI 3.1"
	}

	title := ""
	if info := asMap(doc["info"]); info != nil {
		title = strings.TrimSpace(asString(info["title"]))
	}

	resolvedBase, baseErr := resolveOpenAPIBaseURL(doc, baseURLOverride)
	b := newImportBuilder()
	if baseErr != nil {
		b.addError("servers", 0, baseErr.Error())
		return b.build("openapi", label), nil
	}

	origin := extractOrigin(resolvedBase)
	if origin != "" {
		b.addService(origin, title)
	}

	paths := asMap(doc["paths"])
	if len(paths) == 0 {
		b.addError("paths", 0, "OpenAPI 文档未包含任何 paths 路径定义")
		return b.build("openapi", label), nil
	}

	pathKeys := sortedMapKeys(paths)
	for _, pathStr := range pathKeys {
		pathItem := asMap(resolveRef(doc, paths[pathStr], 0))
		if pathItem == nil {
			b.addError("paths."+pathStr, 0, "路径对象格式无效")
			continue
		}
		pathParams := extractOpenAPIParams(doc, pathItem["parameters"])
		pathServerBase := resolvedBase
		if ps, err := firstServerURL(pathItem["servers"]); err == nil && ps != "" && baseURLOverride == "" {
			if abs, ok := resolveAgainstBase(resolvedBase, ps); ok {
				pathServerBase = abs
				if o := extractOrigin(abs); o != "" {
					b.addService(o, title)
				}
			}
		}

		for _, method := range httpMethodOrder {
			opRaw, exists := pathItem[strings.ToLower(method)]
			if !exists {
				continue
			}
			op := asMap(resolveRef(doc, opRaw, 0))
			if op == nil {
				b.addError("paths."+pathStr+"."+strings.ToLower(method), 0, "操作定义格式无效")
				continue
			}
			opBase := pathServerBase
			if os, err := firstServerURL(op["servers"]); err == nil && os != "" && baseURLOverride == "" {
				if abs, ok := resolveAgainstBase(pathServerBase, os); ok {
					opBase = abs
					if o := extractOrigin(abs); o != "" {
						b.addService(o, title)
					}
				}
			}
			fullURL, err := joinBaseAndPath(opBase, pathStr)
			if err != nil {
				b.addError("paths."+pathStr+"."+strings.ToLower(method), 0, err.Error())
				continue
			}
			if o := extractOrigin(fullURL); o != "" {
				b.addService(o, title)
			}

			params := append([]ImportParam(nil), pathParams...)
			params = append(params, extractOpenAPIParams(doc, op["parameters"])...)
			params = append(params, extractOpenAPIRequestBodyParams(doc, op["requestBody"])...)
			b.addEndpoint(fullURL, method, params)
		}
	}

	return b.build("openapi", label), nil
}

func resolveOpenAPIBaseURL(doc map[string]any, override string) (string, error) {
	serverURL, _ := firstServerURL(doc["servers"])
	if override != "" {
		// If override has no path and spec server URL is a relative path (e.g. "/v1"), preserve the relative prefix.
		u, err := validateBaseURL(override)
		if err != nil {
			return "", err
		}
		if (u.Path == "" || u.Path == "/") && strings.HasPrefix(serverURL, "/") && !strings.HasPrefix(serverURL, "//") {
			joined, jerr := joinBaseAndPath(override, serverURL)
			if jerr == nil {
				return joined, nil
			}
		}
		return override, nil
	}
	if serverURL == "" {
		return "", errors.New("文档缺少有效的 servers 地址，请填写「基础 URL 覆盖」（例如 https://api.example.com）")
	}
	if _, err := validateBaseURL(serverURL); err != nil {
		return "", fmt.Errorf("servers 地址 %q 为相对路径或无效 URL，请填写「基础 URL 覆盖」", serverURL)
	}
	return serverURL, nil
}

func firstServerURL(serversRaw any) (string, error) {
	list := asSlice(serversRaw)
	var fallback string
	for _, item := range list {
		sm := asMap(item)
		if sm == nil {
			continue
		}
		u := strings.TrimSpace(asString(sm["url"]))
		if u == "" {
			continue
		}
		if vars := asMap(sm["variables"]); vars != nil {
			for k, v := range vars {
				if vm := asMap(v); vm != nil {
					if def := asString(vm["default"]); def != "" {
						u = strings.ReplaceAll(u, "{"+k+"}", def)
					}
				}
			}
		}
		if _, err := validateBaseURL(u); err == nil {
			return u, nil
		}
		if fallback == "" {
			fallback = u
		}
	}
	return fallback, nil
}

func extractOpenAPIParams(doc map[string]any, raw any) []ImportParam {
	list := asSlice(raw)
	if len(list) == 0 {
		return nil
	}
	var out []ImportParam
	for _, item := range list {
		pm := asMap(resolveRef(doc, item, 0))
		if pm == nil {
			continue
		}
		name := strings.TrimSpace(asString(pm["name"]))
		if name == "" {
			continue
		}
		loc := strings.ToLower(strings.TrimSpace(asString(pm["in"])))
		if loc == "" {
			loc = "query"
		}
		pType := schemaTypeOf(doc, pm["schema"], 0)
		if pType == "" {
			pType = asString(pm["type"])
		}
		out = append(out, ImportParam{
			Location: loc,
			Name:     name,
			Type:     pType,
		})
	}
	return out
}

func extractOpenAPIRequestBodyParams(doc map[string]any, raw any) []ImportParam {
	rb := asMap(resolveRef(doc, raw, 0))
	if rb == nil {
		return nil
	}
	content := asMap(rb["content"])
	if len(content) == 0 {
		return nil
	}
	// Prefer JSON / form content types in deterministic order.
	preferred := []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"}
	var mediaTypes []string
	seen := make(map[string]bool)
	for _, mt := range preferred {
		if _, ok := content[mt]; ok {
			mediaTypes = append(mediaTypes, mt)
			seen[mt] = true
		}
	}
	for _, mt := range sortedMapKeys(content) {
		if !seen[mt] {
			mediaTypes = append(mediaTypes, mt)
		}
	}

	var out []ImportParam
	for _, mt := range mediaTypes {
		mm := asMap(content[mt])
		if mm == nil {
			continue
		}
		props := extractSchemaProperties(doc, mm["schema"], 0)
		if len(props) > 0 {
			out = append(out, props...)
			break
		}
	}
	return out
}

func extractSchemaProperties(doc map[string]any, raw any, depth int) []ImportParam {
	if depth > 6 {
		return nil
	}
	sm := asMap(resolveRef(doc, raw, depth))
	if sm == nil {
		return nil
	}
	var out []ImportParam
	if props := asMap(sm["properties"]); len(props) > 0 {
		for _, k := range sortedMapKeys(props) {
			out = append(out, ImportParam{
				Location: "body",
				Name:     k,
				Type:     schemaTypeOf(doc, props[k], depth+1),
			})
		}
	}
	for _, sub := range asSlice(sm["allOf"]) {
		out = append(out, extractSchemaProperties(doc, sub, depth+1)...)
	}
	return out
}

func schemaTypeOf(doc map[string]any, raw any, depth int) string {
	if depth > 6 {
		return ""
	}
	sm := asMap(resolveRef(doc, raw, depth))
	if sm == nil {
		return ""
	}
	switch t := sm["type"].(type) {
	case string:
		return t
	case []any:
		// OpenAPI 3.1 allows type arrays like ["string", "null"].
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" && s != "null" {
				return s
			}
		}
	}
	if _, hasProps := sm["properties"]; hasProps {
		return "object"
	}
	if _, hasItems := sm["items"]; hasItems {
		return "array"
	}
	return ""
}

func resolveRef(doc map[string]any, raw any, depth int) any {
	if depth > 8 {
		return raw
	}
	m := asMap(raw)
	if m == nil {
		return raw
	}
	ref := asString(m["$ref"])
	if !strings.HasPrefix(ref, "#/") {
		return raw
	}
	cur := any(doc)
	for seg := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
		seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		cm := asMap(cur)
		if cm == nil {
			return raw
		}
		next, ok := cm[seg]
		if !ok {
			return raw
		}
		cur = next
	}
	return resolveRef(doc, cur, depth+1)
}

// ---------- Swagger 2.0 Parser ----------

func parseSwagger2(data []byte, baseURLOverride string) (*ImportParseResult, error) {
	doc, ok := decodeStructuredDoc(data)
	if !ok {
		return nil, errors.New("无法解析 Swagger 2.0 文档（需有效的 JSON 或 YAML 对象）")
	}
	const label = "Swagger 2.0"

	title := ""
	if info := asMap(doc["info"]); info != nil {
		title = strings.TrimSpace(asString(info["title"]))
	}

	resolvedBase, baseErr := resolveSwaggerBaseURL(doc, baseURLOverride)
	b := newImportBuilder()
	if baseErr != nil {
		b.addError("host", 0, baseErr.Error())
		return b.build("swagger", label), nil
	}

	if origin := extractOrigin(resolvedBase); origin != "" {
		b.addService(origin, title)
	}

	paths := asMap(doc["paths"])
	if len(paths) == 0 {
		b.addError("paths", 0, "Swagger 文档未包含任何 paths 路径定义")
		return b.build("swagger", label), nil
	}

	for _, pathStr := range sortedMapKeys(paths) {
		pathItem := asMap(resolveRef(doc, paths[pathStr], 0))
		if pathItem == nil {
			b.addError("paths."+pathStr, 0, "路径对象格式无效")
			continue
		}
		pathParams := extractSwaggerParams(doc, pathItem["parameters"])
		for _, method := range httpMethodOrder {
			opRaw, exists := pathItem[strings.ToLower(method)]
			if !exists {
				continue
			}
			op := asMap(resolveRef(doc, opRaw, 0))
			if op == nil {
				b.addError("paths."+pathStr+"."+strings.ToLower(method), 0, "操作定义格式无效")
				continue
			}
			fullURL, err := joinBaseAndPath(resolvedBase, pathStr)
			if err != nil {
				b.addError("paths."+pathStr+"."+strings.ToLower(method), 0, err.Error())
				continue
			}
			params := append([]ImportParam(nil), pathParams...)
			params = append(params, extractSwaggerParams(doc, op["parameters"])...)
			b.addEndpoint(fullURL, method, params)
		}
	}

	return b.build("swagger", label), nil
}

func resolveSwaggerBaseURL(doc map[string]any, override string) (string, error) {
	basePath := strings.TrimSpace(asString(doc["basePath"]))
	if override != "" {
		u, err := validateBaseURL(override)
		if err != nil {
			return "", err
		}
		if (u.Path == "" || u.Path == "/") && strings.HasPrefix(basePath, "/") && basePath != "/" {
			if joined, jerr := joinBaseAndPath(override, basePath); jerr == nil {
				return joined, nil
			}
		}
		return override, nil
	}
	host := strings.TrimSpace(asString(doc["host"]))
	if host == "" {
		return "", errors.New("Swagger 2.0 文档缺少 host 字段，请填写「基础 URL 覆盖」（例如 https://api.example.com）")
	}
	scheme := "https"
	if schemes := asSlice(doc["schemes"]); len(schemes) > 0 {
		for _, s := range schemes {
			sc := strings.ToLower(asString(s))
			if sc == "https" {
				scheme = "https"
				break
			}
			if sc == "http" {
				scheme = "http"
			}
		}
	}
	raw := scheme + "://" + host
	if basePath != "" && basePath != "/" {
		if !strings.HasPrefix(basePath, "/") {
			basePath = "/" + basePath
		}
		raw += basePath
	}
	if _, err := validateBaseURL(raw); err != nil {
		return "", fmt.Errorf("Swagger host/basePath 无效 (%q)，请填写「基础 URL 覆盖」", redactURLForError(raw))
	}
	return raw, nil
}

func extractSwaggerParams(doc map[string]any, raw any) []ImportParam {
	list := asSlice(raw)
	if len(list) == 0 {
		return nil
	}
	var out []ImportParam
	for _, item := range list {
		pm := asMap(resolveRef(doc, item, 0))
		if pm == nil {
			continue
		}
		loc := strings.ToLower(strings.TrimSpace(asString(pm["in"])))
		name := strings.TrimSpace(asString(pm["name"]))
		if loc == "body" {
			props := extractSchemaProperties(doc, pm["schema"], 0)
			if len(props) > 0 {
				out = append(out, props...)
				continue
			}
			if name != "" {
				out = append(out, ImportParam{
					Location: "body",
					Name:     name,
					Type:     schemaTypeOf(doc, pm["schema"], 0),
				})
			}
			continue
		}
		if loc == "formdata" {
			loc = "body"
		}
		if name == "" {
			continue
		}
		if loc == "" {
			loc = "query"
		}
		out = append(out, ImportParam{
			Location: loc,
			Name:     name,
			Type:     asString(pm["type"]),
		})
	}
	return out
}

// ---------- Postman Collection v2.1 Parser ----------

func parsePostman(data []byte, baseURLOverride string) (*ImportParseResult, error) {
	doc, ok := decodeStructuredDoc(data)
	if !ok {
		return nil, errors.New("无法解析 Postman Collection JSON 文档")
	}
	const label = "Postman v2.1"

	title := ""
	if info := asMap(doc["info"]); info != nil {
		title = strings.TrimSpace(asString(info["name"]))
	}

	vars := make(map[string]string)
	for _, v := range asSlice(doc["variable"]) {
		if vm := asMap(v); vm != nil {
			if k := strings.TrimSpace(asString(vm["key"])); k != "" {
				vars[k] = strings.TrimSpace(asString(vm["value"]))
			}
		}
	}

	b := newImportBuilder()
	items := asSlice(doc["item"])
	if len(items) == 0 {
		b.addError("item", 0, "Postman Collection 未包含任何请求项")
		return b.build("postman", label), nil
	}

	var walk func(list []any, trail string)
	walk = func(list []any, trail string) {
		for idx, rawItem := range list {
			im := asMap(rawItem)
			if im == nil {
				continue
			}
			name := strings.TrimSpace(asString(im["name"]))
			if name == "" {
				name = fmt.Sprintf("#%d", idx+1)
			}
			loc := name
			if trail != "" {
				loc = trail + " / " + name
			}

			// Folder with nested items
			if sub := asSlice(im["item"]); len(sub) > 0 {
				walk(sub, loc)
			}

			reqRaw := im["request"]
			if reqRaw == nil {
				continue
			}
			parsePostmanRequest(b, reqRaw, vars, baseURLOverride, title, loc)
		}
	}
	walk(items, "")

	return b.build("postman", label), nil
}

func parsePostmanRequest(b *importBuilder, reqRaw any, vars map[string]string, baseURLOverride, title, loc string) {
	method := "GET"
	var rawURL string
	var params []ImportParam

	switch req := reqRaw.(type) {
	case string:
		rawURL = req
	default:
		rm := asMap(reqRaw)
		if rm == nil {
			b.addError(loc, 0, "请求定义格式无效")
			return
		}
		if m := strings.ToUpper(strings.TrimSpace(asString(rm["method"]))); m != "" {
			method = m
		}
		rawURL, params = extractPostmanURL(rm["url"], vars)

		// Enabled request headers (metadata only: strip values so Authorization/Cookie/API keys never leak)
		for _, h := range asSlice(rm["header"]) {
			hm := asMap(h)
			if hm == nil || asBool(hm["disabled"]) {
				continue
			}
			k := strings.TrimSpace(asString(hm["key"]))
			if k == "" {
				continue
			}
			params = append(params, ImportParam{
				Location: "header",
				Name:     k,
				Type:     "string",
			})
		}

		// Request body params
		if bm := asMap(rm["body"]); bm != nil && !asBool(bm["disabled"]) {
			mode := strings.ToLower(strings.TrimSpace(asString(bm["mode"])))
			switch mode {
			case "urlencoded":
				for _, f := range asSlice(bm["urlencoded"]) {
					if fm := asMap(f); fm != nil && !asBool(fm["disabled"]) {
						if k := strings.TrimSpace(asString(fm["key"])); k != "" {
							params = append(params, ImportParam{Location: "body", Name: k, Type: "string"})
						}
					}
				}
			case "formdata":
				for _, f := range asSlice(bm["formdata"]) {
					if fm := asMap(f); fm != nil && !asBool(fm["disabled"]) {
						if k := strings.TrimSpace(asString(fm["key"])); k != "" {
							ft := asString(fm["type"])
							if ft == "" {
								ft = "string"
							}
							params = append(params, ImportParam{Location: "body", Name: k, Type: ft})
						}
					}
				}
			case "raw":
				rawBody := strings.TrimSpace(substitutePostmanVars(asString(bm["raw"]), vars))
				if strings.HasPrefix(rawBody, "{") {
					var obj map[string]any
					if err := json.Unmarshal([]byte(rawBody), &obj); err == nil {
						for _, k := range sortedMapKeys(obj) {
							params = append(params, ImportParam{
								Location: "body",
								Name:     k,
								Type:     jsonValueType(obj[k]),
							})
						}
					}
				}
			}
		}
	}

	rawURL = strings.TrimSpace(substitutePostmanVars(rawURL, vars))
	// Handle unresolved leading {{baseUrl}} placeholder or relative path when baseURLOverride is set.
	if baseURLOverride != "" {
		if strings.HasPrefix(rawURL, "{{") {
			if end := strings.Index(rawURL, "}}"); end > 0 {
				rest := rawURL[end+2:]
				if joined, err := joinBaseAndPath(baseURLOverride, rest); err == nil {
					rawURL = joined
				}
			}
		} else if strings.HasPrefix(rawURL, "/") {
			if joined, err := joinBaseAndPath(baseURLOverride, rawURL); err == nil {
				rawURL = joined
			}
		}
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https") || parsed.Hostname() == "" {
		b.addError(loc, 0, fmt.Sprintf("无法解析请求 URL %q（如有未定义变量，请填写基础 URL 覆盖）", redactURLForError(rawURL)))
		return
	}

	// Extract query params from URL query string too, then store clean endpoint URL.
	if parsed.RawQuery != "" {
		q := parsed.Query()
		for _, k := range sortedStringMapKeys(q) {
			params = append(params, ImportParam{Location: "query", Name: k, Type: "string"})
		}
	}
	cleanURL := stripQueryAndFragment(parsed)
	if origin := extractOrigin(cleanURL); origin != "" {
		b.addService(origin, title)
	}
	b.addEndpoint(cleanURL, method, params)
}

func extractPostmanURL(raw any, vars map[string]string) (string, []ImportParam) {
	if s, ok := raw.(string); ok {
		return s, nil
	}
	um := asMap(raw)
	if um == nil {
		return "", nil
	}
	var params []ImportParam
	for _, q := range asSlice(um["query"]) {
		if qm := asMap(q); qm != nil && !asBool(qm["disabled"]) {
			if k := strings.TrimSpace(asString(qm["key"])); k != "" {
				params = append(params, ImportParam{Location: "query", Name: k, Type: "string"})
			}
		}
	}
	for _, v := range asSlice(um["variable"]) {
		if vm := asMap(v); vm != nil {
			if k := strings.TrimSpace(asString(vm["key"])); k != "" {
				params = append(params, ImportParam{Location: "path", Name: k, Type: "string"})
			}
		}
	}
	if rawStr := strings.TrimSpace(asString(um["raw"])); rawStr != "" {
		return rawStr, params
	}
	protocol := strings.TrimSpace(asString(um["protocol"]))
	if protocol == "" {
		protocol = "https"
	}
	var host string
	switch h := um["host"].(type) {
	case string:
		host = h
	case []any:
		parts := make([]string, 0, len(h))
		for _, p := range h {
			if s := strings.TrimSpace(asString(p)); s != "" {
				parts = append(parts, s)
			}
		}
		host = strings.Join(parts, ".")
	}
	if port := strings.TrimSpace(asString(um["port"])); port != "" && host != "" {
		host += ":" + port
	}
	var pathStr string
	switch p := um["path"].(type) {
	case string:
		pathStr = p
	case []any:
		parts := make([]string, 0, len(p))
		for _, seg := range p {
			parts = append(parts, strings.TrimSpace(asString(seg)))
		}
		pathStr = strings.Join(parts, "/")
	}
	if host == "" {
		if pathStr != "" && !strings.HasPrefix(pathStr, "/") {
			pathStr = "/" + pathStr
		}
		return pathStr, params
	}
	out := protocol + "://" + host
	if pathStr != "" {
		if !strings.HasPrefix(pathStr, "/") {
			out += "/"
		}
		out += pathStr
	}
	return out, params
}

func substitutePostmanVars(s string, vars map[string]string) string {
	if !strings.Contains(s, "{{") || len(vars) == 0 {
		return s
	}
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	return s
}

// ---------- Plain-Text URL List & CSV Parsers ----------

func parseURLList(data []byte, baseURLOverride string) (*ImportParseResult, error) {
	b := newImportBuilder()
	lines := strings.Split(string(data), "\n")
	for i, rawLine := range lines {
		lineNum := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		method := ""
		target := line
		fields := strings.Fields(line)
		if len(fields) >= 2 && httpMethods[strings.ToUpper(fields[0])] {
			method = strings.ToUpper(fields[0])
			target = fields[1]
		} else if len(fields) > 1 {
			b.addError(fmt.Sprintf("第 %d 行", lineNum), lineNum, fmt.Sprintf("URL 包含非法空白字符: %q", redactURLForError(line)))
			continue
		}
		ingestURLEntry(b, target, method, baseURLOverride, fmt.Sprintf("第 %d 行", lineNum), lineNum)
	}
	return b.build("urls", "URL 列表"), nil
}

func parseCSVList(data []byte, baseURLOverride string) (*ImportParseResult, error) {
	b := newImportBuilder()
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	urlCol := -1
	methodCol := -1
	lineNum := 0
	headerChecked := false

	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		lineNum++
		if err != nil {
			b.addError(fmt.Sprintf("第 %d 行", lineNum), lineNum, "CSV 解析错误: "+err.Error())
			continue
		}
		if len(rec) == 0 {
			continue
		}
		first := strings.TrimSpace(rec[0])
		if first == "" && len(rec) == 1 {
			continue
		}
		if strings.HasPrefix(first, "#") {
			continue
		}

		if !headerChecked {
			headerChecked = true
			if uIdx, mIdx, isHeader := detectCSVHeader(rec); isHeader {
				urlCol = uIdx
				methodCol = mIdx
				continue
			}
		}

		var rawURL, method string
		if urlCol >= 0 {
			if urlCol < len(rec) {
				rawURL = strings.TrimSpace(rec[urlCol])
			}
			if methodCol >= 0 && methodCol < len(rec) {
				method = strings.ToUpper(strings.TrimSpace(rec[methodCol]))
			}
		} else {
			// Headerless CSV: support "METHOD,URL" or "URL,METHOD" or "URL".
			if len(rec) >= 2 && httpMethods[strings.ToUpper(strings.TrimSpace(rec[0]))] {
				method = strings.ToUpper(strings.TrimSpace(rec[0]))
				rawURL = strings.TrimSpace(rec[1])
			} else {
				rawURL = strings.TrimSpace(rec[0])
				if len(rec) >= 2 && httpMethods[strings.ToUpper(strings.TrimSpace(rec[1]))] {
					method = strings.ToUpper(strings.TrimSpace(rec[1]))
				}
			}
		}

		if rawURL == "" {
			b.addError(fmt.Sprintf("第 %d 行", lineNum), lineNum, "缺少 URL 字段")
			continue
		}
		if method != "" && !httpMethods[method] {
			b.addError(fmt.Sprintf("第 %d 行", lineNum), lineNum, fmt.Sprintf("不支持的 HTTP 方法: %s", method))
			continue
		}
		ingestURLEntry(b, rawURL, method, baseURLOverride, fmt.Sprintf("第 %d 行", lineNum), lineNum)
	}
	return b.build("csv", "CSV 列表"), nil
}

func detectCSVHeader(cols []string) (urlCol, methodCol int, isHeader bool) {
	urlCol, methodCol = -1, -1
	for i, c := range cols {
		lc := strings.ToLower(strings.TrimSpace(c))
		switch lc {
		case "url", "endpoint", "target", "uri", "path":
			if urlCol < 0 {
				urlCol = i
			}
		case "method", "http_method":
			if methodCol < 0 {
				methodCol = i
			}
		}
	}
	return urlCol, methodCol, urlCol >= 0
}

func ingestURLEntry(b *importBuilder, rawURL, explicitMethod, baseURLOverride, location string, lineNum int) {
	target := strings.TrimSpace(rawURL)
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") && baseURLOverride != "" {
		if joined, err := joinBaseAndPath(baseURLOverride, target); err == nil {
			target = joined
		}
	}
	u, err := url.Parse(target)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
		}
		b.addError(location, lineNum, fmt.Sprintf("无效 URL %q: %v", redactURLForError(rawURL), err))
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		b.addError(location, lineNum, fmt.Sprintf("无效 URL 协议 %q（仅支持 http/https）", redactURLForError(rawURL)))
		return
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		b.addError(location, lineNum, fmt.Sprintf("无效主机名: %q", redactURLForError(rawURL)))
		return
	}

	var params []ImportParam
	if u.RawQuery != "" {
		q := u.Query()
		for _, k := range sortedStringMapKeys(q) {
			params = append(params, ImportParam{Location: "query", Name: k, Type: "string"})
		}
	}

	origin := extractOrigin(u.String())
	if origin != "" {
		b.addService(origin, "")
	}

	cleanURL := stripQueryAndFragment(u)
	hasPath := u.Path != "" && u.Path != "/"
	if hasPath || explicitMethod != "" || len(params) > 0 {
		method := explicitMethod
		if method == "" {
			method = "GET"
		}
		b.addEndpoint(cleanURL, method, params)
	}
}

// ---------- SSRF-Safe Remote Spec Fetch ----------

var blockedRemoteHosts = map[string]bool{
	"localhost":                true,
	"localhost.localdomain":    true,
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"metadata":                 true,
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func validateRemoteIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("无效 IP 地址: %v", ip)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return fmt.Errorf("禁止访问回环地址 (%s)", addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("禁止访问链路本地/云元数据地址 (%s)", addr)
	}
	if addr.IsPrivate() {
		return fmt.Errorf("禁止访问内网私有地址 (%s)", addr)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("禁止访问保留地址 (%s)", addr)
	}
	if cgnatPrefix.Contains(addr) {
		return fmt.Errorf("禁止访问运营商级私有地址 (%s)", addr)
	}
	return nil
}

func validateRemoteSpecURL(rawURL string) (*url.URL, error) {
	u, err := validateBaseURL(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	if allowPrivateFetchForTest {
		return u, nil
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if blockedRemoteHosts[host] || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("远程 URL 目标 %q 属于受保护的本地或云元数据主机，已拒绝访问", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := validateRemoteIP(ip); err != nil {
			return nil, fmt.Errorf("远程 URL 被 SSRF 防护拦截: %w", err)
		}
	}
	return u, nil
}

func fetchRemoteSpec(ctx context.Context, rawURL string) ([]byte, string, error) {
	parsed, err := validateRemoteSpecURL(rawURL)
	if err != nil {
		return nil, "", err
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil, // do not bypass SSRF checks through an ambient HTTP proxy
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			host, port, serr := net.SplitHostPort(address)
			if serr != nil {
				return nil, serr
			}
			if allowPrivateFetchForTest {
				return dialer.DialContext(dctx, network, address)
			}
			ips, lerr := net.DefaultResolver.LookupIPAddr(dctx, host)
			if lerr != nil {
				return nil, fmt.Errorf("DNS 解析失败 (%s): %w", host, lerr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("DNS 未返回任何 IP (%s)", host)
			}
			var safeIP net.IP
			for _, ipAddr := range ips {
				if verr := validateRemoteIP(ipAddr.IP); verr != nil {
					return nil, fmt.Errorf("远程 URL 被 SSRF 防护拦截 (%s): %w", host, verr)
				}
				if safeIP == nil {
					safeIP = ipAddr.IP
				}
			}
			return dialer.DialContext(dctx, network, net.JoinHostPort(safeIP.String(), port))
		},
	}

	client := &http.Client{
		Timeout:   importRemoteTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= importMaxRedirects {
				return fmt.Errorf("远程 URL 重定向次数超过上限 (%d)", importMaxRedirects)
			}
			if _, verr := validateRemoteSpecURL(req.URL.String()); verr != nil {
				return verr
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json, application/yaml, text/yaml, text/plain, */*")
	req.Header.Set("User-Agent", "ARTEX-Asset-Importer/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("拉取远程规范失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("远程服务器返回 HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, importMaxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("读取远程响应失败: %w", err)
	}
	if len(data) > importMaxBytes {
		return nil, "", fmt.Errorf("远程文件超过 %d MB 大小限制", importMaxBytes>>20)
	}
	filename := filepath.Base(parsed.Path)
	if filename == "." || filename == "/" {
		filename = ""
	}
	return data, filename, nil
}

// ---------- URL & Type Helpers ----------

func extractOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func stripQueryAndFragment(u *url.URL) string {
	clone := *u
	clone.User = nil
	clone.RawQuery = ""
	clone.Fragment = ""
	return db.NormalizeURL(clone.String())
}

var authSchemeValueRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+\S+`)

// redactURLForError strips URL userinfo, query string values, fragments, and
// inline Bearer/Basic tokens before echoing a URL or line in an error message.
func redactURLForError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && (u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "") {
		clone := *u
		hadUser := clone.User != nil
		clone.User = nil
		hasQuery := clone.RawQuery != ""
		hasFragment := clone.Fragment != ""
		clone.RawQuery = ""
		clone.Fragment = ""
		out := clone.String()
		if hadUser {
			if idx := strings.Index(out, "://"); idx >= 0 {
				out = out[:idx+3] + "[REDACTED]@" + out[idx+3:]
			}
		}
		if hasQuery {
			out += "?[REDACTED]"
		}
		if hasFragment {
			out += "#[REDACTED]"
		}
		return authSchemeValueRe.ReplaceAllString(out, "$1 [REDACTED]")
	}
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx] + "#[REDACTED]"
	}
	if idx := strings.Index(s, "?"); idx >= 0 {
		s = s[:idx] + "?[REDACTED]"
	}
	if schemeIdx := strings.Index(s, "://"); schemeIdx >= 0 {
		afterScheme := s[schemeIdx+3:]
		slashIdx := strings.Index(afterScheme, "/")
		authority := afterScheme
		rest := ""
		if slashIdx >= 0 {
			authority = afterScheme[:slashIdx]
			rest = afterScheme[slashIdx:]
		}
		if atIdx := strings.LastIndex(authority, "@"); atIdx >= 0 {
			s = s[:schemeIdx+3] + "[REDACTED]@" + authority[atIdx+1:] + rest
		}
	}
	return authSchemeValueRe.ReplaceAllString(s, "$1 [REDACTED]")
}

func joinBaseAndPath(baseRaw, relPath string) (string, error) {
	bu, err := validateBaseURL(baseRaw)
	if err != nil {
		return "", err
	}
	basePath := strings.TrimRight(bu.Path, "/")
	relPath = strings.TrimSpace(relPath)
	if relPath != "" && !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	// Preserve OpenAPI template braces like /v1/users/{id} without percent-encoding them.
	out := strings.ToLower(bu.Scheme) + "://" + strings.ToLower(bu.Host) + basePath + relPath
	return db.NormalizeURL(out), nil
}

func resolveAgainstBase(baseRaw, candidate string) (string, bool) {
	if _, err := validateBaseURL(candidate); err == nil {
		return candidate, true
	}
	if strings.HasPrefix(candidate, "/") {
		if joined, err := joinBaseAndPath(baseRaw, candidate); err == nil {
			return joined, true
		}
	}
	return "", false
}

func asMap(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out
	default:
		return nil
	}
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func asBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func jsonValueType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64, int, int64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return ""
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringMapKeys(m url.Values) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
