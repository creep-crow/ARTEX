package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseImportOpenAPI30YAML(t *testing.T) {
	spec := `
openapi: 3.0.3
info:
  title: Acme Commerce API
  version: 1.0.0
servers:
  - url: https://api.acme.example
components:
  parameters:
    PageParam:
      name: page
      in: query
      schema:
        type: integer
  schemas:
    CreateOrder:
      type: object
      properties:
        sku:
          type: string
        quantity:
          type: integer
paths:
  /v1/orders:
    get:
      parameters:
        - $ref: '#/components/parameters/PageParam'
        - name: status
          in: query
          schema:
            type: string
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateOrder'
  /v1/users/{id}:
    get:
      parameters:
        - name: id
          in: path
          schema:
            type: string
`
	res, err := parseImportContent([]byte(spec), "auto", "acme-openapi.yaml", "")
	if err != nil {
		t.Fatalf("parseImportContent failed: %v", err)
	}
	if res.DetectedFormat != "openapi" || res.DetectedLabel != "OpenAPI 3.0" {
		t.Fatalf("detected=%s/%s want openapi/OpenAPI 3.0", res.DetectedFormat, res.DetectedLabel)
	}
	if len(res.Services) != 1 || res.Services[0].URL != "https://api.acme.example" {
		t.Fatalf("services=%+v", res.Services)
	}
	if res.Services[0].PageTitle != "Acme Commerce API" {
		t.Fatalf("page_title=%q want Acme Commerce API", res.Services[0].PageTitle)
	}
	if len(res.Endpoints) != 3 {
		t.Fatalf("endpoints=%d want 3: %+v", len(res.Endpoints), res.Endpoints)
	}
	// GET /v1/orders should have 2 query params (page, status)
	var getOrders, postOrders *ImportEndpoint
	for i := range res.Endpoints {
		ep := &res.Endpoints[i]
		if ep.URL == "https://api.acme.example/v1/orders" && ep.Method == "GET" {
			getOrders = ep
		}
		if ep.URL == "https://api.acme.example/v1/orders" && ep.Method == "POST" {
			postOrders = ep
		}
	}
	if getOrders == nil || len(getOrders.Params) != 2 {
		t.Fatalf("GET /v1/orders params=%+v", getOrders)
	}
	if postOrders == nil || len(postOrders.Params) != 2 {
		t.Fatalf("POST /v1/orders params=%+v", postOrders)
	}
	if postOrders.Params[0].Location != "body" {
		t.Fatalf("expected body param location, got %+v", postOrders.Params[0])
	}
}

func TestParseImportOpenAPI31RelativeServerWithBaseOverride(t *testing.T) {
	spec := `{
  "openapi": "3.1.0",
  "info": {"title": "Payments"},
  "servers": [{"url": "/api/v2"}],
  "paths": {
    "/charges": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "amount": {"type": ["integer", "null"]}
                }
              }
            }
          }
        }
      }
    }
  }
}`
	// Without base_url override, relative server produces actionable error.
	resNoBase, err := parseImportContent([]byte(spec), "auto", "spec.json", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resNoBase.Errors) == 0 {
		t.Fatalf("expected error for relative server without base_url")
	}

	// With base_url override, relative server path is preserved and resolved.
	res, err := parseImportContent([]byte(spec), "auto", "spec.json", "https://pay.acme.example")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.DetectedLabel != "OpenAPI 3.1" {
		t.Fatalf("label=%q want OpenAPI 3.1", res.DetectedLabel)
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].URL != "https://pay.acme.example/api/v2/charges" {
		t.Fatalf("endpoints=%+v", res.Endpoints)
	}
	if len(res.Endpoints[0].Params) != 1 || res.Endpoints[0].Params[0].Type != "integer" {
		t.Fatalf("params=%+v", res.Endpoints[0].Params)
	}
}

func TestParseImportSwagger20JSON(t *testing.T) {
	spec := `{
  "swagger": "2.0",
  "info": {"title": "Legacy Petstore"},
  "host": "petstore.acme.example",
  "basePath": "/v2",
  "schemes": ["https"],
  "definitions": {
    "Pet": {
      "type": "object",
      "properties": {
        "name": {"type": "string"},
        "tag": {"type": "string"}
      }
    }
  },
  "paths": {
    "/pets": {
      "post": {
        "parameters": [
          {"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}
        ]
      }
    }
  }
}`
	res, err := parseImportContent([]byte(spec), "auto", "swagger.json", "")
	if err != nil {
		t.Fatalf("parseImportContent failed: %v", err)
	}
	if res.DetectedFormat != "swagger" || res.DetectedLabel != "Swagger 2.0" {
		t.Fatalf("detected=%s/%s", res.DetectedFormat, res.DetectedLabel)
	}
	if len(res.Services) != 1 || res.Services[0].URL != "https://petstore.acme.example" {
		t.Fatalf("services=%+v", res.Services)
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].URL != "https://petstore.acme.example/v2/pets" || len(res.Endpoints[0].Params) != 2 {
		t.Fatalf("endpoints=%+v", res.Endpoints)
	}
}

func TestParseImportPostmanV21(t *testing.T) {
	spec := `{
  "info": {
    "_postman_id": "1234",
    "name": "Acme Postman",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "variable": [
    {"key": "baseUrl", "value": "https://api.postman.example"}
  ],
  "item": [
    {
      "name": "Orders",
      "item": [
        {
          "name": "List Orders",
          "request": {
            "method": "GET",
            "header": [{"key": "X-Tenant", "value": "acme"}],
            "url": {
              "raw": "{{baseUrl}}/v1/orders?limit=20",
              "query": [{"key": "limit", "value": "20"}]
            }
          }
        },
        {
          "name": "Create Order",
          "request": {
            "method": "POST",
            "url": "{{baseUrl}}/v1/orders",
            "body": {
              "mode": "raw",
              "raw": "{\"sku\":\"A1\",\"qty\":2}"
            }
          }
        },
        {
          "name": "Broken Request",
          "request": {
            "method": "GET",
            "url": "not-a-url"
          }
        }
      ]
    }
  ]
}`
	res, err := parseImportContent([]byte(spec), "auto", "collection.json", "")
	if err != nil {
		t.Fatalf("parseImportContent failed: %v", err)
	}
	if res.DetectedFormat != "postman" || res.DetectedLabel != "Postman v2.1" {
		t.Fatalf("detected=%s/%s", res.DetectedFormat, res.DetectedLabel)
	}
	if len(res.Services) != 1 || res.Services[0].URL != "https://api.postman.example" {
		t.Fatalf("services=%+v", res.Services)
	}
	if len(res.Endpoints) != 2 {
		t.Fatalf("endpoints=%+v", res.Endpoints)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Location, "Broken Request") {
		t.Fatalf("expected 1 error for Broken Request, got %+v", res.Errors)
	}
}

func TestParseImportURLListAndCSVPartialErrors(t *testing.T) {
	urlList := `
# discovered endpoints
https://recon.acme.example/v1/health
POST https://recon.acme.example/v1/login?redirect=/home
ftp://invalid-scheme.example/file
not a valid url line
// another comment
https://recon.acme.example/v1/health
`
	res, err := parseImportContent([]byte(urlList), "auto", "urls.txt", "")
	if err != nil {
		t.Fatalf("parseImportContent urls failed: %v", err)
	}
	if res.DetectedFormat != "urls" {
		t.Fatalf("detected=%s want urls", res.DetectedFormat)
	}
	if len(res.Services) != 1 || len(res.Endpoints) != 2 {
		t.Fatalf("services=%d endpoints=%d", len(res.Services), len(res.Endpoints))
	}
	if len(res.Errors) != 2 {
		t.Fatalf("expected 2 malformed line errors, got %+v", res.Errors)
	}
	if res.Errors[0].Line == 0 || res.Errors[1].Line == 0 {
		t.Fatalf("expected line numbers in errors, got %+v", res.Errors)
	}

	csvText := "method,url\nGET,https://csv.acme.example/items?page=1\nDELETE,https://csv.acme.example/items/1\nBADMETHOD,https://csv.acme.example/bad\n"
	csvRes, err := parseImportContent([]byte(csvText), "auto", "targets.csv", "")
	if err != nil {
		t.Fatalf("parseImportContent csv failed: %v", err)
	}
	if csvRes.DetectedFormat != "csv" {
		t.Fatalf("detected=%s want csv", csvRes.DetectedFormat)
	}
	if len(csvRes.Services) != 1 || len(csvRes.Endpoints) != 2 || len(csvRes.Errors) != 1 {
		t.Fatalf("csv services=%d endpoints=%d errors=%+v", len(csvRes.Services), len(csvRes.Endpoints), csvRes.Errors)
	}
}

func TestParseImportEnforces5000Cap(t *testing.T) {
	var buf bytes.Buffer
	for i := range 5010 {
		fmt.Fprintf(&buf, "https://cap.acme.example/ep/%d\n", i)
	}
	res, err := parseImportContent(buf.Bytes(), "urls", "big.txt", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected truncated=true")
	}
	if got := len(res.Services) + len(res.Endpoints); got != importMaxAssets {
		t.Fatalf("capped total=%d want %d", got, importMaxAssets)
	}
}

func TestSSRFGuardBlocksPrivateAndMetadataTargets(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/openapi.json",
		"http://localhost:8080/swagger.json",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://10.0.0.1/spec.yaml",
		"http://192.168.1.10/spec.yaml",
		"http://[::1]/spec.yaml",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"file:///etc/passwd",
	}
	for _, u := range blocked {
		if _, err := validateRemoteSpecURL(u); err == nil {
			t.Errorf("expected SSRF guard to block %q, but it was allowed", u)
		}
	}
	if _, err := validateRemoteSpecURL("https://petstore3.swagger.io/api/v3/openapi.json"); err != nil {
		t.Errorf("expected public URL to pass static validation, got: %v", err)
	}
}

func TestImportAssetsHTTPDryRunCommitAndReimportIdempotency(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("api-%d.importtest.example", stamp)
	rootDom := fmt.Sprintf("importtest.example")
	companyName := fmt.Sprintf("Import Test Co %d", stamp)

	companyID, _, err := m.pg.Companies().UpsertCompany(companyName, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Assets().DeleteByHost(host)
		_, _ = m.pg.Assets().DeleteByHost(rootDom)
		_ = m.pg.Companies().DeleteCompany(companyID)
	})

	s := &Server{m: m}

	specV1 := fmt.Sprintf(`openapi: 3.0.3
info:
  title: Import Test API
servers:
  - url: https://%s
paths:
  /v1/orders:
    get:
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                sku:
                  type: string
`, host)

	// 1. Multipart dry_run preview should parse accurately and write zero DB rows.
	sendMultipart := func(content string, dryRun bool) assetImportResponse {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, err := mw.CreateFormFile("file", "acme.yaml")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte(content))
		_ = mw.WriteField("company_id", fmt.Sprintf("%d", companyID))
		if dryRun {
			_ = mw.WriteField("dry_run", "true")
		}
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/assets/import", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		s.importAssets(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp assetImportResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return resp
	}

	preview := sendMultipart(specV1, true)
	if !preview.DryRun || preview.Committed {
		t.Fatalf("expected dry_run=true committed=false, got %+v", preview)
	}
	if preview.ServicesTotal != 1 || preview.EndpointsTotal != 2 || preview.NewCount != 3 || preview.ExistingCount != 0 {
		t.Fatalf("unexpected dry_run counts: %+v", preview)
	}
	existingCheck, err := m.pg.Assets().ExistingHTTPServiceURLs([]string{"https://" + host})
	if err != nil {
		t.Fatal(err)
	}
	if existingCheck["https://"+host] {
		t.Fatalf("dry_run unexpectedly wrote service to database")
	}

	// 2. Commit mode creates service, endpoints, root_domain, subdomain linked to company.
	committed := sendMultipart(specV1, false)
	if !committed.Committed || committed.CommitStatus != "success" || committed.ImportedServices != 1 || committed.ImportedEndpoints != 2 {
		t.Fatalf("unexpected commit result: %+v", committed)
	}
	if committed.CompanyName != companyName || !committed.CompanyLinked || committed.CompanyLinkError != "" {
		t.Fatalf("company link fields: name=%q linked=%v err=%q", committed.CompanyName, committed.CompanyLinked, committed.CompanyLinkError)
	}

	// Verify company scope was updated and assets are linked to company.
	scope, err := m.pg.Companies().GetScope(companyID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope) == 0 {
		t.Fatalf("expected company scope to include imported root domain")
	}

	// 3. Re-import dry_run reports all 3 items as existing.
	rePreview := sendMultipart(specV1, true)
	if rePreview.NewCount != 0 || rePreview.ExistingCount != 3 {
		t.Fatalf("expected re-import preview new=0 existing=3, got new=%d existing=%d", rePreview.NewCount, rePreview.ExistingCount)
	}

	// 4. Re-import commit with an added parameter merges cleanly with zero duplicate rows.
	specV2 := strings.Replace(specV1, "name: limit", "name: offset\n          in: query\n          schema:\n            type: integer\n        - name: limit", 1)
	_ = sendMultipart(specV2, false)

	var epCount int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM assets WHERE type = 'endpoint' AND domain = $1`, host).Scan(&epCount); err != nil {
		t.Fatal(err)
	}
	if epCount != 2 {
		t.Fatalf("duplicate endpoint rows created: count=%d want 2", epCount)
	}

	// 5. Remote SSRF target is rejected with 400.
	ssrfBody := bytes.NewBufferString(`{"url":"http://169.254.169.254/latest/meta-data/","dry_run":true}`)
	ssrfReq := httptest.NewRequest(http.MethodPost, "/api/assets/import", ssrfBody)
	ssrfReq.Header.Set("Content-Type", "application/json")
	ssrfRec := httptest.NewRecorder()
	s.importAssets(ssrfRec, ssrfReq)
	if ssrfRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF URL, got %d body=%s", ssrfRec.Code, ssrfRec.Body.String())
	}
}

func TestParseImportStripsCredentialsFromPreviewAndErrors(t *testing.T) {
	secrets := []string{
		"DUMMY_BEARER_TOKEN_001",
		"DUMMY_COOKIE_VAL_002",
		"DUMMY_API_KEY_003",
		"DUMMY_URL_PASS_004",
		"DUMMY_QUERY_SECRET_005",
		"DUMMY_URL_LIST_SECRET_006",
	}

	postmanSpec := `{
  "info": {
    "_postman_id": "cred-test",
    "name": "Cred Test Collection",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "variable": [
    {"key": "baseUrl", "value": "https://admin:DUMMY_URL_PASS_004@api.credtest.example"},
    {"key": "authToken", "value": "DUMMY_BEARER_TOKEN_001"},
    {"key": "querySecret", "value": "DUMMY_QUERY_SECRET_005"}
  ],
  "item": [
    {
      "name": "Authenticated Endpoint",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Authorization", "value": "Bearer {{authToken}}"},
          {"key": "Cookie", "value": "session=DUMMY_COOKIE_VAL_002"},
          {"key": "X-API-Key", "value": "DUMMY_API_KEY_003"}
        ],
        "url": {
          "raw": "{{baseUrl}}/v1/orders?limit=20&token={{querySecret}}",
          "query": [
            {"key": "limit", "value": "20"},
            {"key": "token", "value": "{{querySecret}}"}
          ]
        }
      }
    },
    {
      "name": "Broken URL With Secret",
      "request": {
        "method": "GET",
        "url": "not-a-url?token={{querySecret}}"
      }
    }
  ]
}`

	res, err := parseImportContent([]byte(postmanSpec), "postman", "creds.json", "")
	if err != nil {
		t.Fatalf("parseImportContent postman failed: %v", err)
	}
	if len(res.Endpoints) != 1 {
		t.Fatalf("endpoints=%d want 1", len(res.Endpoints))
	}
	if res.Endpoints[0].URL != "https://api.credtest.example/v1/orders" {
		t.Fatalf("expected userinfo stripped from URL, got %q", res.Endpoints[0].URL)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("expected 1 parse error for broken URL, got %+v", res.Errors)
	}

	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("postman parse output leaked secret %q: %s", secret, string(rawJSON))
		}
	}

	// Verify header/query parameter names are preserved as metadata.
	seenParams := make(map[string]bool)
	for _, p := range res.Endpoints[0].Params {
		seenParams[p.Location+":"+p.Name] = true
	}
	for _, want := range []string{"header:Authorization", "header:Cookie", "header:X-API-Key", "query:limit", "query:token"} {
		if !seenParams[want] {
			t.Errorf("expected metadata param %q to be preserved, got %+v", want, res.Endpoints[0].Params)
		}
	}

	// Verify invalid URL list lines also redact userinfo, query values, and Bearer tokens.
	urlList := "ftp://user:DUMMY_URL_LIST_SECRET_006@bad.example/path?access_token=DUMMY_URL_LIST_SECRET_006\nBearer DUMMY_BEARER_TOKEN_001 https://bad.example/path\n"
	urlRes, err := parseImportContent([]byte(urlList), "urls", "urls.txt", "")
	if err != nil {
		t.Fatalf("parseImportContent urls failed: %v", err)
	}
	urlJSON, err := json.Marshal(urlRes)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(urlJSON), secret) {
			t.Fatalf("url list parse output leaked secret %q: %s", secret, string(urlJSON))
		}
	}
}

func TestImportAssetsPostmanCredentialsStrippedInHTTPPreviewAndDB(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("cred-%d.importtest.example", stamp)
	t.Cleanup(func() {
		_, _ = m.pg.Assets().DeleteByHost(host)
		_, _ = m.pg.Assets().DeleteByHost("importtest.example")
	})

	secrets := []string{
		"DUMMY_BEARER_TOKEN_101",
		"DUMMY_COOKIE_VAL_102",
		"DUMMY_API_KEY_103",
		"DUMMY_URL_PASS_104",
		"DUMMY_QUERY_SECRET_105",
		"DUMMY_ERR_SECRET_106",
	}

	postmanSpec := fmt.Sprintf(`{
  "info": {
    "_postman_id": "http-cred-test",
    "name": "HTTP Cred Test",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "variable": [
    {"key": "token", "value": "DUMMY_BEARER_TOKEN_101"}
  ],
  "item": [
    {
      "name": "Get Orders",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Authorization", "value": "Bearer {{token}}"},
          {"key": "Cookie", "value": "sid=DUMMY_COOKIE_VAL_102"},
          {"key": "X-API-Key", "value": "DUMMY_API_KEY_103"}
        ],
        "url": "https://admin:DUMMY_URL_PASS_104@%s/v1/orders?api_key=DUMMY_QUERY_SECRET_105"
      }
    },
    {
      "name": "Invalid Endpoint",
      "request": {
        "method": "GET",
        "url": "ftp://user:DUMMY_ERR_SECRET_106@%s/bad?secret=DUMMY_ERR_SECRET_106"
      }
    }
  ]
}`, host, host)

	s := &Server{m: m}
	callImport := func(dryRun bool) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"content":  postmanSpec,
			"filename": "collection.json",
			"format":   "postman",
			"dry_run":  dryRun,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/assets/import", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.importAssets(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("import dry_run=%v status=%d body=%s", dryRun, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	previewBody := callImport(true)
	for _, secret := range secrets {
		if strings.Contains(previewBody, secret) {
			t.Fatalf("dry_run preview response leaked secret %q: %s", secret, previewBody)
		}
	}

	commitBody := callImport(false)
	for _, secret := range secrets {
		if strings.Contains(commitBody, secret) {
			t.Fatalf("commit response leaked secret %q: %s", secret, commitBody)
		}
	}

	rows, err := m.pg.Query(`SELECT row_to_json(assets)::text FROM assets WHERE domain = $1`, host)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	rowCount := 0
	for rows.Next() {
		var rowJSON string
		if err := rows.Scan(&rowJSON); err != nil {
			t.Fatal(err)
		}
		rowCount++
		for _, secret := range secrets {
			if strings.Contains(rowJSON, secret) {
				t.Fatalf("persisted DB record leaked secret %q: row=%s", secret, rowJSON)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if rowCount == 0 {
		t.Fatalf("expected persisted assets for host %s", host)
	}
}

func TestCommitImportAssetsExplicitCountsAndStatus(t *testing.T) {
	makeParsed := func() *ImportParseResult {
		return &ImportParseResult{
			DetectedFormat: "openapi",
			DetectedLabel:  "OpenAPI 3.0",
			Services: []ImportService{
				{URL: "https://svc1.example.com"},
				{URL: "https://svc2.example.com"},
			},
			Endpoints: []ImportEndpoint{
				{URL: "https://svc1.example.com/a", Method: "GET"},
				{URL: "https://svc1.example.com/b", Method: "POST"},
				{URL: "https://svc2.example.com/c", Method: "DELETE"},
			},
		}
	}

	t.Run("partial success: 2 services ok, 3 endpoints fail", func(t *testing.T) {
		parsed := makeParsed()
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			Errors:         []ImportError{},
		}
		commitImportAssets(&resp, parsed, nil, importCommitter{
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) { return 1, nil },
			upsertEndpoint:    func(req db.UpsertEndpointReq) (int64, error) { return 0, errors.New("db write error") },
		})

		if resp.Committed {
			t.Fatalf("expected committed=false on partial failure, got true")
		}
		if resp.CommitStatus != "partial" {
			t.Fatalf("commit_status=%q want partial", resp.CommitStatus)
		}
		if resp.ImportedServices != 2 || resp.ImportedEndpoints != 0 {
			t.Fatalf("imported=(%d,%d) want (2,0)", resp.ImportedServices, resp.ImportedEndpoints)
		}
		if resp.FailedServices != 0 || resp.FailedEndpoints != 3 {
			t.Fatalf("failed=(%d,%d) want (0,3)", resp.FailedServices, resp.FailedEndpoints)
		}

		// Verify imported_endpoints: 0 is explicitly present in JSON (not omitted by omitempty).
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		epVal, ok := m["imported_endpoints"]
		if !ok || epVal != float64(0) {
			t.Fatalf("expected explicit imported_endpoints=0 in JSON, got ok=%v val=%v json=%s", ok, epVal, string(raw))
		}
	})

	t.Run("total failure: all services and endpoints fail", func(t *testing.T) {
		parsed := makeParsed()
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			Errors:         []ImportError{},
		}
		commitImportAssets(&resp, parsed, nil, importCommitter{
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) { return 0, errors.New("service write failed") },
			upsertEndpoint:    func(req db.UpsertEndpointReq) (int64, error) { return 0, errors.New("endpoint write failed") },
		})

		if resp.Committed {
			t.Fatalf("expected committed=false when 0 assets written")
		}
		if resp.CommitStatus != "failed" {
			t.Fatalf("commit_status=%q want failed", resp.CommitStatus)
		}
		if resp.ImportedServices != 0 || resp.ImportedEndpoints != 0 {
			t.Fatalf("imported=(%d,%d) want (0,0)", resp.ImportedServices, resp.ImportedEndpoints)
		}
		if resp.FailedServices != 2 || resp.FailedEndpoints != 3 {
			t.Fatalf("failed=(%d,%d) want (2,3)", resp.FailedServices, resp.FailedEndpoints)
		}
	})

	t.Run("company scope linking failure reported accurately", func(t *testing.T) {
		parsed := makeParsed()
		cid := int64(42)
		company := &db.Company{ID: cid, Name: "Acme Corp"}
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			CompanyID:      &cid,
			CompanyName:    company.Name,
			Errors:         []ImportError{},
		}
		commitImportAssets(&resp, parsed, company, importCommitter{
			addCompanyScope: func(companyID int64, inputs []db.ScopeInput, reason string) (int, int, int, []string, error) {
				return 0, 0, 0, nil, errors.New("scope limit exceeded")
			},
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) { return 1, nil },
			upsertEndpoint:    func(req db.UpsertEndpointReq) (int64, error) { return 1, nil },
		})

		if resp.CompanyLinked {
			t.Fatalf("expected company_linked=false when AddScopeInputsChecked fails")
		}
		if resp.CompanyLinkError == "" {
			t.Fatalf("expected non-empty company_link_error")
		}
		if resp.Committed || resp.CommitStatus != "partial" {
			t.Fatalf("expected committed=false commit_status=partial, got committed=%v status=%q", resp.Committed, resp.CommitStatus)
		}
		if resp.ErrorCount != 1 {
			t.Fatalf("expected 1 recorded error for company link failure, got %+v", resp.Errors)
		}
	})

	t.Run("full success with company linking", func(t *testing.T) {
		parsed := makeParsed()
		cid := int64(42)
		company := &db.Company{ID: cid, Name: "Acme Corp"}
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			CompanyID:      &cid,
			CompanyName:    company.Name,
			Errors:         []ImportError{},
		}
		var nextID int64 = 100
		commitImportAssets(&resp, parsed, company, importCommitter{
			addCompanyScope: func(companyID int64, inputs []db.ScopeInput, reason string) (int, int, int, []string, error) {
				return len(inputs), 0, 0, nil, nil
			},
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) {
				nextID++
				return nextID, nil
			},
			upsertEndpoint: func(req db.UpsertEndpointReq) (int64, error) {
				nextID++
				return nextID, nil
			},
			getAssetsByIDs: func(ids []int64) ([]*db.Asset, error) {
				out := make([]*db.Asset, 0, len(ids))
				for _, id := range ids {
					c := cid
					out = append(out, &db.Asset{ID: id, CompanyID: &c})
				}
				return out, nil
			},
		})

		if !resp.Committed || resp.CommitStatus != "success" {
			t.Fatalf("expected committed=true commit_status=success, got committed=%v status=%q", resp.Committed, resp.CommitStatus)
		}
		if !resp.CompanyScopeSaved || !resp.CompanyLinked || resp.CompanyLinkError != "" {
			t.Fatalf("expected company_scope_saved=true company_linked=true with no error, got scope_saved=%v linked=%v err=%q",
				resp.CompanyScopeSaved, resp.CompanyLinked, resp.CompanyLinkError)
		}
		if resp.CompanyLinkedAssets != 5 || resp.CompanyUnchangedAssets != 0 {
			t.Fatalf("expected linked_assets=5 unchanged=0, got linked=%d unchanged=%d",
				resp.CompanyLinkedAssets, resp.CompanyUnchangedAssets)
		}
	})

	t.Run("zero writes with company selected never reports company_linked", func(t *testing.T) {
		parsed := makeParsed()
		cid := int64(42)
		company := &db.Company{ID: cid, Name: "Acme Corp"}
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			CompanyID:      &cid,
			CompanyName:    company.Name,
			Errors:         []ImportError{},
		}
		commitImportAssets(&resp, parsed, company, importCommitter{
			addCompanyScope: func(companyID int64, inputs []db.ScopeInput, reason string) (int, int, int, []string, error) {
				return len(inputs), 0, 0, nil, nil
			},
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) { return 0, errors.New("service write failed") },
			upsertEndpoint:    func(req db.UpsertEndpointReq) (int64, error) { return 0, errors.New("endpoint write failed") },
			getAssetsByIDs: func(ids []int64) ([]*db.Asset, error) {
				t.Fatalf("getAssetsByIDs should not be called when 0 assets were written")
				return nil, nil
			},
		})

		if resp.Committed || resp.CommitStatus != "failed" {
			t.Fatalf("expected committed=false commit_status=failed, got committed=%v status=%q", resp.Committed, resp.CommitStatus)
		}
		if !resp.CompanyScopeSaved {
			t.Fatalf("expected company_scope_saved=true when scope rules were saved")
		}
		if resp.CompanyLinked {
			t.Fatalf("expected company_linked=false when 0 assets were written")
		}
		if resp.CompanyLinkedAssets != 0 || resp.CompanyUnchangedAssets != 0 {
			t.Fatalf("expected linked=0 unchanged=0, got linked=%d unchanged=%d", resp.CompanyLinkedAssets, resp.CompanyUnchangedAssets)
		}
	})

	t.Run("existing explicit company ownership preserved reports company_linked=false", func(t *testing.T) {
		parsed := makeParsed()
		selectedCID := int64(42)
		existingCID := int64(99)
		company := &db.Company{ID: selectedCID, Name: "Target Corp"}
		resp := assetImportResponse{
			DryRun:         false,
			ServicesTotal:  len(parsed.Services),
			EndpointsTotal: len(parsed.Endpoints),
			TotalAssets:    len(parsed.Services) + len(parsed.Endpoints),
			CompanyID:      &selectedCID,
			CompanyName:    company.Name,
			Errors:         []ImportError{},
		}
		var nextID int64 = 200
		commitImportAssets(&resp, parsed, company, importCommitter{
			addCompanyScope: func(companyID int64, inputs []db.ScopeInput, reason string) (int, int, int, []string, error) {
				return len(inputs), 0, 0, nil, nil
			},
			upsertHTTPService: func(req db.UpsertHTTPServiceReq) (int64, error) {
				nextID++
				return nextID, nil
			},
			upsertEndpoint: func(req db.UpsertEndpointReq) (int64, error) {
				nextID++
				return nextID, nil
			},
			getAssetsByIDs: func(ids []int64) ([]*db.Asset, error) {
				out := make([]*db.Asset, 0, len(ids))
				for _, id := range ids {
					c := existingCID
					out = append(out, &db.Asset{ID: id, CompanyID: &c})
				}
				return out, nil
			},
		})

		if !resp.CompanyScopeSaved {
			t.Fatalf("expected company_scope_saved=true")
		}
		if resp.CompanyLinked {
			t.Fatalf("expected company_linked=false when existing records retain original explicit company ownership")
		}
		if resp.CompanyLinkedAssets != 0 || resp.CompanyUnchangedAssets != 5 {
			t.Fatalf("expected linked=0 unchanged=5, got linked=%d unchanged=%d", resp.CompanyLinkedAssets, resp.CompanyUnchangedAssets)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestImportErrorSummariesHideRawURLsAndCredentialsOffline(t *testing.T) {
	t.Run("OpenAPI invalid serverURL with credentials and query secret is not echoed in preview errors", func(t *testing.T) {
		secrets := []string{
			"DUMMY_OPENAPI_SRV_USER",
			"DUMMY_OPENAPI_SRV_PASS",
			"DUMMY_OPENAPI_SRV_TOKEN",
			"secret.openapi.invalid",
			"/relative/v1",
		}
		specs := []string{
			`{
				"openapi": "3.0.3",
				"info": {"title": "Bad Server"},
				"servers": [{"url": "ftp://DUMMY_OPENAPI_SRV_USER:DUMMY_OPENAPI_SRV_PASS@secret.openapi.invalid/v1?token=DUMMY_OPENAPI_SRV_TOKEN"}],
				"paths": {"/health": {"get": {}}}
			}`,
			`{
				"openapi": "3.0.3",
				"info": {"title": "Relative Server With Token"},
				"servers": [{"url": "/relative/v1?token=DUMMY_OPENAPI_SRV_TOKEN"}],
				"paths": {"/health": {"get": {}}}
			}`,
		}
		for _, spec := range specs {
			res, err := parseImportContent([]byte(spec), "openapi", "spec.json", "")
			if err != nil {
				t.Fatalf("parseImportContent returned unexpected err: %v", err)
			}
			if len(res.Errors) == 0 {
				t.Fatalf("expected preview error for invalid OpenAPI servers URL")
			}
			rawJSON, _ := json.Marshal(res)
			for _, secret := range secrets {
				if strings.Contains(string(rawJSON), secret) {
					t.Fatalf("OpenAPI preview error leaked %q: %s", secret, string(rawJSON))
				}
			}
		}
	})

	t.Run("remote fetch invalid URL and offline transport error strip raw URL and sensitive query string", func(t *testing.T) {
		secrets := []string{
			"DUMMY_FETCH_USER",
			"DUMMY_FETCH_PASS",
			"DUMMY_FETCH_QUERY_SECRET",
			"DUMMY_FETCH_SIG",
			"spec.offline.example",
			"bad host",
		}

		// 1. Invalid URL rejected before network.
		_, _, err := fetchRemoteSpec(context.Background(), "http://DUMMY_FETCH_USER:DUMMY_FETCH_PASS@bad host/spec.yaml?token=DUMMY_FETCH_QUERY_SECRET")
		if err == nil {
			t.Fatalf("expected error for invalid remote URL")
		}
		for _, secret := range secrets {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("invalid remote URL error leaked %q: %v", secret, err)
			}
		}

		// 2. Offline RoundTripper error wrapped by http.Client.Do into *url.Error containing the full request URL.
		prevRT := remoteSpecRoundTripperForTest
		t.Cleanup(func() { remoteSpecRoundTripperForTest = prevRT })
		remoteSpecRoundTripperForTest = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})

		rawRemoteURL := "https://DUMMY_FETCH_USER:DUMMY_FETCH_PASS@spec.offline.example/openapi.yaml?access_token=DUMMY_FETCH_QUERY_SECRET&sig=DUMMY_FETCH_SIG#frag"
		_, _, err = fetchRemoteSpec(context.Background(), rawRemoteURL)
		if err == nil {
			t.Fatalf("expected offline transport error")
		}
		for _, secret := range secrets {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("remote fetch error leaked %q: %v", secret, err)
			}
		}
		if !strings.Contains(err.Error(), "拉取远程规范失败") {
			t.Fatalf("expected summarized fetch error, got: %v", err)
		}

		// 3. Offline RoundTripper returning an inner error that itself embeds the raw URL with credentials.
		remoteSpecRoundTripperForTest = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("upstream failed for %s", req.URL.String())
		})
		_, _, err = fetchRemoteSpec(context.Background(), rawRemoteURL)
		if err == nil {
			t.Fatalf("expected offline transport error")
		}
		for _, secret := range secrets {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("inner URL error leaked %q: %v", secret, err)
			}
		}
	})
}

func TestImportAssetsPreservesExplicitCompanyOwnershipInDB(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })

	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("owned-%d.importtest.example", stamp)
	compAID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("ExplicitOwnerA-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	compBID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("TargetCompanyB-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Assets().DeleteByHost(host)
		_, _ = m.pg.Assets().DeleteByHost("importtest.example")
		_ = m.pg.Companies().DeleteCompany(compAID)
		_ = m.pg.Companies().DeleteCompany(compBID)
	})

	// Seed an existing HTTP service and endpoint, then explicitly assign them to Company A.
	svcID, err := m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + host})
	if err != nil {
		t.Fatal(err)
	}
	epID, err := m.pg.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + host + "/v1/items", Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE assets SET company_id = $1, company_source = 'explicit' WHERE id IN ($2, $3)`, compAID, svcID, epID); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	payload, _ := json.Marshal(map[string]any{
		"content":    fmt.Sprintf("GET https://%s/v1/items\n", host),
		"format":     "urls",
		"company_id": compBID,
		"dry_run":    false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/assets/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.importAssets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String())
	}

	var resp assetImportResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.CompanyScopeSaved {
		t.Fatalf("expected company_scope_saved=true, got %+v", resp)
	}
	if resp.CompanyLinked {
		t.Fatalf("expected company_linked=false when explicit ownership is preserved, got %+v", resp)
	}
	if resp.CompanyLinkedAssets != 0 || resp.CompanyUnchangedAssets != 2 {
		t.Fatalf("expected linked=0 unchanged=2, got linked=%d unchanged=%d", resp.CompanyLinkedAssets, resp.CompanyUnchangedAssets)
	}

	// Verify DB rows truly retained Company A explicit ownership.
	assets, err := m.pg.Assets().GetByIDs([]int64{svcID, epID})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if a.CompanyID == nil || *a.CompanyID != compAID {
			t.Fatalf("expected asset %d to preserve company_id=%d, got %v", a.ID, compAID, a.CompanyID)
		}
	}

	// Also verify offline remote fetch HTTP 400 response strips sensitive query string end-to-end.
	prevRT := remoteSpecRoundTripperForTest
	t.Cleanup(func() { remoteSpecRoundTripperForTest = prevRT })
	remoteSpecRoundTripperForTest = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})
	remotePayload, _ := json.Marshal(map[string]any{
		"url":     "https://user:DUMMY_HTTP_PASS@spec.offline.example/openapi.yaml?api_key=DUMMY_HTTP_QUERY_SECRET",
		"dry_run": true,
	})
	remoteReq := httptest.NewRequest(http.MethodPost, "/api/assets/import", bytes.NewReader(remotePayload))
	remoteReq.Header.Set("Content-Type", "application/json")
	remoteRec := httptest.NewRecorder()
	s.importAssets(remoteRec, remoteReq)
	if remoteRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on offline remote fetch failure, got %d body=%s", remoteRec.Code, remoteRec.Body.String())
	}
	for _, secret := range []string{"DUMMY_HTTP_PASS", "DUMMY_HTTP_QUERY_SECRET", "spec.offline.example"} {
		if strings.Contains(remoteRec.Body.String(), secret) {
			t.Fatalf("HTTP 400 remote fetch response leaked %q: %s", secret, remoteRec.Body.String())
		}
	}
}
