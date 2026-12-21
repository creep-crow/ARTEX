package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	if !committed.Committed || committed.ImportedServices != 1 || committed.ImportedEndpoints != 2 {
		t.Fatalf("unexpected commit result: %+v", committed)
	}
	if committed.CompanyName != companyName {
		t.Fatalf("company_name=%q want %q", committed.CompanyName, companyName)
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
