package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func newWorkspaceTestServer(t *testing.T) (workDir string, handler http.Handler, authHeader string) {
	t.Helper()
	workDir = t.TempDir()
	s := &Server{
		m: &Manager{dir: workDir},
	}
	tok := testAdminToken(t, s)
	return workDir, s.Handler(), "Bearer " + tok
}

func doWSRequest(t *testing.T, handler http.Handler, authHeader, method, target string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.Header.Set("Authorization", authHeader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func makeMultipartUpload(t *testing.T, files map[string][]byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, content := range files {
		fw, err := mw.CreateFormFile("file", name)
		if err != nil {
			t.Fatalf("CreateFormFile(%q): %v", name, err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatalf("Write(%q): %v", name, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart Close: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func TestWorkspaceNormalOperations(t *testing.T) {
	workDir, handler, auth := newWorkspaceTestServer(t)

	// 1. mkdir
	rec := doWSRequest(t, handler, auth, "POST", "/api/workspace/mkdir", strings.NewReader(`{"path":"notes/sub"}`), "application/json")
	if rec.Code != 200 {
		t.Fatalf("mkdir status=%d body=%s", rec.Code, rec.Body.String())
	}
	var mkResp struct {
		OK   bool   `json:"ok"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &mkResp); err != nil || !mkResp.OK || mkResp.Path != "notes/sub" {
		t.Fatalf("unexpected mkdir response: %s", rec.Body.String())
	}

	// 2. write (creating nested parent dirs automatically)
	rec = doWSRequest(t, handler, auth, "POST", "/api/workspace/write", strings.NewReader(`{"path":"notes/sub/hello.txt","content":"hello workspace"}`), "application/json")
	if rec.Code != 200 {
		t.Fatalf("write status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. read text file
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path=notes/sub/hello.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("read status=%d body=%s", rec.Code, rec.Body.String())
	}
	var readResp struct {
		Path    string `json:"path"`
		Size    int64  `json:"size"`
		Binary  bool   `json:"binary"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &readResp); err != nil {
		t.Fatalf("unmarshal read: %v", err)
	}
	if readResp.Path != "notes/sub/hello.txt" || readResp.Binary || readResp.Content != "hello workspace" {
		t.Fatalf("unexpected read response: %+v", readResp)
	}

	// 4. read binary file
	if err := os.WriteFile(filepath.Join(workDir, "bin.dat"), []byte{0x00, 0x01, 0x02}, 0o644); err != nil {
		t.Fatal(err)
	}
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path=bin.dat", nil, "")
	if rec.Code != 200 {
		t.Fatalf("read binary status=%d body=%s", rec.Code, rec.Body.String())
	}
	var binResp struct {
		Binary bool `json:"binary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &binResp); err != nil || !binResp.Binary {
		t.Fatalf("expected binary=true, got %s", rec.Body.String())
	}

	// 5. list root & subdir
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path=", nil, "")
	if rec.Code != 200 {
		t.Fatalf("list root status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Path    string    `json:"path"`
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if listResp.Path != "" {
		t.Fatalf("expected root path=\"\", got %q", listResp.Path)
	}
	if len(listResp.Entries) != 2 || listResp.Entries[0].Name != "notes" || !listResp.Entries[0].Dir || listResp.Entries[1].Name != "bin.dat" {
		t.Fatalf("unexpected root entries: %+v", listResp.Entries)
	}

	// 6. download file (verify body & Content-Disposition)
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/download?path=notes/sub/hello.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("download status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "hello workspace" {
		t.Fatalf("download body=%q want %q", rec.Body.String(), "hello workspace")
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="hello.txt"`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	// 7. upload file into subdir
	mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{
		"uploaded.txt": []byte("uploaded payload"),
	})
	rec = doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path=notes/sub", mpBody, mpCT)
	if rec.Code != 200 {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	gotUpload, err := os.ReadFile(filepath.Join(workDir, "notes", "sub", "uploaded.txt"))
	if err != nil || string(gotUpload) != "uploaded payload" {
		t.Fatalf("uploaded file mismatch: err=%v data=%q", err, string(gotUpload))
	}

	// 8. delete file and directory
	rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path=notes/sub/uploaded.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("delete file status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(workDir, "notes", "sub", "uploaded.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected uploaded.txt to be deleted")
	}
	rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path=notes", nil, "")
	if rec.Code != 200 {
		t.Fatalf("delete dir status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(workDir, "notes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected notes dir to be deleted")
	}
}

func TestWorkspaceLexicalGuardrails(t *testing.T) {
	_, handler, auth := newWorkspaceTestServer(t)

	// Root deletion protection
	for _, p := range []string{"", "/", "."} {
		rec := doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(p), nil, "")
		if rec.Code != 400 {
			t.Fatalf("delete root path=%q status=%d want 400 body=%s", p, rec.Code, rec.Body.String())
		}
	}

	// Empty path rejected on write & mkdir
	for _, ep := range []struct {
		target string
		body   string
	}{
		{"/api/workspace/write", `{"path":"","content":"x"}`},
		{"/api/workspace/write", `{"path":"/","content":"x"}`},
		{"/api/workspace/mkdir", `{"path":""}`},
		{"/api/workspace/mkdir", `{"path":"/"}`},
	} {
		rec := doWSRequest(t, handler, auth, "POST", ep.target, strings.NewReader(ep.body), "application/json")
		if rec.Code != 400 {
			t.Fatalf("%s %s status=%d want 400 body=%s", ep.target, ep.body, rec.Code, rec.Body.String())
		}
	}

	// ".." traversal rejected across handlers
	for _, bad := range []string{"..", "../outside", "a/../../outside", "..\\outside"} {
		rec := doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path="+url.QueryEscape(bad), nil, "")
		if rec.Code != 400 {
			t.Fatalf("read %q status=%d want 400 body=%s", bad, rec.Code, rec.Body.String())
		}
		rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path="+url.QueryEscape(bad), nil, "")
		if rec.Code != 400 {
			t.Fatalf("list %q status=%d want 400 body=%s", bad, rec.Code, rec.Body.String())
		}
		rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(bad), nil, "")
		if rec.Code != 400 {
			t.Fatalf("delete %q status=%d want 400 body=%s", bad, rec.Code, rec.Body.String())
		}
	}
}

func TestWorkspaceSymlinkEscapesBlocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	parent := t.TempDir()
	workDir := filepath.Join(parent, "work")
	outsideDir := filepath.Join(parent, "outside")
	if err := os.MkdirAll(filepath.Join(workDir, "nested", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	canaryRead := filepath.Join(outsideDir, "canary_read.txt")
	canaryDelete := filepath.Join(outsideDir, "canary_delete.txt")
	canaryWritten := filepath.Join(outsideDir, "canary_written.txt")
	if err := os.WriteFile(canaryRead, []byte("CANARY_OUTSIDE_READ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canaryDelete, []byte("CANARY_OUTSIDE_DELETE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "inside.txt"), []byte("INSIDE_OK"), 0o644); err != nil {
		t.Fatal(err)
	}

	// File symlink, directory symlink, relative symlink, and nested symlink ancestor.
	symlinks := [][2]string{
		{canaryRead, filepath.Join(workDir, "link_file")},
		{outsideDir, filepath.Join(workDir, "link_dir")},
		{filepath.Join("..", "outside", "canary_read.txt"), filepath.Join(workDir, "rel_link_file")},
		{outsideDir, filepath.Join(workDir, "nested", "sub", "link_dir")},
	}
	for _, sl := range symlinks {
		if err := os.Symlink(sl[0], sl[1]); err != nil {
			t.Fatalf("Symlink(%q, %q): %v", sl[0], sl[1], err)
		}
	}

	s := &Server{m: &Manager{dir: workDir}}
	tok := testAdminToken(t, s)
	handler := s.Handler()
	auth := "Bearer " + tok

	assertRejected := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != 400 && rec.Code != 403 {
			t.Fatalf("%s: status=%d want 400 or 403; body=%s", name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "CANARY_OUTSIDE_READ") {
			t.Fatalf("%s: leaked outside canary content in body", name)
		}
	}

	// 1. wsRead: file symlink, relative file symlink, dir symlink child, nested symlink ancestor
	for _, p := range []string{"link_file", "rel_link_file", "link_dir/canary_read.txt", "nested/sub/link_dir/canary_read.txt"} {
		assertRejected("read "+p, doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path="+url.QueryEscape(p), nil, ""))
	}

	// 2. wsDownload: file symlink, relative file symlink, dir symlink child, nested symlink ancestor
	for _, p := range []string{"link_file", "rel_link_file", "link_dir/canary_read.txt", "nested/sub/link_dir/canary_read.txt"} {
		assertRejected("download "+p, doWSRequest(t, handler, auth, "GET", "/api/workspace/download?path="+url.QueryEscape(p), nil, ""))
	}

	// 3. wsList: directory symlink and nested directory symlink
	for _, p := range []string{"link_dir", "nested/sub/link_dir"} {
		assertRejected("list "+p, doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path="+url.QueryEscape(p), nil, ""))
	}

	// wsList on root and nested/sub must skip escaping symlinks without exposing outside dirs
	rec := doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path=", nil, "")
	if rec.Code != 200 {
		t.Fatalf("list root status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rootList struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rootList); err != nil {
		t.Fatal(err)
	}
	for _, e := range rootList.Entries {
		if e.Name == "link_file" || e.Name == "link_dir" || e.Name == "rel_link_file" {
			t.Fatalf("wsList should skip escaping symlink %q, got entries: %+v", e.Name, rootList.Entries)
		}
	}

	// 4. wsWrite: overwrite file symlink, create under dir symlink, create under nested symlink ancestor
	for _, p := range []string{"link_file", "link_dir/canary_written.txt", "nested/sub/link_dir/canary_written.txt"} {
		payload := `{"path":"` + p + `","content":"CANARY_OUTSIDE_WRITTEN"}`
		assertRejected("write "+p, doWSRequest(t, handler, auth, "POST", "/api/workspace/write", strings.NewReader(payload), "application/json"))
	}

	// 5. wsMkdir: dir symlink and nested dir symlink
	for _, p := range []string{"link_dir/escaped_dir", "nested/sub/link_dir/escaped_dir"} {
		payload := `{"path":"` + p + `"}`
		assertRejected("mkdir "+p, doWSRequest(t, handler, auth, "POST", "/api/workspace/mkdir", strings.NewReader(payload), "application/json"))
	}

	// 6. wsUpload: upload into dir symlink, nested dir symlink, and overwrite escaping file symlink
	for _, dir := range []string{"link_dir", "nested/sub/link_dir"} {
		mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{"uploaded_escape.txt": []byte("ESCAPED")})
		assertRejected("upload dir "+dir, doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path="+url.QueryEscape(dir), mpBody, mpCT))
	}
	mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{"link_file": []byte("OVERWRITTEN")})
	assertRejected("upload onto link_file", doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path=", mpBody, mpCT))

	// 7. wsDelete: file inside dir symlink, nested dir symlink, and escaping symlinks themselves
	for _, p := range []string{"link_dir/canary_delete.txt", "nested/sub/link_dir/canary_delete.txt", "link_file", "link_dir"} {
		assertRejected("delete "+p, doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(p), nil, ""))
	}

	// Deleting a real directory that contains an escaping symlink must not traverse into outsideDir.
	rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path=nested", nil, "")
	if rec.Code != 200 {
		t.Fatalf("delete real dir containing symlink status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify all outside canary files are intact and no outside files were created.
	gotRead, err := os.ReadFile(canaryRead)
	if err != nil || string(gotRead) != "CANARY_OUTSIDE_READ" {
		t.Fatalf("canary_read.txt modified or missing: err=%v data=%q", err, string(gotRead))
	}
	gotDel, err := os.ReadFile(canaryDelete)
	if err != nil || string(gotDel) != "CANARY_OUTSIDE_DELETE" {
		t.Fatalf("canary_delete.txt modified or missing: err=%v data=%q", err, string(gotDel))
	}
	if _, err := os.Stat(canaryWritten); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canary_written.txt must not exist outside workspace")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "escaped_dir")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("escaped_dir must not exist outside workspace")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "uploaded_escape.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uploaded_escape.txt must not exist outside workspace")
	}

	// Control: normal in-workspace read still succeeds with HTTP 200.
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path=inside.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("control read inside.txt status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "INSIDE_OK") {
		t.Fatalf("control read inside.txt body=%s", rec.Body.String())
	}
}

func TestWorkspaceBackslashFilenameNoAliasing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backslash is not a legal filename character on Windows")
	}

	workDir, handler, auth := newWorkspaceTestServer(t)

	backslashFile := filepath.Join(workDir, `notes\draft.txt`)
	slashFile := filepath.Join(workDir, "notes", "draft.txt")
	if err := os.MkdirAll(filepath.Dir(slashFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backslashFile, []byte("ROOT_BACKSLASH_CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(slashFile, []byte("SUBDIR_SLASH_CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}

	assertFileContent := func(path, want string) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("file %q content=%q want %q", path, string(got), want)
		}
	}

	// 1. List: root omits unsupported backslash entry; subdir lists notes/draft.txt.
	rec := doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path=", nil, "")
	if rec.Code != 200 {
		t.Fatalf("list root status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rootList struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rootList); err != nil {
		t.Fatal(err)
	}
	if len(rootList.Entries) != 1 || rootList.Entries[0].Name != "notes" || rootList.Entries[0].Path != "notes" || !rootList.Entries[0].Dir {
		t.Fatalf("expected only 'notes' dir in root listing, got %+v", rootList.Entries)
	}

	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/list?path=notes", nil, "")
	if rec.Code != 200 {
		t.Fatalf("list notes status=%d body=%s", rec.Code, rec.Body.String())
	}
	var notesList struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &notesList); err != nil {
		t.Fatal(err)
	}
	if len(notesList.Entries) != 1 || notesList.Entries[0].Name != "draft.txt" || notesList.Entries[0].Path != "notes/draft.txt" {
		t.Fatalf("expected only 'notes/draft.txt' in notes listing, got %+v", notesList.Entries)
	}

	// 2. Read: backslash path is explicitly rejected and never redirects to notes/draft.txt.
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path="+url.QueryEscape(`notes\draft.txt`), nil, "")
	if rec.Code != 400 {
		t.Fatalf("read backslash path status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SUBDIR_SLASH_CONTENT") || strings.Contains(rec.Body.String(), "ROOT_BACKSLASH_CONTENT") {
		t.Fatalf("read backslash path unexpectedly leaked file content: %s", rec.Body.String())
	}

	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/read?path=notes/draft.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("read slash path status=%d body=%s", rec.Code, rec.Body.String())
	}
	var readResp struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &readResp); err != nil {
		t.Fatal(err)
	}
	if readResp.Path != "notes/draft.txt" || readResp.Content != "SUBDIR_SLASH_CONTENT" {
		t.Fatalf("unexpected read response: %+v", readResp)
	}
	assertFileContent(backslashFile, "ROOT_BACKSLASH_CONTENT")

	// 3. Download: backslash path is explicitly rejected and never downloads notes/draft.txt.
	rec = doWSRequest(t, handler, auth, "GET", "/api/workspace/download?path="+url.QueryEscape(`notes\draft.txt`), nil, "")
	if rec.Code != 400 {
		t.Fatalf("download backslash path status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SUBDIR_SLASH_CONTENT") {
		t.Fatalf("download backslash path leaked subdir file content")
	}

	// 4. Write: backslash path is explicitly rejected and leaves both files untouched.
	rec = doWSRequest(t, handler, auth, "POST", "/api/workspace/write", strings.NewReader(`{"path":"notes\\draft.txt","content":"OVERWRITTEN_BY_BACKSLASH"}`), "application/json")
	if rec.Code != 400 {
		t.Fatalf("write backslash path status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	assertFileContent(slashFile, "SUBDIR_SLASH_CONTENT")
	assertFileContent(backslashFile, "ROOT_BACKSLASH_CONTENT")

	// Writing notes/draft.txt updates only notes/draft.txt and leaves notes\draft.txt unchanged.
	rec = doWSRequest(t, handler, auth, "POST", "/api/workspace/write", strings.NewReader(`{"path":"notes/draft.txt","content":"UPDATED_SUBDIR_CONTENT"}`), "application/json")
	if rec.Code != 200 {
		t.Fatalf("write slash path status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertFileContent(slashFile, "UPDATED_SUBDIR_CONTENT")
	assertFileContent(backslashFile, "ROOT_BACKSLASH_CONTENT")

	// 5. Delete: backslash path is explicitly rejected and deletes neither file.
	rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(`notes\draft.txt`), nil, "")
	if rec.Code != 400 {
		t.Fatalf("delete backslash path status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	assertFileContent(slashFile, "UPDATED_SUBDIR_CONTENT")
	assertFileContent(backslashFile, "ROOT_BACKSLASH_CONTENT")

	// Deleting notes/draft.txt removes only notes/draft.txt and leaves notes\draft.txt intact.
	rec = doWSRequest(t, handler, auth, "DELETE", "/api/workspace/delete?path=notes/draft.txt", nil, "")
	if rec.Code != 200 {
		t.Fatalf("delete slash path status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(slashFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %q to be deleted, stat err=%v", slashFile, err)
	}
	assertFileContent(backslashFile, "ROOT_BACKSLASH_CONTENT")
}

func TestWorkspaceUploadRejectsUnsupportedFilenames(t *testing.T) {
	workDir, handler, auth := newWorkspaceTestServer(t)

	const originalContent = "ORIGINAL_DRAFT_CONTENT"
	rootDraft := filepath.Join(workDir, "draft.txt")
	subDir := filepath.Join(workDir, "sub")
	subDraft := filepath.Join(subDir, "draft.txt")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootDraft, []byte(originalContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subDraft, []byte(originalContent), 0o644); err != nil {
		t.Fatal(err)
	}

	assertUnchanged := func(path string) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", path, err)
		}
		if string(got) != originalContent {
			t.Fatalf("file %q was modified: got %q, want %q", path, string(got), originalContent)
		}
	}

	badNames := []string{
		`notes\draft.txt`,
		`sub\notes\draft.txt`,
		`notes/draft.txt`,
		`../draft.txt`,
		`..`,
		`.`,
		` draft.txt `,
	}

	for _, targetDir := range []struct {
		query string
		draft string
	}{
		{"", rootDraft},
		{"sub", subDraft},
	} {
		for _, badName := range badNames {
			mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{
				badName: []byte("TRUNCATED_BY_UNSUPPORTED_UPLOAD"),
			})
			rec := doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path="+url.QueryEscape(targetDir.query), mpBody, mpCT)
			if rec.Code != 400 {
				t.Fatalf("upload dir=%q filename=%q status=%d want 400 body=%s", targetDir.query, badName, rec.Code, rec.Body.String())
			}
			var errResp struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Error == "" {
				t.Fatalf("upload dir=%q filename=%q expected explicit JSON error, got %s", targetDir.query, badName, rec.Body.String())
			}
			assertUnchanged(targetDir.draft)
		}
	}

	// Mixed batch containing a valid filename and an unsupported backslash filename must fail atomically.
	mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{
		"atomic_check.txt": []byte("SHOULD_NOT_BE_WRITTEN"),
		`notes\draft.txt`:  []byte("OVERWRITE_ATTEMPT"),
	})
	rec := doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path=", mpBody, mpCT)
	if rec.Code != 400 {
		t.Fatalf("mixed batch upload status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	assertUnchanged(rootDraft)
	if _, err := os.Stat(filepath.Join(workDir, "atomic_check.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected atomic_check.txt not to be written when batch contains unsupported filename, stat err=%v", err)
	}

	// Control: normal valid upload still succeeds and leaves existing draft.txt intact.
	mpBody, mpCT = makeMultipartUpload(t, map[string][]byte{
		"valid.txt": []byte("VALID_UPLOAD_CONTENT"),
	})
	rec = doWSRequest(t, handler, auth, "POST", "/api/workspace/upload?path=sub", mpBody, mpCT)
	if rec.Code != 200 {
		t.Fatalf("valid upload status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	gotValid, err := os.ReadFile(filepath.Join(subDir, "valid.txt"))
	if err != nil || string(gotValid) != "VALID_UPLOAD_CONTENT" {
		t.Fatalf("valid.txt mismatch: err=%v data=%q", err, string(gotValid))
	}
	assertUnchanged(subDraft)
}

func TestWorkspaceOperatorCannotReadOrBlockExportRedactionAuditLog(t *testing.T) {
	workDir := t.TempDir()
	auditDir := filepath.Join(t.TempDir(), "audit")
	s := &Server{
		m: &Manager{dir: workDir},
	}
	if err := s.SetAuditDir(auditDir); err != nil {
		t.Fatalf("SetAuditDir: %v", err)
	}
	opTok, _ := testAuthToken(t, s, db.RoleOperator)
	handler := s.Handler()
	opAuth := "Bearer " + opTok

	adminDec := exportRedactionDecision{
		Redacted: false,
		Actor:    "admin@example.invalid",
		Reason:   "INC-WS-9001 confidential unredacted export",
	}
	auditReq := exportRedactionRequest{
		Operation:  "findings_export",
		Format:     "md-single",
		Scope:      "selected",
		FindingIDs: []int64{101},
	}

	// 1. Admin records an unredacted export audit entry.
	if err := s.recordUnredactedAudit(nil, adminDec, auditReq); err != nil {
		t.Fatalf("initial recordUnredactedAudit failed: %v", err)
	}

	// 2. Operator attempts to read, download, overwrite, delete, mkdir, and upload over audit/export-redaction-audit.jsonl.
	readRec := doWSRequest(t, handler, opAuth, http.MethodGet, "/api/workspace/read?path=audit/export-redaction-audit.jsonl", nil, "")
	if readRec.Code == http.StatusOK || strings.Contains(readRec.Body.String(), "INC-WS-9001") {
		t.Fatalf("operator workspace read exposed audit log: status=%d body=%s", readRec.Code, readRec.Body.String())
	}
	dlRec := doWSRequest(t, handler, opAuth, http.MethodGet, "/api/workspace/download?path=audit/export-redaction-audit.jsonl", nil, "")
	if dlRec.Code == http.StatusOK || strings.Contains(dlRec.Body.String(), "INC-WS-9001") {
		t.Fatalf("operator workspace download exposed audit log: status=%d body=%s", dlRec.Code, dlRec.Body.String())
	}
	_ = doWSRequest(t, handler, opAuth, http.MethodPost, "/api/workspace/write", strings.NewReader(`{"path":"audit/export-redaction-audit.jsonl","content":"{\"tampered\":\"CANARY\"}\n"}`), "application/json")
	_ = doWSRequest(t, handler, opAuth, http.MethodDelete, "/api/workspace/delete?path=audit/export-redaction-audit.jsonl", nil, "")
	_ = doWSRequest(t, handler, opAuth, http.MethodPost, "/api/workspace/mkdir", strings.NewReader(`{"path":"audit/export-redaction-audit.jsonl"}`), "application/json")
	mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{
		"export-redaction-audit.jsonl": []byte(`{"uploaded":"CANARY"}` + "\n"),
	})
	_ = doWSRequest(t, handler, opAuth, http.MethodPost, "/api/workspace/upload?path=audit", mpBody, mpCT)

	// 3. Verify real audit log path is outside workDir, remains intact, and accepts subsequent writes.
	auditPath := s.exportAuditLogPath()
	realWorkDir, err := resolveRealDir(workDir)
	if err != nil {
		t.Fatalf("resolveRealDir(workDir): %v", err)
	}
	realAuditDir, err := resolveRealDir(filepath.Dir(auditPath))
	if err != nil {
		t.Fatalf("resolveRealDir(auditDir): %v", err)
	}
	if isSameOrWithinDir(realAuditDir, realWorkDir) {
		t.Fatalf("audit path %s is inside workspace %s", auditPath, workDir)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(data), "INC-WS-9001") || strings.Contains(string(data), "CANARY") {
		t.Fatalf("unexpected audit log contents after operator workspace ops: %s", string(data))
	}

	if err := s.recordUnredactedAudit(nil, adminDec, auditReq); err != nil {
		t.Fatalf("subsequent recordUnredactedAudit failed: %v", err)
	}
}
