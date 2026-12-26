package server

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root via os.OpenRoot (traversal via ".." and symlinks
// escaping the root are blocked). All routes sit behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// wsResolve validates and normalizes a user-supplied workspace path into a clean
// root-relative path with forward slashes and no leading slash ("." for the root
// directory itself). It returns ok=false if the path contains NUL bytes,
// backslashes, drive prefixes, or ".." traversal escaping the root.
func (s *Server) wsResolve(rel string) (string, bool) {
	if strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') {
		return "", false
	}
	rel = strings.TrimLeft(strings.TrimSpace(rel), "/")
	if rel == "" {
		return ".", true
	}
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	if filepath.VolumeName(clean) != "" || filepath.IsAbs(clean) {
		return "", false
	}
	return clean, true
}

// wsOpenRoot validates rawPath with wsResolve and opens s.m.dir as an os.Root.
// The caller must close the returned *os.Root when err == nil and ok == true.
func (s *Server) wsOpenRoot(rawPath string) (*os.Root, string, bool, error) {
	rel, ok := s.wsResolve(rawPath)
	if !ok {
		return nil, "", false, nil
	}
	root, err := os.OpenRoot(filepath.Clean(s.m.dir))
	if err != nil {
		return nil, "", true, err
	}
	return root, rel, true, nil
}

// wsDisplayPath renders a root-relative path for JSON responses ("" for root).
func wsDisplayPath(rel string) string {
	if rel == "" || rel == "." {
		return ""
	}
	return rel
}

// wsJoinRel joins a root-relative directory path and a single entry name.
func wsJoinRel(dir, name string) string {
	if dir == "" || dir == "." {
		return name
	}
	return path.Join(dir, name)
}

// isRootPathErr reports whether err is a path confinement / symlink-escape error
// returned by os.Root operations.
func isRootPathErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrInvalid) || errors.Is(err, syscall.ELOOP) {
		return true
	}
	// os.errPathEscapes is unexported ("path escapes from parent").
	return strings.Contains(err.Error(), "path escapes from parent")
}

func writeRootErr(w http.ResponseWriter, err error, notFoundMsg string) {
	if isRootPathErr(err) {
		writeErr(w, 400, "非法路径")
		return
	}
	if notFoundMsg != "" && errors.Is(err, os.ErrNotExist) {
		writeErr(w, 404, notFoundMsg)
		return
	}
	writeErr(w, 500, err.Error())
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	root, rel, ok, err := s.wsOpenRoot(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	dirFile, err := root.Open(rel)
	if err != nil {
		writeRootErr(w, err, "路径不存在")
		return
	}
	defer dirFile.Close()

	fi, err := dirFile.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "不是目录")
		return
	}
	ents, err := dirFile.ReadDir(-1)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		entryRel := wsJoinRel(rel, e.Name())
		// Only expose entries whose path round-trips cleanly through wsResolve
		// so every listed entry uniquely identifies itself and cannot alias another.
		if resolved, ok := s.wsResolve(entryRel); !ok || resolved != entryRel {
			continue
		}
		isDir := e.IsDir()
		size := info.Size()
		mtime := info.ModTime().UnixMilli()
		if e.Type()&os.ModeSymlink != 0 || info.Mode()&os.ModeSymlink != 0 {
			// Verify symlinks resolve inside the workspace root; skip any that
			// escape or cannot be resolved without following them into host dirs.
			targetInfo, err := root.Stat(entryRel)
			if err != nil {
				continue
			}
			isDir = targetInfo.IsDir()
			size = targetInfo.Size()
			mtime = targetInfo.ModTime().UnixMilli()
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  entryRel,
			Dir:   isDir,
			Size:  size,
			MTime: mtime,
		})
	}
	// 目录在前，各自按名称排序。
	slices.SortFunc(out, func(a, b wsEntry) int {
		if a.Dir != b.Dir {
			if a.Dir {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	writeJSON(w, 200, map[string]any{"path": wsDisplayPath(rel), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	root, rel, ok, err := s.wsOpenRoot(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	f, err := root.Open(rel)
	if err != nil {
		writeRootErr(w, err, "文件不存在")
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "是目录，不能作为文件读取")
		return
	}
	disp := wsDisplayPath(rel)
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": disp, "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(data) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": disp, "size": int64(len(data)), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": disp, "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": disp, "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	root, rel, ok, err := s.wsOpenRoot(req.Path)
	if !ok || rel == "." {
		if root != nil {
			_ = root.Close()
		}
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	if fi, err := root.Stat(rel); err == nil {
		if fi.IsDir() {
			writeErr(w, 400, "目标是目录")
			return
		}
	} else if isRootPathErr(err) {
		writeErr(w, 400, "非法路径")
		return
	}
	if dir := path.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			writeRootErr(w, err, "")
			return
		}
	}
	if err := root.WriteFile(rel, []byte(req.Content), 0o644); err != nil {
		writeRootErr(w, err, "")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": wsDisplayPath(rel)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	root, rel, ok, err := s.wsOpenRoot(req.Path)
	if !ok || rel == "." {
		if root != nil {
			_ = root.Close()
		}
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	if err := root.MkdirAll(rel, 0o755); err != nil {
		writeRootErr(w, err, "")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": wsDisplayPath(rel)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	root, rel, ok, err := s.wsOpenRoot(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	if rel == "." {
		writeErr(w, 400, "不能删除工作区根目录")
		return
	}
	fi, err := root.Lstat(rel)
	if err != nil {
		writeRootErr(w, err, "路径不存在")
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if _, err := root.Stat(rel); err != nil && isRootPathErr(err) {
			writeErr(w, 400, "非法路径")
			return
		}
	}
	if err := root.RemoveAll(rel); err != nil {
		writeRootErr(w, err, "")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	root, rel, ok, err := s.wsOpenRoot(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	f, err := root.Open(rel)
	if err != nil {
		writeRootErr(w, err, "文件不存在")
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "文件不存在")
		return
	}
	name := path.Base(rel)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	root, dirRel, ok, err := s.wsOpenRoot(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()

	fi, err := root.Stat(dirRel)
	if err != nil {
		if isRootPathErr(err) {
			writeErr(w, 400, "非法路径")
			return
		}
		writeErr(w, 400, "目标目录不存在")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "目标目录不存在")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制："+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	type uploadTarget struct {
		hdr     *multipart.FileHeader
		destRel string
	}
	targets := make([]uploadTarget, 0, len(files))
	for _, hdr := range files {
		destRel, okd := s.wsUploadDest(dirRel, hdr)
		if !okd {
			writeErr(w, 400, "非法文件名")
			return
		}
		targets = append(targets, uploadTarget{hdr: hdr, destRel: destRel})
	}
	saved := 0
	for _, target := range targets {
		if err := saveWorkspaceUpload(root, target.hdr, target.destRel); err != nil {
			writeRootErr(w, err, "")
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

// wsUploadDest validates an uploaded multipart file header's filename without
// rewriting path components, rejecting unsupported names (empty, ".", "..",
// path separators, backslashes, NUL bytes, volume prefixes, or names that do
// not round-trip unchanged through wsResolve).
func (s *Server) wsUploadDest(dirRel string, hdr *multipart.FileHeader) (string, bool) {
	name := hdr.Filename
	if cd := hdr.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if rawName, has := params["filename"]; has {
				name = rawName
			}
		}
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", false
	}
	if filepath.VolumeName(name) != "" || filepath.IsAbs(name) {
		return "", false
	}
	expectedRel := wsJoinRel(dirRel, name)
	destRel, ok := s.wsResolve(expectedRel)
	if !ok || destRel == "." || destRel != expectedRel {
		return "", false
	}
	return destRel, true
}

func saveWorkspaceUpload(root *os.Root, hdr *multipart.FileHeader, destRel string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := root.Create(destRel)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
