package transport

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
)

// writeTestTree creates files (path -> contents) and empty folders under dir.
func writeTestTree(t *testing.T, dir string, files map[string]string, emptyDirs ...string) {
	t.Helper()
	for name, contents := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	for _, name := range emptyDirs {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(name)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
	}
}

// buildTestArchive scans dir and returns the archive bytes and their
// predicted size.
func buildTestArchive(t *testing.T, dir string) ([]byte, uint64) {
	t.Helper()
	source, err := openFolderSource(dir, nil)
	if err != nil {
		t.Fatalf("openFolderSource: %v", err)
	}
	defer source.close()
	archive, err := io.ReadAll(source.reader)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	return archive, source.header.Size
}

// TestFolderArchive_SizeIsExact verifies the predicted size matches the bytes
// archive/tar actually writes, including names long enough to need USTAR
// prefixes or PAX records, Unicode names, and empty files.
func TestFolderArchive_SizeIsExact(t *testing.T) {
	tests := []struct {
		name      string
		files     map[string]string
		emptyDirs []string
	}{
		{name: "empty folder"},
		{name: "flat", files: map[string]string{"a.txt": "hello", "empty": ""}},
		{name: "nested", files: map[string]string{"x/y/z.bin": strings.Repeat("z", 1000)}, emptyDirs: []string{"x/empty"}},
		{name: "unicode", files: map[string]string{"résumé ✓.txt": "ok"}},
		{name: "long names", files: map[string]string{
			strings.Repeat("d", 120) + "/" + strings.Repeat("f", 90): "ustar prefix",
			strings.Repeat("p", 60) + "/" + strings.Repeat("q", 200): "pax record",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestTree(t, dir, tt.files, tt.emptyDirs...)
			archive, predicted := buildTestArchive(t, dir)
			if uint64(len(archive)) != predicted {
				t.Fatalf("archive is %d bytes; predicted %d", len(archive), predicted)
			}
		})
	}
}

// TestFolderArchive_SkipsSymlinksAndSendsContentsOfLinkedRoot verifies links
// inside a folder are never followed or sent, while a link to the folder
// itself sends the folder's contents.
func TestFolderArchive_SkipsSymlinksAndSendsContentsOfLinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	outside := t.TempDir()
	writeTestTree(t, outside, map[string]string{"secret.txt": "do not send"})
	dir := t.TempDir()
	writeTestTree(t, dir, map[string]string{"keep.txt": "send me"})
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	linkedRoot := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(dir, linkedRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}

	archive, _ := buildTestArchive(t, linkedRoot)
	names := tarMemberNames(t, archive)
	if len(names) != 1 || names[0] != "keep.txt" {
		t.Fatalf("archive members = %v; want only keep.txt", names)
	}
}

// tarMemberNames lists the member names of an archive.
func tarMemberNames(t *testing.T, archive []byte) []string {
	t.Helper()
	var names []string
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatalf("read archive: %v", err)
		}
		names = append(names, header.Name)
	}
}

// hostileArchive builds a tar stream from raw headers and bodies.
func hostileArchive(t *testing.T, entries ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, header := range entries {
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("WriteHeader(%s): %v", header.Name, err)
		}
		if header.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte("x"), int(header.Size))); err != nil {
				t.Fatalf("write body: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close archive: %v", err)
	}
	return buf.Bytes()
}

// TestFolderExtract_RejectsHostileArchives verifies a malicious sender cannot
// write outside the new folder or create links or special files.
func TestFolderExtract_RejectsHostileArchives(t *testing.T) {
	file := func(name string) *tar.Header {
		return &tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}
	}
	tests := []struct {
		name    string
		entries []*tar.Header
	}{
		{"parent traversal", []*tar.Header{file("../escape.txt")}},
		{"nested traversal", []*tar.Header{file("a/../../escape.txt")}},
		{"absolute path", []*tar.Header{file("/tmp/escape.txt")}},
		{"symlink", []*tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}},
		{"hard link", []*tar.Header{{Name: "link", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}}},
		{"device", []*tar.Header{{Name: "dev", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}}},
		{"duplicate file", []*tar.Header{file("same.txt"), file("same.txt")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			archive := hostileArchive(t, tt.entries...)
			sink, err := newFolderSink(parent, "incoming", uint64(len(archive)), nil)
			if err != nil {
				t.Fatalf("newFolderSink: %v", err)
			}
			_, _ = sink.Write(archive)
			if err := sink.Commit(); err == nil {
				t.Fatal("hostile archive was extracted without error")
			}
			sink.Abort()
			if entries, _ := os.ReadDir(parent); len(entries) != 0 {
				t.Fatalf("partial output left behind: %v", entries)
			}
		})
	}
}

// TestFolderExtract_AbortRemovesPartialFolder verifies an interrupted
// transfer leaves nothing behind and never touches an existing folder.
func TestFolderExtract_AbortRemovesPartialFolder(t *testing.T) {
	parent := t.TempDir()
	writeTestTree(t, parent, map[string]string{"incoming/existing.txt": "keep"})
	sink, err := newFolderSink(parent, "incoming", 1<<20, nil)
	if err != nil {
		t.Fatalf("newFolderSink: %v", err)
	}
	if filepath.Base(sink.Path()) == "incoming" {
		t.Fatal("sink reused an existing folder")
	}
	_, _ = sink.Write(hostileArchive(t, &tar.Header{Name: "partial.txt", Typeflag: tar.TypeReg, Size: 1}))
	sink.Abort()
	if _, err := os.Stat(sink.Path()); !os.IsNotExist(err) {
		t.Fatalf("partial folder still exists: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(parent, "incoming", "existing.txt")); err != nil || string(data) != "keep" {
		t.Fatalf("existing folder was disturbed: %q, %v", data, err)
	}
}

// TestFolderTransferLoopback sends a nested folder through the complete
// protocol and verifies contents and the executable bit on arrival.
func TestFolderTransferLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	mini, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mini.Close()

	src := filepath.Join(t.TempDir(), "project")
	files := map[string]string{
		"README.md":           "# hi",
		"src/main.go":         "package main",
		"src/deep/nested.bin": strings.Repeat("n", 3*chunkSize+17),
		"bin/run.sh":          "#!/bin/sh",
	}
	writeTestTree(t, src, files, "empty")
	if err := os.Chmod(filepath.Join(src, "bin", "run.sh"), 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	recvDir := t.TempDir()

	sendErr, recvErr := runLoopbackPair(ctx, t, mini.Addr(), src, testPairingCode, testPairingCode, recvDir)
	if sendErr != nil || recvErr != nil {
		t.Fatalf("transfer errors: send=%v recv=%v", sendErr, recvErr)
	}
	dest := filepath.Join(recvDir, "project")
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Fatalf("%s: got %d bytes, err %v", name, len(got), err)
		}
	}
	if info, err := os.Stat(filepath.Join(dest, "empty")); err != nil || !info.IsDir() {
		t.Fatalf("empty folder missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(dest, "bin", "run.sh")); err != nil || info.Mode().Perm()&0o100 == 0 {
			t.Fatalf("executable bit lost: %v", err)
		}
	}
}
