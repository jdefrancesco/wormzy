package transport

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Folder transfers
//
// A folder travels as an uncompressed tar archive inside the normal encrypted
// file stream. The sender computes the exact archive size before streaming,
// so the receiver can check free space and the stream keeps its fixed-size
// framing. Only regular files and folders are sent; symlinks and special
// files are skipped and logged. Ownership and timestamps are not sent.
//
// The receiver extracts into a brand-new folder through os.Root, so no entry
// can escape it. It accepts only regular files and folders with local,
// relative paths. Links, devices, and anything else fail the transfer, and a
// failed transfer removes the partial folder.
const (
	maxFolderEntries    = 1_000_000
	maxArchivePathLen   = 4096
	tarBlockSize        = 512
	tarEndOfArchiveSize = 2 * tarBlockSize
	defaultFolderName   = "wormzy-folder"
	folderDirPerm       = 0o750
	folderFilePerm      = 0o600
	folderExecFilePerm  = 0o700
	tarExecBit          = 0o100
	tarDirMode          = 0o755
	tarFileMode         = 0o644
	tarExecFileMode     = 0o755
)

// errFolderAborted stops extraction when the transfer fails.
var errFolderAborted = errors.New("folder transfer aborted")

// folderEntry is one archive member: a header plus, for files, the path
// relative to the folder being sent.
type folderEntry struct {
	header *tar.Header
	rel    string
}

// openFolderSource scans path and returns a source that streams it as tar.
func openFolderSource(path string, rep Reporter) (*transferSource, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Resolve a symlinked folder so the scan sees its contents; links
	// inside the folder are still skipped.
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	entries, err := collectFolderEntries(abs, rep)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	size, err := tarArchiveSize(entries)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	name := filepath.Base(abs)
	if name == string(filepath.Separator) || name == "." {
		name = defaultFolderName
	}
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(writeFolderArchive(pw, root, entries))
	}()
	return &transferSource{
		header: fileHeader{Kind: payloadKindFolder, Name: name, Size: size},
		reader: pr,
		close: func() error {
			// Closing the read side stops the archive writer if the send
			// ends early; the root is released once it has stopped.
			_ = pr.Close()
			return root.Close()
		},
	}, nil
}

// collectFolderEntries walks folder and returns its files and subfolders in
// a stable order.
func collectFolderEntries(folder string, rep Reporter) ([]folderEntry, error) {
	var entries []folderEntry
	err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(folder, path)
		if err != nil || rel == "." {
			return err
		}
		entry, ok, err := newFolderEntry(rel, d)
		if err != nil {
			return err
		}
		if !ok {
			if rep != nil {
				rep.Logf("skipping %s (only regular files and folders are sent)", filepath.ToSlash(rel))
			}
			return nil
		}
		if len(entries) >= maxFolderEntries {
			return fmt.Errorf("folder has more than %d entries", maxFolderEntries)
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan folder: %w", err)
	}
	return entries, nil
}

// newFolderEntry builds the tar header for one directory entry. It reports
// false for anything that is not a regular file or a folder.
func newFolderEntry(rel string, d fs.DirEntry) (folderEntry, bool, error) {
	name := filepath.ToSlash(rel)
	// A fixed timestamp and no owner names keep the archive size exact
	// and avoid leaking metadata.
	header := &tar.Header{Name: name, ModTime: time.Unix(0, 0)}
	switch {
	case d.IsDir():
		header.Typeflag = tar.TypeDir
		header.Name += "/"
		header.Mode = tarDirMode
	case d.Type().IsRegular():
		info, err := d.Info()
		if err != nil {
			return folderEntry{}, false, err
		}
		header.Typeflag = tar.TypeReg
		header.Size = info.Size()
		header.Mode = tarFileMode
		if info.Mode().Perm()&tarExecBit != 0 {
			header.Mode = tarExecFileMode
		}
	default:
		return folderEntry{}, false, nil
	}
	return folderEntry{header: header, rel: rel}, true, nil
}

// tarArchiveSize returns the exact byte length writeFolderArchive produces:
// each header as archive/tar encodes it (including any PAX records), each
// file body padded to the block size, and the end-of-archive marker.
func tarArchiveSize(entries []folderEntry) (uint64, error) {
	total := uint64(tarEndOfArchiveSize)
	for _, entry := range entries {
		counter := &countingWriter{}
		if err := tar.NewWriter(counter).WriteHeader(entry.header); err != nil {
			return 0, fmt.Errorf("encode %s: %w", entry.header.Name, err)
		}
		body := uint64(entry.header.Size) // #nosec G115 -- sizes come from os.FileInfo and are never negative.
		total += counter.n + (body+tarBlockSize-1)/tarBlockSize*tarBlockSize
	}
	return total, nil
}

// countingWriter counts bytes and discards them.
type countingWriter struct{ n uint64 }

// Write counts p.
func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += uint64(len(p))
	return len(p), nil
}

// writeFolderArchive streams entries as tar. Files are opened through root so
// a path swapped for a symlink after the scan cannot escape the folder, and a
// file whose size changed since the scan fails the transfer.
func writeFolderArchive(w io.Writer, root *os.Root, entries []folderEntry) error {
	tw := tar.NewWriter(w)
	for _, entry := range entries {
		if err := tw.WriteHeader(entry.header); err != nil {
			return err
		}
		if entry.header.Typeflag != tar.TypeReg {
			continue
		}
		if err := copyFolderFile(tw, root, entry); err != nil {
			return err
		}
	}
	return tw.Close()
}

// copyFolderFile writes exactly the scanned size of one file into tw.
func copyFolderFile(tw *tar.Writer, root *os.Root, entry folderEntry) error {
	file, err := root.Open(entry.rel)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != entry.header.Size {
		return fmt.Errorf("%s: %w", entry.header.Name, errSourceChanged)
	}
	if _, err := io.CopyN(tw, file, entry.header.Size); err != nil {
		return fmt.Errorf("%s: %w", entry.header.Name, errSourceChanged)
	}
	return nil
}

// folderSink extracts a received archive into a new folder as bytes arrive.
type folderSink struct {
	parent *os.Root
	name   string
	path   string
	pw     *io.PipeWriter
	done   chan error
	once   sync.Once
	finish error
}

// newFolderSink creates a collision-safe folder beneath targetDir and starts
// extracting into it.
func newFolderSink(targetDir, name string, size uint64, rep Reporter) (*folderSink, error) {
	parent, err := os.OpenRoot(targetDir)
	if err != nil {
		return nil, err
	}
	if name == defaultDownloadName {
		name = defaultFolderName
	}
	created, renamed, err := reserveDownloadName(name, func(candidate string) error {
		return parent.Mkdir(candidate, folderDirPerm)
	})
	if err != nil {
		_ = parent.Close()
		return nil, err
	}
	dest, err := parent.OpenRoot(created)
	if err != nil {
		_ = parent.RemoveAll(created)
		_ = parent.Close()
		return nil, err
	}
	path := filepath.Join(targetDir, created)
	if renamed && rep != nil {
		rep.Logf("target %s exists; saving as %s", filepath.Join(targetDir, name), path)
	}
	pr, pw := io.Pipe()
	sink := &folderSink{parent: parent, name: created, path: path, pw: pw, done: make(chan error, 1)}
	go func() {
		err := extractFolderArchive(io.LimitReader(pr, int64(clampInt64(size))), dest)
		_ = dest.Close()
		// Unblock the writer if extraction ended early.
		pr.CloseWithError(err)
		sink.done <- err
	}()
	return sink, nil
}

// Write feeds received archive bytes to the extractor.
func (s *folderSink) Write(p []byte) (int, error) { return s.pw.Write(p) }

// wait closes the archive stream once and returns the extraction result.
func (s *folderSink) wait(cause error) error {
	s.once.Do(func() {
		s.pw.CloseWithError(cause)
		s.finish = <-s.done
	})
	return s.finish
}

// Commit finishes extraction of a verified archive. On failure the parent
// stays open so Abort can remove the partial folder.
func (s *folderSink) Commit() error {
	if err := s.wait(nil); err != nil {
		return fmt.Errorf("extract folder: %w", err)
	}
	return s.parent.Close()
}

// Abort stops extraction and removes the partial folder.
func (s *folderSink) Abort() {
	_ = s.wait(errFolderAborted)
	_ = s.parent.RemoveAll(s.name)
	_ = s.parent.Close()
}

// Path reports where the folder was saved.
func (s *folderSink) Path() string { return s.path }

// extractFolderArchive unpacks a tar stream into dest, accepting only
// regular files and folders at local paths.
func extractFolderArchive(r io.Reader, dest *os.Root) error {
	tr := tar.NewReader(r)
	for entries := 0; ; entries++ {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// Consume any end-of-archive padding so the stream drains cleanly.
			_, err = io.Copy(io.Discard, r)
			return err
		}
		if err != nil {
			return fmt.Errorf("read folder archive: %w", err)
		}
		if entries >= maxFolderEntries {
			return fmt.Errorf("folder has more than %d entries", maxFolderEntries)
		}
		if err := extractFolderEntry(dest, tr, header); err != nil {
			return err
		}
	}
}

// extractFolderEntry creates one folder or file beneath dest.
func extractFolderEntry(dest *os.Root, tr *tar.Reader, header *tar.Header) error {
	name, err := localArchivePath(header.Name)
	if err != nil {
		return err
	}
	switch header.Typeflag {
	case tar.TypeDir:
		return dest.MkdirAll(name, folderDirPerm)
	case tar.TypeReg:
		if dir := filepath.Dir(name); dir != "." {
			if err := dest.MkdirAll(dir, folderDirPerm); err != nil {
				return err
			}
		}
		perm := os.FileMode(folderFilePerm)
		if header.Mode&tarExecBit != 0 {
			perm = folderExecFilePerm
		}
		file, err := dest.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, tr)
		return errors.Join(copyErr, file.Close())
	default:
		return fmt.Errorf("folder contains %q, which is not a regular file or folder", name)
	}
}

// localArchivePath converts an archive member name into a safe local
// relative path. Empty, ".", and ".." components are rejected; separators
// and control characters inside a component are replaced.
func localArchivePath(name string) (string, error) {
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed == "" || len(trimmed) > maxArchivePathLen {
		return "", errors.New("folder archive contains an invalid path")
	}
	parts := strings.Split(trimmed, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("folder archive contains an unsafe path %q", sanitizeFilename(trimmed))
		}
		parts[i] = sanitizeFilename(part)
	}
	local := filepath.Join(parts...)
	if !filepath.IsLocal(local) {
		return "", fmt.Errorf("folder archive contains an unsafe path %q", sanitizeFilename(trimmed))
	}
	return local, nil
}
