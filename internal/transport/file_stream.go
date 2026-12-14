package transport

import (
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

// File stream wire format: one QUIC unidirectional stream, sender to receiver.
//
//	24-byte random base nonce, in the clear
//	frame(header):  kind byte | uint16 name length | uint64 size | name  (little endian)
//	frame(data)*:   payload bytes, at most chunkSize per frame
//	frame(trailer): "META:" + JSON fileMetadata
//
// Each frame is a big-endian uint32 ciphertext length followed by an
// XChaCha20-Poly1305 ciphertext. The nonce is the base XOR a frame counter,
// and the frame's role (header, data, or trailer) is authenticated as
// associated data, so frames cannot be reordered, replayed, dropped, or
// moved into a different role without failing authentication.
const (
	fileHeaderKindSize    = 1
	fileHeaderNameLenSize = 2
	fileHeaderSizeSize    = 8
	fileHeaderFixedLen    = fileHeaderKindSize + fileHeaderNameLenSize + fileHeaderSizeSize
	fileHashAlgorithm     = "blake3-256"
	fileDigestSize        = 32
	fileStreamNonceSize   = chacha20poly1305.NonceSizeX
	defaultDownloadName   = "wormzy-file"

	// The header is the largest legal plaintext because its name length is
	// encoded as a uint16.
	maxAEADPlaintextSize  = fileHeaderFixedLen + maxUint16PayloadLen
	maxAEADCiphertextSize = maxAEADPlaintextSize + chacha20poly1305.Overhead
)

// errSourceChanged reports that the file or folder being sent changed size
// after the transfer started.
var errSourceChanged = errors.New("the file or folder changed while it was being sent; try again")

// payloadKind says what the data frames contain.
type payloadKind byte

const (
	// payloadKindFile is the raw bytes of one regular file.
	payloadKindFile payloadKind = 0
	// payloadKindFolder is a tar archive of a folder, extracted on arrival.
	payloadKindFolder payloadKind = 1
)

// frameKind is a frame's role, authenticated as AEAD associated data.
type frameKind byte

const (
	frameKindHeader frameKind = iota + 1
	frameKindData
	frameKindTrailer
)

// fileHeader is the first frame of a file stream.
type fileHeader struct {
	Kind payloadKind
	Name string
	Size uint64
}

// fileMetadata is the encrypted trailer sent after the last data frame. The
// receiver compares it against what it actually received, so a stream cut
// short or a mismatched digest is rejected before success is reported.
type fileMetadata struct {
	Hash      string `json:"hash"`
	ChunkSize uint32 `json:"chunk"`
	Size      uint64 `json:"size"`
	Digest    []byte `json:"digest"`
}

// cipherAEAD is the subset of cipher.AEAD the frame codec needs; tests use it
// to substitute faulty ciphers.
type cipherAEAD interface {
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	NonceSize() int
}

// aeadWriter seals each plaintext frame independently. ctr counts frames
// written and feeds the per-frame nonce.
type aeadWriter struct {
	w         io.Writer
	aead      cipherAEAD
	baseNonce [fileStreamNonceSize]byte
	ctr       uint64
}

// aeadReader is the inverse of aeadWriter. Because both sides advance ctr in
// lockstep, a reordered, replayed, or dropped frame fails authentication.
type aeadReader struct {
	r         io.Reader
	aead      cipherAEAD
	baseNonce [fileStreamNonceSize]byte
	ctr       uint64
}

// makeNonce XORs the big-endian frame counter into the last 8 bytes of the
// random per-stream base. Nonces stay unique for 2^64 frames under one key,
// and the random base keeps them unpredictable across streams.
func makeNonce(base [fileStreamNonceSize]byte, ctr uint64) []byte {
	b := base
	for i := 0; i < 8; i++ {
		b[fileStreamNonceSize-1-i] ^= byte(ctr >> (8 * i)) // #nosec G115 -- extracting one intentional low byte per iteration.
	}
	return b[:]
}

// WriteChunk encrypts p as one length-prefixed frame of the given kind.
// Oversized frames are refused so the reader can enforce a fixed bound.
func (w *aeadWriter) WriteChunk(kind frameKind, p []byte) error {
	if len(p) > maxAEADPlaintextSize {
		return fmt.Errorf("encrypted frame plaintext exceeds %d bytes", maxAEADPlaintextSize)
	}
	ad := [1]byte{byte(kind)}
	ct := w.aead.Seal(nil, makeNonce(w.baseNonce, w.ctr), p, ad[:])
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(ct))) // #nosec G115 -- plaintext and AEAD overhead are bounded above.
	if err := writeAll(w.w, length[:]); err != nil {
		return err
	}
	if err := writeAll(w.w, ct); err != nil {
		return err
	}
	w.ctr++
	return nil
}

// ReadChunk reads and authenticates the next frame, which must have the given
// kind. The length prefix is range-checked before allocating, so a hostile
// peer cannot force a large buffer. io.EOF before a length prefix marks a
// clean end of stream.
func (r *aeadReader) ReadChunk(kind frameKind) ([]byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(r.r, length[:]); err != nil {
		return nil, err
	}
	ln := binary.BigEndian.Uint32(length[:])
	if ln < chacha20poly1305.Overhead || ln > maxAEADCiphertextSize {
		return nil, fmt.Errorf("invalid encrypted frame size %d", ln)
	}
	ct := make([]byte, ln)
	if _, err := io.ReadFull(r.r, ct); err != nil {
		return nil, err
	}
	ad := [1]byte{byte(kind)}
	pt, err := r.aead.Open(nil, makeNonce(r.baseNonce, r.ctr), ct, ad[:])
	if err != nil {
		return nil, err
	}
	r.ctr++
	return pt, nil
}

// encodeFileHeader serializes h for the header frame.
func encodeFileHeader(h fileHeader) ([]byte, error) {
	if len(h.Name) > maxUint16PayloadLen {
		return nil, errors.New("file name too long")
	}
	header := make([]byte, fileHeaderFixedLen+len(h.Name))
	header[0] = byte(h.Kind)
	binary.LittleEndian.PutUint16(header[fileHeaderKindSize:], uint16(len(h.Name))) // #nosec G115 -- bounded above.
	binary.LittleEndian.PutUint64(header[fileHeaderKindSize+fileHeaderNameLenSize:], h.Size)
	copy(header[fileHeaderFixedLen:], h.Name)
	return header, nil
}

// decodeFileHeader parses a header frame and sanitizes the peer-chosen name.
func decodeFileHeader(raw []byte) (fileHeader, error) {
	if len(raw) < fileHeaderFixedLen {
		return fileHeader{}, errors.New("invalid file header")
	}
	kind := payloadKind(raw[0])
	if kind != payloadKindFile && kind != payloadKindFolder {
		return fileHeader{}, fmt.Errorf("unsupported payload kind %d; update Wormzy", kind)
	}
	nameLen := int(binary.LittleEndian.Uint16(raw[fileHeaderKindSize:]))
	if fileHeaderFixedLen+nameLen != len(raw) {
		return fileHeader{}, errors.New("file header length mismatch")
	}
	name := sanitizeFilename(string(raw[fileHeaderFixedLen:]))
	if name == "" {
		name = defaultDownloadName
	}
	return fileHeader{
		Kind: kind,
		Name: name,
		Size: binary.LittleEndian.Uint64(raw[fileHeaderKindSize+fileHeaderNameLenSize:]),
	}, nil
}

// transferSource is what a sender streams: one file, or a folder archive.
type transferSource struct {
	header fileHeader
	reader io.Reader
	close  func() error
}

// openTransferSource opens path for sending. Folders become tar archives.
func openTransferSource(path string, rep Reporter) (*transferSource, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return openFolderSource(path, rep)
	}
	file, err := os.Open(path) // #nosec G304 -- path is the user-selected file being sent.
	if err != nil {
		return nil, err
	}
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 {
		_ = file.Close()
		return nil, fmt.Errorf("cannot send %q because it is not a regular file", path)
	}
	return &transferSource{
		header: fileHeader{Kind: payloadKindFile, Name: filepath.Base(path), Size: uint64(info.Size())}, // #nosec G115 -- negative sizes are rejected above.
		reader: file,
		close:  file.Close,
	}, nil
}

// sendFileEncrypted streams a file or folder over a QUIC uni-stream with
// per-frame XChaCha20-Poly1305 encryption, enforcing idle timeouts and
// reporting progress. It returns the payload digest and size.
func sendFileEncrypted(ctx context.Context, conn *quic.Conn, path string, sessionKey []byte, idle time.Duration, rep Reporter) ([]byte, int64, error) {
	if idle <= 0 {
		idle = defaultTransferIdleTO
	}
	source, err := openTransferSource(path, rep)
	if err != nil {
		return nil, 0, err
	}
	defer source.close()
	header, err := encodeFileHeader(source.header)
	if err != nil {
		return nil, 0, err
	}
	aead, err := newFileAEAD(sessionKey)
	if err != nil {
		return nil, 0, err
	}

	streamCtx, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	us, err := conn.OpenUniStreamSync(streamCtx)
	if err != nil {
		return nil, 0, err
	}
	defer us.Close()
	defer context.AfterFunc(ctx, func() { us.CancelWrite(0) })()
	extendDeadline := func() { _ = us.SetWriteDeadline(time.Now().Add(idle)) }
	extendDeadline()
	defer func() { _ = us.SetWriteDeadline(time.Time{}) }()

	writer, err := newAEADStreamWriter(us, aead)
	if err != nil {
		return nil, 0, err
	}
	if err := writer.WriteChunk(frameKindHeader, header); err != nil {
		return nil, 0, err
	}
	size := source.header.Size
	digest, err := sendPayload(ctx, writer, source.reader, size, extendDeadline, rep)
	if err != nil {
		return nil, 0, err
	}
	if err := writeMetadataTrailer(writer, digest, size); err != nil {
		return nil, 0, err
	}
	return digest, clampInt64(size), nil
}

// newAEADStreamWriter sends a fresh random base nonce and returns the writer.
// The base need not be secret, only unique per key, which 192 random bits
// make certain.
func newAEADStreamWriter(w io.Writer, aead cipherAEAD) (*aeadWriter, error) {
	writer := &aeadWriter{w: w, aead: aead}
	if _, err := crand.Read(writer.baseNonce[:]); err != nil {
		return nil, err
	}
	if err := writeAll(w, writer.baseNonce[:]); err != nil {
		return nil, err
	}
	return writer, nil
}

// sendPayload encrypts exactly size bytes from r as data frames and returns
// their BLAKE3 digest. A source that grows or shrinks fails the transfer.
func sendPayload(ctx context.Context, w *aeadWriter, r io.Reader, size uint64, beforeWrite func(), rep Reporter) ([]byte, error) {
	hasher := blake3.New()
	buf := make([]byte, chunkSize)
	var sent uint64
	lastPct := -1
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			if uint64(n) > size-sent {
				return nil, errSourceChanged
			}
			_, _ = hasher.Write(buf[:n])
			beforeWrite()
			if err := w.WriteChunk(frameKindData, buf[:n]); err != nil {
				return nil, err
			}
			sent += uint64(n)
			reportTransferProgress(rep, "Sending", clampInt64(sent), clampInt64(size), &lastPct)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if sent != size {
		return nil, errSourceChanged
	}
	reportTransferProgress(rep, "Sending", clampInt64(size), clampInt64(size), &lastPct)
	return hasher.Sum(nil), nil
}

// writeMetadataTrailer sends the final integrity frame.
func writeMetadataTrailer(w *aeadWriter, digest []byte, size uint64) error {
	payload, err := json.Marshal(fileMetadata{
		Hash:      fileHashAlgorithm,
		ChunkSize: uint32(chunkSize),
		Size:      size,
		Digest:    digest,
	})
	if err != nil {
		return err
	}
	return w.WriteChunk(frameKindTrailer, append([]byte(metaPrefix), payload...))
}

// downloadSink is where received payload bytes go. Commit finishes a
// verified transfer; Abort removes everything the sink created.
type downloadSink interface {
	io.Writer
	Commit() error
	Abort()
	Path() string
}

// receiveFile pulls the encrypted stream, writes a file or extracts a folder
// with collision-safe naming, verifies the trailer, and reports progress.
// Partial output is removed on any failure.
func receiveFile(ctx context.Context, conn *quic.Conn, sessionKey []byte, downloadDir string, idle time.Duration, rep Reporter) (string, []byte, int64, error) {
	if idle <= 0 {
		idle = defaultTransferIdleTO
	}
	aead, err := newFileAEAD(sessionKey)
	if err != nil {
		return "", nil, 0, err
	}
	streamCtx, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	stream, err := conn.AcceptUniStream(streamCtx)
	if err != nil {
		return "", nil, 0, err
	}
	defer stream.CancelRead(0)
	defer context.AfterFunc(ctx, func() { stream.CancelRead(0) })()
	extendDeadline := func() { _ = stream.SetReadDeadline(time.Now().Add(idle)) }
	extendDeadline()
	defer func() { _ = stream.SetReadDeadline(time.Time{}) }()

	reader := &aeadReader{r: stream, aead: aead}
	if _, err := io.ReadFull(stream, reader.baseNonce[:]); err != nil {
		return "", nil, 0, err
	}
	raw, err := reader.ReadChunk(frameKindHeader)
	if err != nil {
		return "", nil, 0, err
	}
	header, err := decodeFileHeader(raw)
	if err != nil {
		return "", nil, 0, err
	}
	return receivePayloadInto(ctx, reader, header, downloadDir, extendDeadline, rep)
}

// receivePayloadInto opens the right sink for header, fills it, verifies the
// trailer, and commits only if everything checks out.
func receivePayloadInto(ctx context.Context, reader *aeadReader, header fileHeader, downloadDir string, beforeRead func(), rep Reporter) (string, []byte, int64, error) {
	targetDir := downloadDir
	if targetDir == "" {
		targetDir = "."
	}
	if err := ensureFreeSpace(targetDir, header.Size); err != nil {
		return "", nil, 0, err
	}
	sink, err := openDownloadSink(targetDir, header, rep)
	if err != nil {
		return "", nil, 0, err
	}
	committed := false
	defer func() {
		if !committed {
			sink.Abort()
		}
	}()
	digest, err := receivePayload(ctx, reader, sink, header.Size, beforeRead, rep)
	if err != nil {
		return "", nil, 0, err
	}
	beforeRead()
	if err := verifyMetadata(reader, digest, header.Size, uint32(chunkSize)); err != nil {
		return "", nil, 0, err
	}
	if err := sink.Commit(); err != nil {
		return "", nil, 0, err
	}
	committed = true
	return sink.Path(), digest, clampInt64(header.Size), nil
}

// openDownloadSink picks the sink for the payload kind.
func openDownloadSink(targetDir string, header fileHeader, rep Reporter) (downloadSink, error) {
	if header.Kind == payloadKindFolder {
		return newFolderSink(targetDir, header.Name, header.Size, rep)
	}
	return newFileSink(targetDir, header.Name, rep)
}

// receivePayload copies exactly size bytes of data frames into sink and
// returns their BLAKE3 digest.
func receivePayload(ctx context.Context, reader *aeadReader, sink io.Writer, size uint64, beforeRead func(), rep Reporter) ([]byte, error) {
	hasher := blake3.New()
	var written uint64
	lastPct := -1
	for written < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		beforeRead()
		chunk, err := reader.ReadChunk(frameKindData)
		if err == io.EOF { //nolint:errorlint // only the stream's own FIN is a bare io.EOF; a wrapped one is a connection loss.
			return nil, fmt.Errorf("stream ended after %d of %d bytes: %w", written, size, io.ErrUnexpectedEOF)
		}
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			return nil, errors.New("received an empty file-data chunk")
		}
		if uint64(len(chunk)) > size-written {
			return nil, errors.New("received data exceeds advertised file size")
		}
		_, _ = hasher.Write(chunk)
		if err := writeAll(sink, chunk); err != nil {
			return nil, err
		}
		written += uint64(len(chunk))
		reportTransferProgress(rep, "Receiving", clampInt64(written), clampInt64(size), &lastPct)
	}
	reportTransferProgress(rep, "Receiving", clampInt64(size), clampInt64(size), &lastPct)
	return hasher.Sum(nil), nil
}

// verifyMetadata requires one complete metadata trailer followed immediately
// by EOF and verifies it against the received transfer.
func verifyMetadata(reader *aeadReader, digest []byte, expectedSize uint64, expectedChunkSize uint32) error {
	chunk, err := reader.ReadChunk(frameKindTrailer)
	if err == io.EOF { //nolint:errorlint // a wrapped io.EOF is a connection loss and must keep its type.
		return fmt.Errorf("missing file metadata trailer: %w", io.ErrUnexpectedEOF)
	}
	if err != nil {
		return fmt.Errorf("read file metadata trailer: %w", err)
	}
	payload, ok := strings.CutPrefix(string(chunk), metaPrefix)
	if !ok {
		return errors.New("unexpected trailer data")
	}
	var meta fileMetadata
	if err := json.Unmarshal([]byte(payload), &meta); err != nil {
		return err
	}
	if meta.Hash != fileHashAlgorithm {
		return fmt.Errorf("unsupported file hash %q", meta.Hash)
	}
	if meta.ChunkSize != expectedChunkSize {
		return fmt.Errorf("file chunk size mismatch: expected %d, received %d", expectedChunkSize, meta.ChunkSize)
	}
	if meta.Size != expectedSize {
		return fmt.Errorf("file size mismatch: expected %d, received %d", expectedSize, meta.Size)
	}
	if len(digest) != fileDigestSize || len(meta.Digest) != fileDigestSize {
		return errors.New("invalid file digest length")
	}
	if !hmac.Equal(digest, meta.Digest) {
		return errors.New("file hash mismatch")
	}
	if _, err := reader.ReadChunk(frameKindTrailer); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read after file metadata trailer: %w", err)
	}
	return errors.New("unexpected encrypted chunk after file metadata trailer")
}

// fileSink writes a single received file.
type fileSink struct {
	file *os.File
	path string
}

// newFileSink reserves a collision-safe file beneath targetDir.
func newFileSink(targetDir, name string, rep Reporter) (*fileSink, error) {
	file, path, renamed, err := createDownloadFile(targetDir, name)
	if err != nil {
		return nil, err
	}
	if renamed && rep != nil {
		rep.Logf("target %s exists; saving as %s", filepath.Join(targetDir, name), path)
	}
	return &fileSink{file: file, path: path}, nil
}

// Write appends received bytes to the file.
func (s *fileSink) Write(p []byte) (int, error) { return s.file.Write(p) }

// Commit closes the verified file.
func (s *fileSink) Commit() error { return s.file.Close() }

// Abort closes and removes the partial file.
func (s *fileSink) Abort() {
	_ = s.file.Close()
	_ = os.Remove(s.path)
}

// Path reports where the file was saved.
func (s *fileSink) Path() string { return s.path }

// sanitizeFilename removes path separators and terminal-control characters from peer metadata.
func sanitizeFilename(s string) string {
	var sanitized strings.Builder
	sanitized.Grow(len(s))
	for _, char := range s {
		if char == '/' || char == '\\' || unicode.IsControl(char) || unicode.In(char, unicode.Cf) {
			sanitized.WriteByte('_')
			continue
		}
		sanitized.WriteRune(char)
	}
	name := sanitized.String()
	if name == "." || name == ".." {
		return defaultDownloadName
	}
	return name
}

// createDownloadFile atomically reserves a collision-safe path beneath dir.
func createDownloadFile(dir, filename string) (*os.File, string, bool, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", false, err
	}
	defer root.Close()
	var file *os.File
	name, renamed, err := reserveDownloadName(filename, func(candidate string) error {
		var openErr error
		file, openErr = root.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		return openErr
	})
	if err != nil {
		return nil, "", false, err
	}
	return file, filepath.Join(dir, name), renamed, nil
}

// reserveDownloadName tries name, then "name (wormzy-N).ext", then a random
// suffix, calling create for each until one does not already exist. create
// must fail with fs.ErrExist when the candidate is taken.
func reserveDownloadName(name string, create func(string) error) (string, bool, error) {
	err := create(name)
	if err == nil {
		return name, false, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return "", false, err
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= 99; i++ {
		candidate := fmt.Sprintf("%s (wormzy-%d)%s", stem, i, ext)
		if err := create(candidate); err == nil {
			return candidate, true, nil
		} else if !errors.Is(err, fs.ErrExist) {
			return "", false, err
		}
	}
	for i := 0; i < 16; i++ {
		var random [4]byte
		if _, err := crand.Read(random[:]); err != nil {
			return "", false, err
		}
		candidate := fmt.Sprintf("%s-%s%s", stem, hex.EncodeToString(random[:]), ext)
		if err := create(candidate); err == nil {
			return candidate, true, nil
		} else if !errors.Is(err, fs.ErrExist) {
			return "", false, err
		}
	}
	return "", false, fmt.Errorf("unable to reserve destination for %s", name)
}
