package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

// errReader returns err on every read.
type errReader struct{ err error }

// Read returns the configured error.
func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// transportClosedError mimics quic-go's transport-closed error, which
// matches both io.EOF and net.ErrClosed through errors.Is.
type transportClosedError struct{}

// Error describes the closed transport.
func (transportClosedError) Error() string { return "transport closed" }

// Is reports a match for io.EOF and net.ErrClosed.
func (transportClosedError) Is(target error) bool {
	return target == io.EOF || target == net.ErrClosed
}

// TestReceivePayload_StreamEndVersusConnectionLoss verifies that a sender's
// early FIN is reported as truncation, while a lost connection keeps its
// error type so automatic relay recovery can still trigger.
func TestReceivePayload_StreamEndVersusConnectionLoss(t *testing.T) {
	tests := []struct {
		name            string
		readErr         error
		wantTruncated   bool
		wantRecoverable bool
	}{
		{name: "sender FIN", readErr: io.EOF, wantTruncated: true},
		{name: "connection lost", readErr: transportClosedError{}, wantRecoverable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &aeadReader{r: errReader{err: tt.readErr}, aead: newTestFrameCipher(t)}

			_, err := receivePayload(context.Background(), reader, io.Discard, 1024, func() {}, nil)

			if err == nil {
				t.Fatal("receivePayload succeeded on an empty stream")
			}
			if got := errors.Is(err, io.ErrUnexpectedEOF); got != tt.wantTruncated {
				t.Fatalf("truncated = %t; want %t (err %v)", got, tt.wantTruncated, err)
			}
			if got := recoverableFileTransferError(&fileTransferError{err: err}); got != tt.wantRecoverable {
				t.Fatalf("recoverable = %t; want %t (err %v)", got, tt.wantRecoverable, err)
			}
		})
	}
}
