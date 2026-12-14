// Package transport runs a Wormzy transfer session end to end and hosts the
// server-side mailbox and relay services.
//
// A client session (Run) proceeds in stages:
//
//  1. Pairing: the sender claims a nameplate and generates a code (or the
//     receiver supplies one). Only an opaque session ID derived from the
//     nameplate and a per-role capability verifier reach the mailbox; the
//     password half of the code is used only as CPace input.
//  2. Discovery: STUN finds the reflexive address of the legacy UDP socket,
//     and both peers publish candidate metadata through the mailbox.
//  3. CPace: the peers run a PAKE over the mailbox. Every later signaling
//     message is MAC'd with the resulting key, so the mailbox can relay but
//     not forge it.
//  4. Path selection: Pion ICE first; then a delayed UPnP mapping and a
//     legacy punch-and-dial race; finally the custom QUIC relay.
//  5. Encryption: on the winning QUIC connection the peers prove possession
//     of the PAKE key, then run Noise NNpsk0 keyed by it with an ML-KEM-768
//     exchange in the handshake payloads. HKDF over the Noise keys, the
//     ML-KEM secret, and the handshake hash yields the session secret from
//     which the XChaCha20-Poly1305 file key and the SAS are derived.
//  6. Transfer: the file (or a tar of the folder) streams as length-prefixed
//     AEAD frames with a BLAKE3 trailer, followed by an authenticated
//     completion receipt. A direct path that fails mid-stream may restart
//     once through the relay.
//
// The mailbox, relay, and QUIC TLS certificates are never trusted for peer
// identity; the PAKE key is the only root of trust between peers. See
// docs/HOWITWORKS.md for the full design and its trust assumptions.
package transport
