# How `Wormzy` Works 

This document is the explanation that is sort of *"just beyond TLDR"*

**`Wormzy`** is a peer-to-peer file sender built around three (maybe four..) subsystems: the CLI/UI (`cmd/wormzy` and `internal/ui`), the rendezvous/transport layer (`internal/transport`), and an optional HTTP mailbox proxy (`cmd/mailbox`, `internal/transport/mailbox_*`). User sends a file or folder with `wormzy send <path>` and receives it with `wormzy recv` (aliases: `tx`, `receive`, `rx`, `get`); while infrastructure hosts the mailbox proxy that fronts a managed Redis mailbox.

## Session Flow

1. **CLI + TUI**  

   `cmd/wormzy` parses flags (before or after the path, with `--` ending flag parsing), loads team settings, prompts for a pairing code (receiver), and initializes the UI. On send, the TUI copies the pairing code to the clipboard through the platform tool (`pbcopy`, `wl-copy`, `xclip`/`xsel`, or `clip`) with the code on stdin, never in argv; `--no-clipboard`, `WORMZY_CLIPBOARD=0`, or `clipboard = false` turns it off, and headless runs never copy. The UI watches stage updates so users see STUN, rendezvous, Noise+QUIC, and Transfer progress. Detailed logs are hidden by default; use `--logs` to show them in the UI or `--log-file path` to save them. When a run completes, it stays on screen with the file path, size, and BLAKE3-256 hash until the user presses `q`.

2. **Pairing, Discovery & PAKE**

   `internal/transport.Run` creates or validates the pairing code locally. A code looks like `42-k7m-p9q`: a **nameplate** (`42`, 1–9999, no leading zeros) followed by a six-symbol **password** drawn with rejection sampling from a 30-character alphabet (about 29.4 bits). The alphabet omits `0`, `1`, `i`, `l`, `o`, and `u`. Input is forgiving: any case, spaces instead of hyphens, and a missing middle hyphen are accepted; old `xxx-xxx` codes get an explicit upgrade message.

   Only the nameplate reaches the mailbox. The mailbox session identifier is `mbx3-` plus a domain-separated SHA-256 of the nameplate alone, so neither the identifier nor anything else the mailbox or Redis stores can be used to test password guesses offline. The password goes only into CPace, where each guess costs one live, online protocol run against a peer that is waiting, and a failed run ends the session for both people. A nameplate already in use on the mailbox is reported as a conflict; a generated code is retried with a fresh nameplate up to five times, and the code is shown only after the mailbox claim succeeds. Each role also creates a random capability, and the HTTP mailbox stores only capability verifiers. Dashboard aliases hash the session identifier together with the sender capability verifier, so they do not repeat across sessions.

   Wormzy then binds the legacy UDP socket, probes a shuffled STUN server list sequentially on that socket, and publishes its initial local and reflexive candidates. CPace (`wormzy-pake-v3`) runs over the mailbox to derive the shared secret before either peer trusts refreshed candidate metadata. The Redis-backed mailbox lives in managed Redis; the HTTP proxy (`cmd/mailbox`, `internal/transport/mailbox_http_server.go`) exposes the versioned `/v3/` mailbox API so production clients never talk to Redis directly.

3. **Progressive NAT Traversal & QUIC**

   Wormzy tries Pion ICE first. Pion owns the sockets used for its host, server-reflexive, and explicitly configured TURN candidates; these are separate from Wormzy's legacy UDP socket. Production same-LAN connectivity is handled by authenticated Pion ICE checks; a peer's private host candidate is accepted only when it belongs to one of the local machine's directly connected private IPv4 subnets. Immediately before Pion begins `Dial`/`Accept` connectivity checks, Wormzy arms a 1.5-second timer. If ICE is still unresolved when it expires, Wormzy starts a cancellable UPnP mapping for the legacy socket. An ICE win cancels the attempt and removes any completed mapping. If ICE fails, both peers publish their updated candidate snapshots, authenticate readiness with the CPace-derived key, verify the refreshed snapshots, and then run the legacy direct race, which prefers a validated UPnP candidate over a reflexive candidate. An explicitly configured TURN candidate can win inside the initial ICE attempt; Wormzy's custom relay is the final fallback. The relay registration uses separate PAKE-derived session and token values and a dedicated ALPN (`p2p-wormzy-relay-3`), so incompatible relay versions fail closed with an upgrade message. Use `--dev-loopback` to simulate the legacy path on localhost.

4. **Noise Handshake & Encrypted File Stream**

   On top of QUIC, both sides first complete a bounded challenge-response proving possession of the CPace key. This prevents an unrelated QUIC racer from being selected and then stalling the Noise or file stream. Wormzy then runs the hybrid handshake described under [Cipher suite](#cipher-suite) and derives every session key from its output. Stream setup uses caller cancellation and deadlines.

   The sender streams a header frame (payload kind, size, name), data frames, and a metadata trailer (size, chunk size, BLAKE3 digest) over a QUIC uni-stream; the receiver verifies every frame and the digest before committing to disk. Peers then exchange a bounded completion receipt, authenticated with its own derived key and bound to the pairing code, file size, and digest, before either side reports success. Only the protocol role and MAC travel on this control stream, so a custom relay cannot read the raw digest. Wormzy never treats an unauthenticated QUIC close as proof of receipt.

   **Folders** are sent as a deterministic tar stream whose exact size is computed up front, so the frame protocol and BLAKE3 check are unchanged. The sender reads the folder through `os.Root`, skips symlinks and special files (logging each), and zeroes timestamps and ownership. The receiver extracts into a fresh, collision-safe folder through `os.Root`, accepts only plain directories and regular files, creates every file exclusively with `0600`/`0700` permissions, rejects absolute paths, `..`, duplicates, links, and devices, and caps entry count and path length. Any failure removes the partial folder.

### Recovery after an established direct path fails

Clients advertise `transfer-recovery-v1` in their authenticated metadata. If
both support it, they watch the mailbox during the first direct file stream.
An ICE pair loss, connection reset, or network timeout can trigger one relay
restart. The peer's readiness message is bounded and authenticated with a
key derived from the current session secret, binding it to the pairing code, role, and
specific transfer attempt. A valid peer request cancels the original stream
even if that peer's direct packets no longer arrive. The failed receive call
removes its incomplete destination before acknowledging readiness.

Both peers then use a domain-separated key derived from the interrupted
session secret for a distinct relay registration and peer confirmation. A fresh
hybrid handshake derives a new session secret, file-encryption key, and SAS. The whole file restarts
from byte zero, using normal collision-safe naming, BLAKE3 verification, and
authenticated completion. Final telemetry records the relay as the transport
and adds `transfer-recovery=relay` to the direct summary. The direct outcome
still describes the original connection establishment.

Agreement, relay setup, and the new Noise handshake share the configured
handshake timeout (`--timeout`, normally 90 seconds). The restarted stream uses
the normal idle timeout and caller cancellation. There is no second restart,
no partial-file resume, and no retry of storage, authentication, integrity, or
final-receipt failures. A failed receipt may follow an already verified file,
so retrying it could create an ambiguous duplicate.

## Configuration Points

Settings resolve as command-line flag, then environment variable, then config
file, then built-in default. `wormzy info` lists the config files it loaded.

| Setting | Flag | Environment | Config key |
|---|---|---|---|
| Mailbox | `--relay` | `WORMZY_RELAY_URL`, `WORMZY_RELAY` | `relay` |
| Mailbox SPKI pin | `--relay-pin` | `WORMZY_RELAY_PIN` | `relay_pin` |
| TURN servers | `--turn` | `WORMZY_TURN_URLS` | `turn` |
| Download folder | `--download-dir` | | `download_dir` (`~/` expands) |
| UPnP | `--no-upnp` | `WORMZY_UPNP=0` | `upnp = false` |
| Clipboard copy | `--no-clipboard` | `WORMZY_CLIPBOARD=0` | `clipboard = false` |

Config files hold `key = value` lines with `#` comments. The system file
`/etc/wormzy/config` carries team defaults; the user file
`$XDG_CONFIG_HOME/wormzy/config` (default `~/.config/wormzy/config`, or the
path in `WORMZY_CONFIG`) overrides it key by key:

```ini
# /etc/wormzy/config
relay     = https://wormzy.example.com
relay_pin = <base64 SHA-256 of the mailbox SPKI>
```

Unknown keys and malformed values stop the run with the file and line number,
so a typo never falls back to the public mailbox. World-writable config files
are refused. A leftover single-value `relay` file from an older Wormzy is an
error that explains how to move it into `config`, rather than being silently
ignored.

- Remote mailboxes must use HTTPS. Direct Redis is accepted only over loopback
  or a local Unix socket for development.
- `--timeout`, `--show-network`, `--logs`, `--log-file`, and `--dev-loopback` customize a single run.
- `cmd/mailbox` runs as `wormzy-mailbox` on your infrastructure; point it at your managed Redis string.

### Mailbox and relay trust

The official service is the default. A mailbox or relay sees the nameplate,
connection and candidate metadata, timing, and transfer sizes. It can withhold
or reorder traffic and deny service. It cannot read files, forge authenticated
signaling, or test password guesses offline: the only way to check a guess is
to run CPace against the waiting peer, which ends that session on the first
wrong guess and shows both people the "codes don't match" error. Even a
malicious operator who also knows the nameplate therefore gets one online
guess, about one in 729 million, per session. Human-chosen codes passed with
`--code` can be far weaker; use `wormzy code` when automation needs a code in
advance.

Each role capability can claim an active nameplate only once. The mailbox
retains the completed session until its bounded TTL expires so telemetry
remains available; after expiry, the same nameplate can identify a completely
new session with new capabilities. Wormzy generates a fresh code instead of
deliberately recycling one.

## Cipher suite

Wormzy speaks exactly one suite per layer and never negotiates down.

| Layer | Primitive |
|---|---|
| Password authentication | CPace (draft-haase-cpace-01) on ristretto255, context `wormzy-pake-v3` |
| Key-confirmation preface | HMAC challenge-response with the CPace key (`wormzy-peer-confirm-v3`) |
| Peer handshake | `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` with the CPace key as PSK, prologue `wormzy-noise-v3` |
| Post-quantum KEM | ML-KEM-768 (FIPS 203), key and ciphertext inside the encrypted Noise payloads |
| Key schedule | HKDF-SHA-256 (RFC 5869) |
| File stream | XChaCha20-Poly1305, 24-byte nonce = random base XOR frame counter |
| Integrity | BLAKE3-256 over the payload, plus an authenticated completion receipt |
| QUIC transport | TLS 1.3 only, `X25519MLKEM768` only, Ed25519 certificate valid for 24 hours, no session tickets |
| HTTPS mailbox | TLS 1.3 only, `X25519MLKEM768` preferred with `X25519` fallback, normal chain and hostname checks, optional SPKI pin |

**Handshake.** In message one the initiator sends a fresh ML-KEM-768
encapsulation key as the Noise payload; because of `psk0`, that payload is
already encrypted and authenticated under the CPace-derived key, so a peer with
the wrong code fails here. The responder encapsulates and returns the
ciphertext as the payload of message two, after the `ee` exchange. The session
secret is

```text
session_secret = HKDF-SHA-256(
    ikm  = k_initiator_to_responder || k_responder_to_initiator || mlkem_shared_secret,
    salt = noise_handshake_hash,
    info = "wormzy-v3-session-secret")
```

An attacker must therefore break both X25519 and ML-KEM-768 (and know the
code) to recover a session key, which protects recorded traffic against a
future quantum computer. ML-KEM lives inside Noise, not only in TLS, because
the relay terminates QUIC on each side; TLS hybrid key exchange alone would not
protect a relayed transfer end to end.

**Subkeys.** Each use gets its own HKDF-Expand label, and no key serves two
purposes: `wormzy-v3-file-aead`, `wormzy-v3-sas`,
`wormzy-v3-transfer-completion-mac`, `wormzy-v3-transfer-recovery-mac`, and
`wormzy-v3-transfer-recovery-relay-psk`. Key material is cleared after use
where Go allows it.

**Frames.** Every frame's associated data is its one-byte kind (header = 1,
data = 2, trailer = 3), so frames cannot be reordered, truncated into another
kind, or replayed. The nonce counter makes each frame unique within the
session, and a fresh session secret per transfer means a nonce never repeats
under one key.

**TLS.** QUIC certificates are throwaway and not verified; the peer is
authenticated by CPace key confirmation and the PSK-bound Noise handshake, and
TLS adds a second, hybrid-protected encryption layer. The QUIC side refuses any
client that does not offer `X25519MLKEM768`. The HTTPS mailbox client keeps an
`X25519` fallback because common reverse proxies do not yet offer the hybrid
group; as of December 2026 the production mailbox front end at
`relay.wormzy.io` negotiates TLS 1.3 with `X25519` only. Upgrading its proxy
to a release that supports `X25519MLKEM768` removes that gap without a client
change.

## Protocol v3 cutover

Protocol v3 is a one-time breaking change: new pairing codes, mailbox routes
(`/v3/`, Redis keys `wormzy:v3:*`), relay ALPN, and handshake. Deploy the
mailbox and relay first, then upgrade every client. Mixed versions fail closed
with an upgrade message ("both people need the current Wormzy") instead of
falling back.

### NAT Traversal

NAT Traversal is key to creating a secure P2P connection that data is sent over. NAT traversal is not guaranteed. Some configurations, like symmetric NAT, make *NAT Punching* difficult or impossible. When this happens `wormzy` is forced to fall back to a relay. The general flow is as follows:

1. Mailbox: claims and displays the pairing code
2. STUN and local discovery: publishes the initial candidate snapshot
3. CPace: authenticates the peers and derives their shared secret
4. Pion ICE: runs connectivity checks on Pion-owned sockets (including TURN only when explicitly configured)
5. Delayed UPnP: starts 1.5 seconds after ICE checks begin and maps the separate legacy UDP socket only while ICE remains unresolved
6. Authenticated refresh and legacy punch race: used only after ICE fails
7. Custom relay fallback: used if no direct path works
8. Noise + ML-KEM over QUIC: encrypts the transfer over the selected path and authenticates completion

UPnP's HTTP description and SOAP requests are pinned to the private-subnet
device that answered SSDP; redirects, proxies, DNS names, and cross-host URLs
are rejected. SSDP source addresses can still be spoofed by a hostile local
network, so disable UPnP with `--no-upnp` when the LAN itself is untrusted.

### TLDR

Pairing Code (nameplate to mailbox, password to CPace) -> CPace PAKE -> P2P over QUIC (TLS 1.3, X25519MLKEM768) -> Noise NNpsk0 + ML-KEM-768 -> HKDF session keys -> XChaCha20-Poly1305 frames -> BLAKE3 + authenticated receipt -> Your file or folder where you want it...

### Detailed Subsystem Docs

- [NAT-PUNCH](/docs/Nat-Punch.md)
- [P2P-README](/docs/P2P-README.md)


#### Relevant RFCs

- [ICE-PAC](https://datatracker.ietf.org/doc/html/rfc8863)
- [STUN](https://datatracker.ietf.org/doc/html/rfc5389)
- [ICE/NAT](https://datatracker.ietf.org/doc/html/rfc8445)
