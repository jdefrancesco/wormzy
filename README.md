# Wormzy

`wormzy` aims to be a simple, fast, and secure method to share files of any size with another party P2P. It's similar to [Magic Wormhole](https://github.com/magic-wormhole/magic-wormhole). It's built on more modern primitives (QUIC/Noise/ChaCha) and aims to be far more secure, portable and user friendly.

**DISCLOSURE**: `wormzy` is agentic augmented. Primary core code I wrote manually to ensure security
and quality of code I wanted. Also not a huge fan of any technical debt. I manually review and test changes. See [AI/LLM Usage](#aillm-usage) 

## Primary Features

* Send a file or folder of any size peer-to-peer with zero hassle. That means no need to change NAT rules or port forwarding.
* Communication is end-to-end encrypted with a hybrid post-quantum handshake (X25519 + ML-KEM-768)
* Utilizes QUIC for fast transfers. Blake3 is used for validating the entire, uncorrupted file was received!
* See [HOWITWORKS.md](./docs/HOWITWORKS.md) for more detailed descriptions.
* Both the server and client code is Open Source (AGPL-3.0) so users can audit code as they please.

## Why `Wormzy` ...?

- No setup for users: baked-in mailbox endpoint `https://relay.wormzy.io` works out of the box; overrides stay opt-in.
- P2P-first: prioritizes direct UDP/QUIC; relays only as a fallback.
- Human-friendly pairing codes and auto file collision handling. 
- Integrity and privacy: Noise + QUIC with SAS, disk-space preflight, and hash verification.
- Cross-platform CLI with a sleek TUI. Eventually headless mode will be added for scripts/CI *(in progress)*.

## `Wormzy` vs. `Magic Wormhole`

- Built on modern primitives: QUIC (TLS 1.3, X25519MLKEM768), CPace PAKE, Noise NNpsk0 + ML-KEM-768, XChaCha20-Poly1305, BLAKE3
- Portable binary. Supports macOS/Linux/Windows. 
- Defaults: Baked-in HTTPS mailbox endpoint, STUN list, best-effort UPnP port mapping, and optional QUIC relay fallback; Magic Wormhole typically needs a relay URL or uses the Python community relay.
- UX: Bubble Tea TUI with headless fallback; Magic Wormhole is plain CLI.

## Quick Start

Wormzy requires Go 1.27 or newer. Install the latest released `wormzy` CLI:

```bash
go install github.com/jdefrancesco/wormzy/cmd/wormzy@latest
```

Verify the installed release:

```bash
wormzy version
```

For automation that needs to preselect a fresh generated code, run
`wormzy code` and pass its single-line output to `wormzy send --code`.
Hand-constructed codes may have far less entropy even when they match the
required format.

Pairing codes look like `42-k7m-p9q`. The number is a short-lived mailbox
slot (the *nameplate*); the six symbols after it are the password and never
leave your machine except inside the CPace password exchange. The password has
about 29.4 bits of entropy from a 30-character alphabet that omits `0`, `1`,
`i`, `l`, `o`, and `u`. Typing is forgiving: any case works, and spaces can
replace hyphens (`wormzy recv 42 k7m p9q`). A wrong guess ends the session for
both people, so each code allows one online guess and no offline guessing.
Treat each code as single-use and share it through a channel you trust. Codes
from older releases (`xxx-xxx`) are refused with an upgrade message.

If a direct connection drops while the file is streaming, current clients
automatically coordinate one restart through the encrypted relay. The file
starts again from zero, incomplete downloads are removed, and existing files
are preserved. Both clients must support this recovery protocol. Recovery
setup waits up to `--timeout` (90 seconds by default); a peer that remains
asleep or offline, or cannot reach the relay, can still cause it to fail.
Storage, authentication, integrity, and final-receipt failures are not retried.

The terminal emulator, rather than Wormzy, controls the font. Fira Code and
Source Code Pro are good monospaced choices, but the generated alphabet does
not depend on a slashed zero or other font-specific glyphs.

Go installs the binary into `GOBIN` when configured, or into
`$(go env GOPATH)/bin` otherwise. Ensure that directory is on your `PATH` if
the shell cannot find `wormzy` after installation.

On the sender:

```bash
wormzy send ./big.bin        # or: wormzy tx ./big.bin
wormzy send ./project/       # folders arrive as a folder
# shows a code like 42-k7m-p9q and copies it to the clipboard
```

Each session sends one file or one folder. Flags may go before or after the
path. Folders keep their structure; symlinks and special files are skipped and
listed in the logs. Pass `--no-clipboard` (or set `WORMZY_CLIPBOARD=0`) to skip
the clipboard copy.

On the receiver (on another terminal/machine):

```bash
wormzy recv                  # prompted for the code
wormzy recv 42-k7m-p9q       # or: receive / rx / get
```

By default the receiver saves into the current working directory. Override this with
`wormzy recv --download-dir ~/Downloads` (or `download_dir` in a config file).
Wormzy creates the directory if needed and refuses the transfer up front if the
filesystem cannot hold the advertised size.

### Team setup

Put shared settings in `/etc/wormzy/config` (or each person's
`~/.config/wormzy/config`) so nobody needs flags:

```ini
relay        = https://wormzy.example.com
relay_pin    = <base64 SHA-256 of the mailbox SPKI>
download_dir = ~/Downloads
```

Flags override environment variables, which override config files. Unknown
keys are errors, world-writable files are refused, and `wormzy info` shows
which files were loaded. See
[`docs/HOWITWORKS.md`](docs/HOWITWORKS.md#configuration-points) for every key.

## Testing

Run `make test` to exercise all non-mvp packages.

Focused sweeps:

* `make test-transport` — transport unit tests.
* `make test-stun` — STUN socket tests (auto-skip when UDP is blocked).

Full sweep:
- `make test-all` — runs core, transport, and STUN suites.

The STUN tests bind UDP sockets; they will automatically skip on environments that block UDP (for example, some CI or container sandboxes).

Large transfers run with per-stream idle timeouts; stalled sessions abort instead of hanging. To sanity-check on localhost, run the loopback transfer test: `go test -run TestLargeTransferLoopback ./internal/transport` (skipped automatically with `-short`).

To measure whether UPnP improves direct connections across two real NATs, use
the balanced two-host workflow in [`docs/UPNP-AB-TEST.md`](docs/UPNP-AB-TEST.md).

## Versioning

Git tags are Wormzy's version source of truth. `make build` records the nearest
tag, commit SHA, and UTC build time in every binary. A build made exactly at a
tag reports that tag (for example, `v0.2.0`); later development builds include
the commit distance and abbreviated SHA from `git describe`.

Run `wormzy version` or `wormzy --version` to inspect the client. Infrastructure
binaries expose the same information through `-version`, such as
`./bin/mailbox -version` and `./bin/relay -version`.

Release automation can override the detected values with `VERSION`, `COMMIT`,
and `BUILD_DATE` when invoking `make build`.

## Deploying updated binaries

On a server with the `systemd` units installed, run `make deploy`. It builds the
binaries, installs them to `/usr/local/bin`, reloads systemd, restarts
`wormzy-mailbox` and `wormzy-relay`, and disables the obsolete
`wormzy-rendezvous` service if it is present. Current clients use the bounded v3
HTTPS mailbox; do not expose the legacy TCP rendezvous service on port 9999.

Protocol v3 is a one-time breaking change. Deploy the mailbox and relay first,
then upgrade every client; mixed versions fail with an upgrade message. The
mailbox's TLS front end should offer `X25519MLKEM768` (clients prefer it and
fall back to `X25519`).

Run the operator console anywhere that has privileged access to the production Redis instance:

```bash
WORMZY_METRICS_REDIS='rediss://user:password@redis.example:6379' ./bin/dashboard
```

It displays mailbox and relay heartbeats, current server load, relay bytes, unresolved sessions, and recent transfer outcomes. Press `d` to confirm drain/resume of new sessions, or select an unresolved session with `j`/`k` and press `x` to remove it. See [`docs/OPERATOR-CONSOLE.md`](docs/OPERATOR-CONSOLE.md) for deployment and safety details.

## Endpoint defaults

The CLI ships with the official mailbox/rendezvous endpoint (`https://relay.wormzy.io`). You don’t need to set anything for basic use. To override it, pass `--relay ...`, set `WORMZY_RELAY_URL`, or add `relay = ...` to a [config file](#team-setup). Wormzy also tries temporary UDP UPnP port mapping by default; pass `--no-upnp` or set `WORMZY_UPNP=0` to disable it.

Custom remote mailbox URLs must use HTTPS. Plain HTTP is accepted only for
loopback development endpoints. Direct Redis mailbox connections are likewise
restricted to loopback addresses or local Unix sockets for development; remote
clients must use the HTTPS mailbox API.

The pairing code is generated locally. The mailbox receives only an opaque
identifier derived from the nameplate, plus a per-role capability proof; the
password never reaches it. Nothing the mailbox or relay stores or forwards lets
it test password guesses offline, so even a malicious operator gets one online
guess per session, and that guess ends the session visibly. File contents stay
end-to-end encrypted over direct and relayed paths. A custom mailbox or relay
can still observe connection metadata (such as IP addresses, timing, and
transfer size), delay or suppress traffic, or deny service. Only configure an
endpoint whose operator you trust with that access, and use a fresh
Wormzy-generated code for every transfer (`wormzy code` when automation needs
one in advance).

For a custom HTTPS mailbox, `--relay-pin` can add a certificate public-key
pin. Its value is standard padded base64 of
`SHA-256(RawSubjectPublicKeyInfo)`. Pinning supplements normal certificate-chain
and hostname verification; it does not replace either check. Wormzy rejects a
pin used with HTTP, Redis, or another non-HTTPS endpoint. Plan pin updates when
the endpoint's TLS key rotates, and obtain the pin through a trusted channel.

UPnP discovery is restricted to a responding device on the same private
subnet, with DNS, redirects, proxies, and cross-host control URLs disabled.
SSDP still relies on the local network not spoofing router responses; use
`--no-upnp` on an untrusted LAN.

Wormzy transport paths are:
- direct: UDP/QUIC NAT punching, including STUN and temporary UPnP candidates (preferred)
- relay fallback: QUIC relay on UDP/3478 (only if direct race fails)

## Screenshots

![Wormzy send](docs/screenshots/wormzy-send.png)
![Wormzy receive](docs/screenshots/wormzy-receive.png)

## Reporting a Vulnerability

Please email: jdefr89@gmail.com.

## License

Wormzy is free software licensed under the [GNU Affero General Public License version 3](LICENSE) (`AGPL-3.0-only`). Modified versions made available for users to interact with over a network must offer those users the corresponding source code, as required by the license.

## AI/LLM Usage

This project is one of my first that makes serious uses of GenAI/LLM. **However**, blind agent coding did not take place! I personally step through any generated code for quality assurance. I don't like the idea of offloading security practices to AI agents (at least not yet..). If anyone wishes to contribute, use AI sparingly and do not commit any code you haven't reviewed to some extent.
