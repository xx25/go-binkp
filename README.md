# binkp

Pure Go implementation of BinkP, the binary file-transfer protocol FidoNet mailers use over TCP (FTS-1026, with the binkp/1.1 batch restart, FTS-1027 CRAM authentication, FTS-1028 non-reliable mode and binkd's ND/NDA extension).

This is a library package — there is no CLI. It runs a whole binkp session on an established connection, in either role: the handshake (addresses, system information, password), then the file batches in both directions, then the close. What the files mean — packets, bundles, file echoes — is the caller's business.

Transfers run on a full-duplex engine: a reader and a writer work the connection concurrently, so two sides that both stream a large file at once never deadlock on TCP backpressure.

## Features

- Both roles: `Handshake` (answering) and `HandshakeClient` (calling), with the session's own timers
- Authentication: plaintext `M_PWD`, CRAM-MD5 and CRAM-SHA1 (FTS-1027); passwords from a static map, a per-address lookup, or a bulk lookup over the whole announced address list; `RequireCRAMMD5` refuses to send a real secret in plaintext; the `"-"` no-password convention
- A typed verdict for every inbound handshake (`AuthResult`), so no caller has to read error strings, and `StrongAuthenticated` to tell a real secret from none
- `ExpectAddress`: a caller checks that the system that answered is the one it called before any password response goes out
- Files in both directions in one pass (`ExchangeFiles`), receive-only (`ReceiveFiles`), and a reply in the same session after a receive (`RestartSend`)
- The binkp/1.1 batch restart, bounded by `MaxBatches`, with the closing empty batch a 1.1 peer expects
- Intra-file resume: `M_GET` offset negotiation, NR mode (FTS-1028), and a caller-supplied `PartialStore` that keeps partial files across sessions
- binkd's ND/NDA: a file the peer has not yet committed is not reported delivered
- Per-file decisions before any acknowledgement: `AcceptFile` (receive, ack-and-drop, or decline), a name-pattern refuse list, and paired refusal of a file echo's `.tic`
- Streamed sending (`FileToSend.Open`) and disk-backed receiving (`ReceiveSpoolDir`), so a large file is never held in memory whole
- `JournalSink`: stage a received file durably before its `M_GOT` is sent
- Bounds on what a peer can make a session hold: inbound file count, an unread acknowledgement backlog, frame and number sizes
- Frame tracing (`FrameObserver`, `NewSlogFrameObserver`) with passwords and challenges redacted, and a `Status` snapshot for one log line per session
- Interoperates with binkd, binkleyforce, BinkIT, jNode, qico, mbcico, ftncico, Argus, Taurus, Radius, Internet Rex, BBBS, Mystic, ENiGMA½ and others: a long-name escape for Internet Rex, `M_OK` "secure"/"non-secure" text, late `OPT` frames after `M_ADR`, peers that wait for the caller to hang up

## Install

```
go get github.com/xx25/go-binkp
```

## Usage

```go
package main

import (
	"errors"
	"log"
	"net"
	"time"

	"github.com/xx25/go-binkp"
)

func main() {
	conn, err := net.Dial("tcp", "node.example.org:24554")
	if err != nil {
		log.Fatal(err)
	}

	cfg := binkp.DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2@testnet"}
	cfg.SystemName = "Example System"
	cfg.Sysop = "Sysop Name"
	cfg.Location = "Somewhere"
	cfg.Version = "ExampleMailer/1.0 binkp/1.1"
	cfg.SessionPassword = "secret"
	// Never send the secret in plaintext, and talk only to the system
	// we called.
	cfg.RequireCRAMMD5 = true
	cfg.ExpectAddress = "999:1/1@testnet"

	sess := binkp.NewSession(conn, cfg)
	defer sess.Close()

	if err := sess.HandshakeClient(); err != nil {
		if errors.Is(err, binkp.ErrWrongSystem) {
			log.Fatalf("someone else answered: %v", err)
		}
		log.Fatal(err)
	}
	log.Printf("connected to %v (%s)", sess.RemoteInfo().Addresses, sess.RemoteInfo().Version)

	send := []binkp.FileToSend{{
		Name:  "00000001.pkt",
		Data:  []byte("packet bytes"),
		Mtime: time.Now(),
	}}
	received, delivered, skipped, err := sess.ExchangeFiles(send)
	// delivered is a prefix length: send[:delivered] were acknowledged.
	// Anything after it, and every index in skipped, is still ours to send.
	log.Printf("delivered %d of %d, skipped %v", delivered, len(send), skipped)
	for _, f := range received {
		// Exactly one of f.Data and f.Path carries the bytes; a file
		// handed over by Path is the caller's to move or remove.
		log.Printf("received %s (%d bytes)", f.Name, f.Size)
	}
	if err != nil {
		log.Printf("session ended with an error: %v", err)
	}
}
```

The answering side builds its session the same way around an accepted connection, sets `Passwords` (or `ResolvePassword`) to authenticate callers, and calls `Handshake`. It then calls `ExchangeFiles` when it has files for the caller, or `ReceiveFiles` when it does not — and, after `ReceiveFiles`, `RestartSend` to answer in the same session when `SupportsBatchRestart` says the peer allows it.

## Configuration

`DefaultSessionConfig()` sets the timers and leaves our identity empty — a session that forgets it sends an empty `SYS` rather than someone else's name. The main fields:

| Field | Meaning | Default |
|---|---|---|
| `Addresses`, `SystemName`, `Sysop`, `Location`, `Version` | Our identity: `M_ADR` and the `M_NUL` preamble | empty; `Version` is `binkp/1.1` |
| `SessionPassword` | The secret a caller presents | `"-"` (none) |
| `Passwords` | Answerer: expected secret per caller address | none: accept any |
| `ResolvePassword`, `ResolvePasswordErr`, `ResolvePasswords` | Answerer: look the secret up per address, with errors, or for the whole list at once | none |
| `RequireCRAMMD5` | Caller: refuse to send a real secret if the answerer offered no CRAM challenge | false |
| `ExpectAddress` | Caller: the address we called; any other answerer gets `M_ERR` | none |
| `AdmitPeer` | Answerer: admit or refuse (`M_BSY`) an authenticated peer before `M_OK` | admit |
| `HandshakeTimeout`, `TransferTimeout` | Handshake bound; per-file idle bound | 60 s, 120 s |
| `PostEOBTimeout`, `MaxBatches` | binkp/1.1 batch restart: idle wait after `M_EOB`, and how many restarts | 10 s, 4 |
| `OfferNR`, `OfferNDA` | Advertise NR mode; advertise asymmetric ND | false, true |
| `PartialStore` (+ `SetPeerKey`) | Keep partial files for resume across sessions | none |
| `ReceiveSpoolDir` | Stream inbound files to disk instead of memory | none |
| `AcceptFile`, `FileResult`, `FileProgress` | Per-file decision, outcome and byte-count hooks | none |
| `FrameObserver`, `SessionID`, `Logger` | Tracing and logging | none, generated, `slog.Default()` |

`SetRefuseFiles`, `SetJournalSink`, `SetMaxInboundFiles`, `SetRefill` and the other `Set…` methods configure a session that already exists — between the handshake and the transfer, never during it.

## Errors

| Error | Meaning |
|---|---|
| `ErrWrongSystem` | Caller: the answering system did not present `ExpectAddress`; `M_ERR` was sent, no password was |
| `ErrCRAMMD5Required` | Caller: `RequireCRAMMD5` is set and the answerer offered no CRAM challenge; no password was sent. Retrying will not help |
| `ErrPeerBusy` | Answerer: `AdmitPeer` refused the peer and `M_BSY` was sent. Not an authentication failure |
| `ErrTooManyFiles` | The peer offered more files than `SetMaxInboundFiles` allows |
| `ErrAckBacklog` | The peer stopped reading our acknowledgements |
| `ErrFILEOverflow` | An `M_FILE` number too large to hold; answered with `M_SKIP` and the session goes on |

Other failures (timeouts, a peer's `M_ERR` or `M_BSY`, a closed connection, a protocol violation) are returned as plain errors. `AuthResult()` classifies an inbound handshake's password verdict without reading any of them.

**A transfer error is not a total loss.** `ExchangeFiles` returns what it received and how many of our files were acknowledged even when `err` is non-nil; account for both before retrying.

## Security

- **CRAM protects the secret, not the session.** With CRAM-MD5 or CRAM-SHA1 the password never crosses the wire, but nothing after the handshake is encrypted or authenticated. Set `RequireCRAMMD5` on a caller with a real secret, or a downgrading answerer gets it in plaintext.
- **A handshake without a real secret proves nothing.** A peer with no password configured, or one that is not configured at all, completes the handshake; `StrongAuthenticated()` is true only when a non-trivial secret matched. Gate anything a peer should not have — queued mail above all — on that, not on a nil error.
- **`M_ADR` is the peer's claim.** Addresses, system information and file names are whatever the remote side sent. File names in particular are wire data: sanitise them before they touch a file system.
- **`Handshake` and the transfers take no context.** They end on their own timers or when the connection is closed; close it to cancel.
- **Debug tracing is redacted, the plaintext diagnostic is not.** `NewSlogFrameObserver` never logs a password or challenge. `LogPlaintextAuth` does, by design — set it for one peer under diagnosis and for nothing else.
- **There is no encryption here.**

## License

MIT — see [LICENSE](LICENSE).
