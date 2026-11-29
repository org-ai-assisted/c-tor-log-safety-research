# c-tor-log-safety-research

Security research into a concrete footgun: a malicious Tor relay or bridge can
present a self-made certificate with any `notBefore` date it likes, and Tor logs
that attacker-chosen date **verbatim** in a human-readable log line while rejecting
the connection. Any tool that parses the Tor log for a certificate lifetime
therefore reads an attacker-controlled date.

The concrete downstream consumer studied here is `anondate`, the best-effort
pre-sdwdate clock-bootstrap helper in Kicksecure / Whonix, which parsed that log
line to guess the current time when no Tor consensus was cached yet. The research
concludes that trusting the Tor log for a certificate lifetime is unsound, and the
consumer has since been changed to stop doing it (see "Status" below).

This repository documents the investigation, the live reproduction, and the
conclusion. It is published by the Kicksecure / Whonix project as security
research. Tor itself is not the vulnerable component: Tor correctly rejects the
forged certificate. The issue is a downstream tool trusting a log line that an
on-path or peer attacker can influence.

## The question

Can a malicious Tor **relay or bridge** -- not only an on-path MITM of a
directory-**authority** connection -- inject attacker-controlled bytes into the Tor
log lines that a helper parses? And if so, should the helper stop trusting the Tor
log for certificate lifetime entirely, rather than keep bolting on partial
cross-checks?

## Attack model

- Tor itself is trusted and uncompromised. The attacker forges nothing Tor-signed
  (no consensus, no descriptor, no authority signature).
- The attacker operates a relay/bridge the client dials, or sits on-path for a
  directory-authority dial, and presents a CERTS cell whose **legacy RSA identity
  certificate** (an X.509 certificate) has a `notBefore` the attacker chooses (any
  date up to year 9999). The attacker controls their own certificate, so this needs
  no key compromise.
- While validating the CERTS cell, Tor logs the certificate lifetime **before**
  rejecting it (`src/lib/tls/x509_openssl.c`):

      Certificate not yet valid. Either their clock is set wrong, or your clock is wrong.
      (certificate lifetime runs from <attacker notBefore> through <...>. Your time is <now>.)

  Tor then rejects the connection: `Received a bad CERTS cell: The legacy RSA ID
  certificate was not valid`. The rejection reason **is** the invalid (future)
  certificate lifetime -- not identity pinning. Tor is not fooled; it correctly
  refuses the connection. But it has already written the attacker's chosen date to
  the log.
- A helper that greps/seds that lifetime line adopts `<attacker notBefore>` as a
  time hint and can move the system clock toward it.

## Which certificate, exactly

In the default Ed25519 link handshake, the X.509 certificate whose lifetime Tor
checks and logs is the **legacy RSA identity certificate** in the CERTS cell
(`or_handshake_certs_ed25519_ok` -> `tor_tls_cert_is_valid(rsa_id_cert, ...)` in
`src/feature/nodelist/torcert.c`). The Ed25519 certificates carry their own
expiration and are validated by a different path that does not emit the
human-readable lifetime line; the TLS/link X.509 certificate is only matched against
the TLS key, its lifetime is not the one logged here. So the attacker's surface is
specifically the CERTS-cell RSA identity certificate's `notBefore`, and a plain TLS
listener does not reproduce it -- a Tor link-protocol v3 CERTS cell with a
future-dated RSA identity certificate is required.

## Findings (what is tested vs derived)

| Claim | Basis |
| --- | --- |
| The parsed date is the RSA identity certificate `notBefore`, logged verbatim; attacker-controlled. | Source (`x509_openssl.c`, `torcert.c`) + **live repro (tested)**. |
| Tor logs the lifetime, then rejects the connection as "a bad CERTS cell: The legacy RSA ID certificate was not valid" (a not-yet-valid failure, not identity pinning). | Source (`torcert.c`) + **live repro (tested)**. |
| A relay/bridge dial logs the lifetime line at severity `INFO` by default. | **Live repro (tested)**: a stock client dialing a patched evil bridge logged it at `[info]`. |
| The shipped Whonix sink `Log notice file /run/tor/log` **drops** the `INFO` line. | **Live repro (tested)**: the same line was present in an `info` sink and absent from a `notice` sink. |
| A faithful copy of the helper's grep/sed extracts the attacker's future date from the `info` log and nothing from the `notice` log. | **Live repro (tested)**. |
| A directory-**authority** dial logs the line at severity `WARN`, which lands in the shipped `notice` sink and reaches the helper. | **Source-derived (not live-reproduced)**: `channeltls.c` severity logic + `config.c` `LOG_PROTOCOL_WARN` default. |
| A relay/bridge line can ALSO reach the `notice` sink under `ProtocolWarnings 1` (which maps `LOG_PROTOCOL_WARN` to `WARN`), not only under `Log info`. | **Source-derived**: `config.c` `ProtocolWarnings` (default 0). |

### Reachability under the shipped configuration

- The shipped Whonix torrc sets exactly one sink: `Log notice file /run/tor/log`,
  with `ProtocolWarnings` at its default `0`. The helper reads that sink.
- A **relay/bridge** dial logs the certificate line at `INFO`, so under the shipped
  config it never reaches the helper. That path is **latent**: it reaches the helper
  only under a non-default setting -- either `Log info`, or `ProtocolWarnings 1`
  (which promotes the line to `WARN`). (This corrects the original framing of the
  question, which assumed the relay/bridge path was reachable as shipped.)
- The **reachable** production vector is the directory-authority on-path MITM, which
  logs at `WARN` and does land in the shipped sink. That is source-derived here, not
  live-reproduced.

So the honest statement is: the **log-injection mechanism is proven and tested**
(a peer can put an attacker-chosen date into the Tor log); its reachability to the
helper under the shipped config is via the authority-`WARN` path (derived), while
the relay/bridge path is latent behind a non-default setting (`Log info` or
`ProtocolWarnings 1`).

## Why a partial cross-check is not enough

A clock-bootstrap helper that rests on an attacker-chosen date cannot be rescued by
cross-checking it against another source:

- A far-future `notBefore` is not merely a wrong hint; adopting it is a sticky
  denial of service. Once the clock jumps forward, Tor sees every fresh consensus as
  expired, cannot bootstrap, and the time daemon (sdwdate) cannot run -- so the wrong
  clock persists after the attacker leaves, until a manual fix.
- A forward-only + build-date-floor policy (the safe parts of the helper) does not
  stop this, because the attack *is* a forward jump.
- A cross-check that compares the cert date against the consensus consumes the same
  poisonable date, and under the attack it can be made to false-reject an honest
  consensus and then fall back to the attacker's date -- strictly worse.

The sound fix is to stop deriving a clock from the Tor log at all. The authenticated
coverage that remains -- Tor consensus middle-range, the build-date minimum floor,
and sdwdate's precise correction once a circuit is up -- does not depend on any
attacker-influenceable bytes.

### Was a secure certificate-time source possible instead?

Investigated and ruled out (verified against Tor 0.4.9.15 source):

- Tor's ControlPort exposes no peer/link certificate dates (no `GETINFO` item; the
  relevant feature request was never implemented). The log is the only surface, and
  it carries no accept/reject marker usable by the helper.
- Authority key certificates *do* carry unforgeable, clock-independently validated
  dates, but Tor fetches them only to verify a consensus it already holds, so they
  are absent in the no-consensus cold-boot case and redundant whenever present; their
  bound is multi-month anyway (no better than the build-date floor).
- The TLS certificate lifetime check is clock-circular (it compares against the very
  clock being set).

No authenticated replacement exists, so the drop is final rather than deferred.

## Safety

Everything here is a contained, local research payload -- not a deployable attack:

- The reproduction is self-contained on loopback. The evil relay listens on
  `127.0.0.1` only and sets `PublishServerDescriptor 0`, so it is **never advertised
  to or reachable by the real Tor network**; it is also `ExitRelay 0`. The stock
  client reaches it solely through a local `Bridge 127.0.0.1:...` line. No remote
  relay, bridge, or client is targeted -- the whole exchange is between two local
  processes.
- The patch (`scripts/evil-relay-postdate.patch`) is gated behind the
  `TOR_EVIL_POSTDATE_DAYS` environment variable and is a no-op (stock behaviour)
  unless it is set to a positive integer. It only shifts a certificate's validity
  window into the future; it changes no other Tor behaviour and is not an exploit.
- **Do not run the patched binary as a published or exit relay.** Its only purpose
  is to present an attacker-chosen certificate date to a client you control, on
  localhost. Removing `PublishServerDescriptor 0` would advertise a relay that serves
  invalid certificates to real clients -- do not do that.
- The scripts are non-destructive: `repro.sh` creates and removes only a
  `reprowork/` subdirectory of the current directory, and kills only the two child
  Tor processes it started (by their own PIDs).

## Reproduction

See [`scripts/`](scripts/). The reproduction builds a patched Tor whose only change
is an environment-gated post-dating of every generated X.509 certificate's
`notBefore` (it reuses Tor's real certificate machinery; see
[`scripts/evil-relay-postdate.patch`](scripts/evil-relay-postdate.patch)) -- this
post-dates the CERTS-cell RSA identity certificate, which is the one Tor logs. It
runs the patched Tor as an evil bridge, dials it with a stock Tor client logging to
both an `info` and a `notice` sink, and shows the attacker date landing in the
`info` log (alongside Tor's own rejection of the cell), being dropped by the
`notice` sink, and being extracted by a faithful copy of the helper's parser. The
driver asserts the attacker line was actually produced before drawing any
conclusion, so an under-dated certificate or an unpatched binary fails loudly rather
than reporting a false success.

- [`scripts/repro.sh`](scripts/repro.sh) -- the full live end-to-end reproduction.
- [`scripts/anondate-log-sink-demo.sh`](scripts/anondate-log-sink-demo.sh) -- a
  standalone, no-build demonstration of the parser against a crafted log line
  ([`scripts/fake_tor_log`](scripts/fake_tor_log)).
- [`evidence/repro-output.txt`](evidence/repro-output.txt) -- captured output of a
  real run.

Full write-up: [`FINDINGS.md`](FINDINGS.md).

## Status

The `anondate` consumer has been changed to stop parsing the Tor log for a
certificate lifetime: the `--tor-cert-lifetime-valid` / `--tor-cert-valid-after`
parsing and the consensus cross-check that depended on it were removed, leaving the
consensus middle-range + build-date floor + sdwdate as the only time sources.
Regression canaries lock the behavior (the helper must never emit a Tor-log cert
date). The change is in the project's Kicksecure `helper-scripts` (the `anondate` /
`anondate-get` scripts) and its `dist-ai` test suite.

## Scope and honesty note

Every claim above is labeled tested (live reproduction) or source-derived. The
log-injection mechanism is tested. The authority-`WARN` reachability path and the
`ProtocolWarnings 1` route are derived from Tor source, not live-reproduced. The
relay/bridge path is latent under the shipped configuration. Nothing here is a Tor
vulnerability: Tor rejects the forged certificate as not-yet-valid; the finding is
about a downstream consumer trusting the log.

## Licensing

The Tor source fragment in `scripts/evil-relay-postdate.patch` derives from Tor
(`src/lib/tls/x509.c`), which is licensed under the 3-clause BSD license; that
fragment remains under Tor's license. The research text and the helper scripts in
this repository are published by the Kicksecure / Whonix project.
