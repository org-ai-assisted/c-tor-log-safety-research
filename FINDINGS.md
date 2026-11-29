# Findings: a Tor log line is an attacker-influenceable time source

Target: Tor 0.4.9.15 (installed binary + source). Subject: whether a clock-bootstrap
helper should parse the Tor log for a peer certificate lifetime, given the parsed
bytes are attacker-influenceable.

Throughout, each claim is labeled **TESTED** (live end-to-end reproduction) or
**SOURCE** (derived from reading Tor source, not live-reproduced).

## 1. Question and answer

Q: Can a malicious Tor relay or bridge -- not only an on-path MITM of a
directory-authority dial -- inject attacker-controlled bytes into the Tor log lines
a helper parses? And should the helper stop trusting the Tor log for certificate
lifetime entirely?

A:
- The parsed date is attacker-controlled bytes (the peer certificate `notBefore`,
  logged verbatim). Proven in source and in a live end-to-end reproduction.
- Relay/bridge dials log it at `INFO`. Under the shipped configuration
  (`Log notice file /run/tor/log`) that `INFO` line is dropped and never reaches the
  helper, so the relay/bridge path is **latent** -- reachable only if the operator
  sets a non-default `Log info`. (This corrects the original premise of the
  question.)
- The reachable production vector is the directory-authority on-path MITM (`WARN`,
  which lands in the shipped notice sink).
- Recommendation: stop parsing the Tor log for certificate lifetime entirely, and
  drop the consensus cross-check that depended on the same date. A security-focused
  clock bootstrap must not rest on bytes an on-path attacker chooses. The functional
  cost is narrow and has a documented manual fallback (section 7).

## 2. Attack model (confirmed)

- Tor itself is trusted and uncompromised; the attacker forges nothing Tor-signed.
- The attacker presents a self-made certificate with any `notBefore` it chooses. Tor
  correctly rejects the connection (identity pinning), but logs the peer certificate
  lifetime before rejecting. The helper then parses that log line and moves the
  clock toward the logged date.

## 3. Evidence

### 3a. The logged date = the peer certificate notBefore, verbatim (SOURCE)

- `src/lib/tls/x509_openssl.c`: the code prints `ASN1_TIME_print(X509_get_notBefore(
  cert))` into the message `(certificate lifetime runs from %s through %s. Your time
  is %s.)`. The attacker controls `notBefore` (any date up to year 9999).
- The lifetime check is only ever called on the CERTS-cell certificates (the
  `started_here` branch in `src/feature/nodelist/torcert.c`). The bare TLS handshake
  certificate's lifetime is not logged by any non-test path. So a plain TLS listener
  does not reproduce it; a Tor link-protocol v3 CERTS cell with a future-dated link
  certificate is required.

### 3b. Severity by dial type (SOURCE)

- `src/core/or/channeltls.c`: `severity = LOG_WARN` only if
  `started_here && router_digest_is_trusted_dir(identity)`; otherwise
  `LOG_PROTOCOL_WARN`.
- `src/app/config/config.c`: `LOG_PROTOCOL_WARN` resolves to `WARN` only when
  `ProtocolWarnings` is set, else `INFO` (default 0 => `INFO`).
- Matrix:

      client dial -> directory AUTHORITY : WARN  (visible under Log notice)
      client dial -> RELAY or BRIDGE     : INFO  (invisible under Log notice)
      incoming connection (we respond)   : INFO

### 3c. Live end-to-end reproduction (TESTED)

- Built Tor 0.4.9.15 from source with a single environment-gated change
  (`TOR_EVIL_POSTDATE_DAYS`) that post-dates every generated certificate's
  `notBefore` -- reusing Tor's real certificate machinery, only the date bumped. Ran
  it as an evil bridge; pointed a stock Tor 0.4.9.15 client at it via a `Bridge`
  line; the client logged to both a `notice` and an `info` sink.
- Verbatim client log (evil bridge, +365-day link certificate):

      [info] Certificate not yet valid. Either their clock is set wrong, or your clock is wrong.
      [info] (certificate lifetime runs from Nov 28 22:56:55 2027 GMT through Nov 27 22:56:55 2028 GMT. Your time is Nov 28 22:57:01 2026 UTC.)

  1. Severity is `[info]`, confirming `LOG_PROTOCOL_WARN = INFO` for a bridge dial.
  2. The same line is absent from the `notice` sink -- the shipped `/run/tor/log`
     level drops it.
  3. A faithful copy of the helper's parser (grep + sed) on the `info` log yields
     `Nov 28 22:56:55 2027 GMT`, i.e. a date ~1 year forward from the real
     `2026-11-28`. End-to-end: attacker date -> clock jump.
  4. The same parser on the `notice` log yields empty.

### 3d. The helper's parser (SOURCE)

- The helper's `tor_cert_lifetime_valid` greps for `Certificate not yet valid|already
  expired`, and `tor_cert_valid_after` seds `certificate lifetime runs from \(.*\)
  through`, `tail -n 1`. Neither filters on severity -- an `[info]` line is parsed
  exactly like a `[warn]` line. Its log source is `cat /run/tor/log` or the journal.

## 4. Reachability under the shipped configuration (the premise correction)

- The sink the helper reads is set by Whonix at `Log notice file /run/tor/log` -- the
  only `Log` sink in the shipped torrc. The helper's own comment notes the journal
  fallback does not include the certificate lifetime.
- Therefore the relay/bridge `INFO` line is not written to the helper's sink in
  production. The "hiding" (INFO) and the "non-reachability" are the same fact.
- Tested vs latent:

      AUTHORITY MITM (WARN)  : reachable under the shipped config (SOURCE-derived). The real vector.
      RELAY/BRIDGE  (INFO)   : LATENT. Reaches the helper only if the operator enables
                               a non-default `Log info` (a debugging choice).

## 5. The consensus cross-check -- revert it too

A cross-check that compared the parsed certificate date against the Tor consensus
was considered as a mitigation. It should be reverted along with the cert path:

- It consumes the same poisonable date, so a verdict of "the date is untrustworthy"
  governs it too.
- Under the authority-MITM future date it can false-reject an honest fresh consensus
  and then fall back to the certificate path, adopting the attacker's future date --
  turning a transient MITM into a sticky forward jump even when a good consensus was
  available. No security gain the forward-only + floor consensus path did not already
  have.
- It also carries an empty-stdout footgun independent of the attack: the parser exits
  0 with empty output on a no-match log, and a downstream `date --date=""` evaluates
  to "now", so with no certificate in the log the main path can fabricate "now".
  Dropping the Tor-log certificate source removes both the attack surface and this
  footgun in one cut.

## 6. Severity assessment (what keeping it costs)

- Reach: an on-path network position on an authority dial (no key compromise). The
  attacker already has consensus-withholding DoS at that position.
- Marginal harm beyond that pre-existing DoS: a sticky wrong clock. A far-future jump
  is itself a persistent DoS -- Tor then sees fresh consensuses as expired, cannot
  bootstrap, sdwdate cannot run, so the wrong clock persists after the attacker
  leaves (until a manual fix).

## 7. Functionality cost of the drop

The certificate path was the fallback when no consensus is cached. It was
load-bearing only when all of:

1. The clock is off by more than Tor's certificate slop (future slop 30 days, past
   slop 2 days). This precondition is a hardware/host fault, **independent of image
   age**: a VM seeds its guest RTC from the host clock at each boot, so an imported
   months-old image boots with host-derived, roughly-correct time -- the image stores
   no live clock. The grossly-wrong case is a wrong host clock (dead host CMOS /
   deliberately wrong) on a VM, or a dead CMOS battery resetting the RTC to a fixed
   past default on bare metal. AND
2. No cached consensus (truly cold / first boot / wiped Tor data dir). AND
3. The build-date minimum floor cannot rescue it: only a past-wrong clock is
   floor-rescuable (a forward-only policy never helped a future-wrong clock), and
   only when the build date reaches within Tor's slop of now. Image age enters only
   here, secondary to and gated behind the hardware-fault precondition.

What still covers the clock after the drop:

- Consensus middle range: every boot after the first successful bootstrap.
- Build-date minimum floor: recovers a past-wrong clock up to the build date.
- Manual time set / setup wizard: the documented grossly-wrong-clock recovery.

The residual gap shrinks to a genuinely broken hardware clock + first boot + no
cached consensus -- a hardware fault whose clock is wrong for everything on the
machine, which the user fixes by setting the clock. Manual time-set is the correct
fallback.

Re-anchoring off the log is not possible: the certificate lifetime exists only in
the Tor log; the only non-log date source is the consensus, which is already the
primary path.

## 8. Recommendation

Stop parsing the Tor log for certificate lifetime, and revert the consensus
cross-check. Rationale: the parsed date is attacker-chosen with only a network
position; the forward jump is a sticky DoS; the cross-check amplifies it and carries
the empty-to-now footgun; a forward-only + floor policy does not stop a forward jump
(the attack is forward). The functional cost is the narrow cold-boot
hardware-wrong-clock case with a documented manual fallback.
