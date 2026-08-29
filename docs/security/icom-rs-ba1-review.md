# Security review — Icom RS-BA1 / CI-V backend (IC-705, IC-7300)

**Date:** 2026-08-29
**Commit reviewed:** `288f5d0`
**Scope:** `src/core/backends/icom/**` (≈16.8 kLOC), `src/core/IcomTciUnkeySettle.h`,
the Icom seams in `src/models/RadioModel.cpp`, `src/gui/ConnectionPanel.cpp` and
`src/core/AutomationServer.cpp`, and `tools/icom_civ_sweep.py`.
Flex/VITA-49 was deliberately **out of scope** for this pass.

---

## 1. Threat model

RS-BA1 is the relevant surface because it is the only part of this backend that
consumes bytes from a network. It gives an attacker a lot for free, and the
code is honest about most of it:

* **No transport authentication, no integrity, no encryption.** Three UDP
  streams (control/CI-V/audio, default 50001–50003). Nothing is signed. The
  only per-session material on the wire is a pair of 32-bit session IDs.
* **Credentials are obfuscated, not encrypted.** `encodePasscode()`
  (`IcomProtocol.cpp:346`) is a fixed 95-entry monoalphabetic substitution.
  Anyone with a LAN capture has the operator's radio password. This is Icom's
  design and cannot be fixed client-side; the code says so in three places.
* Consequently the realistic adversary is **on-path or same-LAN**, and UDP
  source spoofing is cheap for them. `connectToHost()` (`IcomStream.cpp:94`)
  filters by source address/port only, so a spoofed source defeats it.
* An **off-path** attacker must guess the OS-chosen ephemeral local port —
  16 bits — because nothing else in an inbound datagram is checked (see
  ICOM-03).
* Secondary adversary: a **hostile or compromised RS-BA1 endpoint** the
  operator connects to deliberately (an RS-BA1 server fronting a radio, or a
  device impersonating one).

Everything below is judged against that model. The parsing code is in good
shape; the problems are all in the *transport* layer's resource discipline and
in its failure to use the session identity the protocol already gives it.

---

## 2. Findings

### ICOM-01 — Memory amplification on the audio stream (High)

`IcomStream.cpp:477`, `IcomStream.cpp:544` → `IcomSession.cpp:117` →
`IcomAudio.cpp:197`

Two related unbounded paths, reachable from a single datagram:

**a. Loss concealment allocates proportionally to a peer-chosen gap.**
`queueForReorder()` accepts any sequence up to 32 768 ahead of the last
delivered one (`compareSeq` treats a larger jump as a wrap and drops it). One
accepted packet at `lastDelivered + 32000` leaves a gap the retransmitter
cannot fill; `kGiveUpMs` (200 ms) later `onReorderTick()` emits
`packetsLost(31999)`. `IcomSession` forwards that straight into
`RxAssembler::concealLoss()`, which allocates:

```
31999 packets × (48000 / 100) samples × 4 bytes ≈ 61 MB
```

That vector is then run through `m_rxResampler->processMonoToStereo()` in
`IcomCivBackend::onAudio()` and emitted as a comparably sized `QByteArray` to
**two** consumers (`audioFrameReady`, `sliceAudioFrameReady`). A single 25-byte
spoofed audio datagram therefore costs well over 100 MB of transient
allocation plus a full resampler pass, and it can be repeated every 200 ms.

**b. The reorder buffer itself has no cap.** `m_reorder` is a `QMap` with no
size limit — unlike `m_replay`, which is correctly bounded by `kReplayDepth`.
A sustained flood of distinct forward sequences holds up to 32 768 datagrams
between give-up ticks; with fragmented 64 KB UDP datagrams that is >2 GB.

**Recommendation.** Clamp the concealment length to something physically
meaningful (e.g. one second of audio) before allocating, and treat anything
larger as a stream reset rather than a hole to fill. Cap `m_reorder` at a few
hundred entries, evicting by insertion order the way `retain()` already does —
and note that `retain()`'s own comment explains exactly this wrap hazard, so
the fix has a model to follow in the same file.

---

### ICOM-02 — Retransmit-request amplification and reflection (Medium)

`IcomStream.cpp:445–462`, `IcomProtocol.cpp:316`

`parseRetransmitRequest()` walks every 4-byte pair from offset 0x10 to the end
of the datagram, deliberately trusting the datagram length over the header's
length field. A maximum-size inbound UDP datagram yields
`(65507 − 16) / 4 ≈ 16 372` ranges, and `handleRetransmitRequest()` serves up
to 11 packets per range:

```
16 372 ranges × 11 = ~180 000 outbound datagrams (~2.9 MB) per 64 KB inbound
```

≈45× byte amplification and 180 000 write syscalls from one packet. Because
the socket is connected, every one of those goes to the **configured radio
address** — so an attacker who spoofs the radio's source turns AetherSDR into
a reflector pointed at the operator's own radio, while pinning a CPU locally.

The loop bound is also off by one: `i <= kMaxRetransmitRun` serves 11 packets
where `kMaxRetransmitRun` is 10 and the constant's own comment says "at most
this many".

**Recommendation.** Bound the *total* packets served per inbound request (not
per range) at `kMaxRetransmitRun`, and cap the number of ranges decoded — the
24-byte wire form holds two, and `buildRetransmitRanges()` already refuses to
write more. Change `<=` to `<`.

---

### ICOM-03 — Transport ignores the session IDs the protocol provides (Medium)

`IcomStream.cpp:355–441`; `IcomProtocol.cpp:203`, `:214`

`handleDatagram()` calls `parseHeader()` and then never uses `h.sentId` or
`h.rcvdId`. `m_localSid` is only ever written into outbound packets; it is
never compared against what comes back. `parseIAmHere()` and `isIAmReady()`
likewise check only length and packet type.

Concretely, an attacker who can spoof the radio's source address (or guess the
16-bit ephemeral local port from off-path) can:

* send a 16-byte type-0x0004 datagram before the real radio answers, fixing
  `m_remoteSid` to an arbitrary value — the handshake then completes against a
  session the radio has never heard of, and the real one can never converge;
* send a 16-byte type-0x0005 at any time after the handshake to tear the
  session down (`IcomStream.cpp:427` — straight to `emit failed()`);
* inject type-0x0000 payloads into the CI-V reassembler and the audio decoder,
  and poison the reorder buffer's sequence tracking (which is also the trigger
  for ICOM-01).

This is specifically a **transport-layer** gap. `IcomSession` does the right
thing one layer up: `isCurrentControlPacket()` (`IcomSession.cpp:249`) checks
both IDs and is applied to auth replies, status packets and stream grants,
with the reasoning documented. That check simply never reached `IcomStream`.

The session IDs are 32 bits each and are on the wire in every packet. Using
them raises the bar for an off-path attacker from "guess a 16-bit port" to
"guess a port plus 32 bits", and makes the spoofing window for an on-path
attacker much narrower.

**Recommendation.** In `handleDatagram()`, once `m_gotRemoteSid` is set,
discard any datagram whose `rcvdId != m_localSid` or `sentId != m_remoteSid`.
Require `rcvdId == m_localSid` in `parseIAmHere()`/`isIAmReady()` (pass the
expected value in). Count rejects into `Counters` so the condition is visible
in `transportDiagnostics()` rather than silent.

---

### ICOM-04 — Model profile is chosen from a radio-supplied string (Low)

`IcomModels.h:217`, `IcomProtocol.cpp:444`, `IcomCivBackend.cpp:1369`

`parseCapabilitiesName()` reads a 32-byte free-text field out of the 0xA8
capabilities packet, and `modelForName()` uses it to select the profile that
gates **transmit capability, scope availability, PA ceilings and band edges**.
That name arrives during the handshake — before the peer has proved anything.

A hostile endpoint naming itself `IC-7300` gets the IC-7300 transmit surface
published into the UI and the capability model. The practical impact is
limited: `unknownModel()` is deliberately conservative (no TX, no scope), the
0x19 00 CI-V address reply corrects the model afterwards, and the radio is the
final authority on what it will actually radiate. But this is a
trust-the-peer decision on a safety-relevant path, and it belongs in the
threat model rather than being implicit.

**Recommendation.** No code change required, but document the trust boundary
where `m_modelByName` is set, and consider treating the name as a *hint* that
cannot escalate beyond the CI-V-address-derived profile once one is known.

---

### ICOM-05 — `AETHER_ICOM_PASSWORD` environment variable (Low / informational)

`IcomCredentials.cpp:104`

The headless fallback is well reasoned — the comment correctly notes that a
bridge argument would be echoed into the app log ring, which is worse. Still
worth recording the residual exposure: environment variables are readable via
`/proc/<pid>/environ` by the same user, are inherited by every child process,
and land in core dumps and some crash reporters.

**Recommendation.** Keep it, document it in the operator-facing automation
docs, and if a stronger option is ever wanted, read the secret from a file
descriptor or a file path given by the variable rather than the value itself.

---

### ICOM-06 — `SECURITY.md` scope omits the Icom transport (Informational)

`SECURITY.md` names only FlexRadio VITA-49 parsing, SmartLink/Auth0 and the
TCI WebSocket. The Icom backend is now three UDP sockets, an unauthenticated
transport, a hand-rolled retransmission layer and a credential scheme that is
reversible by design — arguably the largest network attack surface in the
tree — and a reporter reading that scope section would not know it was in
bounds.

**Recommendation.** Add a bullet for the RS-BA1 UDP transport and CI-V frame
decoding, and state the "credentials are obfuscated, not encrypted; assume a
LAN capture yields the radio password" fact so it is not reported as a novel
vulnerability.

---

### ICOM-07 — No adversarial test coverage at the transport layer (Informational)

`tests/icom_protocol_test.cpp` and `tests/icom_civ_test.cpp` have genuinely
good *negative parsing* coverage — truncated frequency readbacks, oversized
readbacks, over-long passwords, length-field disagreement, reassembler
resync. None of it is adversarial about **sequencing or volume**: nothing
drives `IcomStream` with a far-forward sequence, an oversized retransmit set,
or a spoofed handshake packet, which is exactly where ICOM-01 through ICOM-03
live. `tests/IcomFakeRadio.h` is the natural seam.

**Recommendation.** Add a hostile-peer case to `icom_replay_test` /
`icom_session_test` covering: a single far-forward audio sequence (assert
bounded allocation), a maximal retransmit set (assert bounded sends), and a
spoofed `IAmHere`/`Disconnect` with mismatched session IDs (assert ignored).

---

## 3. Verified clean

Stated explicitly because these are the places a review would expect to find
problems and did not:

**Credential handling — strong.** The keychain is the only persistent store;
`IcomSettings` has no password field and `("Icom", "Password")` is registered
in `SettingsCredentialPolicy` as defence in depth. The session cache is
mutex-guarded across the keychain-callback/connect-path thread boundary.
An empty save *deletes* rather than storing a blank. The password never
reaches a log: `IcomSession.cpp:263` logs only `supplied`/`EMPTY`, the CI-V
trace ring records CI-V frames only (never control-stream logins), and
`IcomStream`'s hex dump at `:340` is RX-only.

**Bounds checking in every wire parser.** `isPing`/`parsePing`,
`isSerialData`/`serialPayload`, `isAudioData`/`audioPayload`,
`parseLoginReply`, `parseAuthReply`, `parseCapabilities`, `parseStatus` and
`parseStreamGrant` all gate on an exact length (via `startsWith()`) before any
fixed-offset read. `encodePasscode()`'s table index is provably in 0..94 for
every input. The two `memcpy`s in `IcomProtocol.cpp` (`:388`, `:480`) are
provably in-bounds. No `strcpy`/`sprintf`/`system`/`QProcess` anywhere in the
backend.

**CI-V decode.** `CivReassembler` is capped at `kMaxFrameBytes` *and* has a
timeout, so a truncated frame cannot swallow the stream. `decodeFreq()` rejects
non-BCD nibbles rather than clamping — the comment correctly identifies that
clamping a corrupt frequency is an out-of-band-emission bug, not a display bug.
Every `frame.data[n]` access in `IcomCivBackend.cpp` is guarded by an
`empty()`/`size()` check; I checked all of them.

**Memory-channel decode.** `decodeMemory()` requires an *exact* record length
before touching any dialect offset, so no offset in the `Layout` table can
run past the payload; `payload.last(16)` is safe for every dialect.

**Scope decode.** Every `subspan()` is behind the `firstDivisionHeader()`
length check, division indices are BCD-validated and strictly monotonic, and a
gap abandons assembly rather than splicing a shifted trace.

**Automation surface.** The bridge is a `QLocalServer` with
`UserAccessOption` — not a TCP port. `civ send` is TX-gated behind
`AETHER_AUTOMATION_ALLOW_TX` with the reasoning recorded at
`AutomationServer.cpp:7904`, builds the preamble/addresses/terminator itself
so a caller cannot forge a frame that looks like the radio's own reply, and
caps at `kMaxCommandFrameBytes`. `parseHexBytes()` is strict.
`tools/icom_civ_sweep.py` maintains an explicit `FORBIDDEN` list covering
power-off, PTT, ATU and CW/voice transmit.

**Scheduler.** `IcomCivScheduler`'s queue coalesces by semantic key, so
radio-driven re-asks cannot grow it without bound; the transaction and expiry
histories are both explicitly capped.

---

## 4. Suggested order of work

1. ICOM-01 — clamp `packetsLost`/`concealLoss` and cap `m_reorder`. Smallest
   diff, largest reduction in impact; the clamp alone kills the one-packet case.
2. ICOM-02 — bound total retransmits served per request; fix the `<=`.
3. ICOM-03 — session-ID validation in `handleDatagram()` and the two handshake
   predicates. Slightly larger because the handshake predicates need the
   expected ID threaded in, and it wants the tests from ICOM-07 alongside it.
4. ICOM-06 / ICOM-04 — documentation.
5. ICOM-07 — hostile-peer tests, ideally landed with items 1–3.
