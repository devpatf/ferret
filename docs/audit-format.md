# Ferret audit format

Version: **ferret-audit/v1** (events, seals, checkpoints), **ferret-audit-bundle/v1** (export),
**ferret-recording/v1** (recordings). This document is normative: it is meant to let third parties
write their own verifiers. The reference implementation is `internal/audit` and `internal/recording`;
`ferret audit verify` is the reference verifier. Rationale and threat model: spec §8 and §9.

Conventions: `‖` is byte concatenation. "hex" is lowercase hexadecimal. "base64" is standard base64
with padding (RFC 4648 §4). Strings are UTF-8. Hashes are SHA-256. JCS is the JSON Canonicalization
Scheme (RFC 8785). Times in JSON are RFC 3339 in UTC (`Z`).

## 1. Layers

| Layer | Protects against | Needs |
|---|---|---|
| Hash chain (§2, §3) | modifying, deleting, reordering or inserting events without recomputing the chain | nothing |
| Forward-secure seals (§4) | recomputing the chain before the time T at which the attacker got root | verification key `K_0` (offline) |
| Signed checkpoints (§5) | recomputing the chain without the signing key; anchoring after retention | public signing keys |
| RFC 3161 timestamps (§5.4) | backdating: proves a chain state existed at a time not controlled by the bastion | TSA certificate |
| External copies (§6) | truncating the tail, rolling back to a backup | read access to the sink (WORM bucket) |

## 2. Events

An event is a JSON object:

| Field | Type | Notes |
|---|---|---|
| `seq` | integer | 1, 2, 3, … gap-free and strictly increasing |
| `id` | string | UUIDv7 |
| `ts` | string | RFC 3339 UTC with up to microsecond precision; assigned by the writer, non-decreasing |
| `type` | string | e.g. `session.started`, see `internal/audit/event.go` |
| `severity` | string | `info`, `notice`, `warning`, `high`, `critical` |
| `actor` | object | `{kind, id?, name?, ip?, auth?, acr?}`; `kind` ∈ `user`, `system`, `anonymous`, `ticket`, `token` |
| `subject` | object, optional | `{kind, id?, name?, login?}` |
| `session` | string, optional | session id |
| `outcome` | string, optional | `success`, `failure`, `denied`, `pending` |
| `data` | object, optional | type specific; never contains secrets. If the emitter supplied its own time it is kept as `data.occurred_at` |
| `epoch` | integer | seal epoch (§4) |
| `prev` | string | hex hash of the previous event; for `seq` 1: 64 × `0` |
| `hash` | string | hex, §2.1 |
| `seal` | string | hex, §4.3 |

Optional fields are omitted when empty (absent and empty are equivalent for verification because the
canonical form is computed from the stored JSON as is).

### 2.1 Hash

```
C    = JCS(event without the members "hash" and "seal")
hash = SHA-256( "ferret/audit/v1" ‖ raw32(prev) ‖ C )
```

`raw32(prev)` is the 32-byte value of the hex string `prev`. The prefix is the 15 ASCII bytes
`ferret/audit/v1` (no terminator; the following field has a fixed length). Numbers are canonicalised as
JCS prescribes (IEEE 754 doubles), so emitters must not rely on integers above 2^53 in `data`.

The stored form of an event (in `audit.db`, bundles and sinks) is `JCS(event)` including `hash` and
`seal`. A verifier MUST parse the stored JSON, remove `hash` and `seal`, and re-canonicalise; it must not
re-serialise from a typed structure.

### 2.2 Chain rules

1. `seq` of the first event of a verified range is 1, or the range is anchored by a valid checkpoint
   at `seq - 1` (§5) **and** the retained chain contains the `audit.retention.pruned` event that removed
   the prefix (§9). Only a range export (a bundle with `from`/`to`, §7) may start at a checkpoint without
   such a record.
2. Each following event has `seq = previous seq + 1` and `prev = previous hash`.
3. `epoch` never decreases.
4. `ts` is assigned by the writer and never decreases (finding `ts_regression`).

## 3. Event types written by the audit layer

| Type | `data` |
|---|---|
| `seal.rotated` | `reason` (`setup`, `epoch`, `catch-up`), `from_epoch`, `to_epoch`, `steps`; at setup (`from_epoch` 0, `to_epoch` 1) also `fingerprint`, `start` (RFC 3339), `epoch_seconds` |
| `key.rotated` | `reason` (`setup`, `rotation`, `registered`, `replaced`), `key_id`, `public`, `prev_key_id`, `statement`, `endorsement` (§5.1) |
| `audit.checkpoint` | `seq`, `hash`, `ts`, `epoch`, `key_id`, `signature`, `reason` (`interval`, `events`, `segment`, `shutdown`, `manual`, `key-rotation`); `subject = {kind:"checkpoint", id:"<seq>"}` |
| `audit.verify.result` | `ok`, `full`, `from`, `to`, `checked`, `took_ms`, `error?`, `broken_at?` |
| `audit.sink.lag` | `lagging`, `lag_events`, `lag_seconds`, `required`, `threshold_seconds`, `last_error?`; `subject = {kind:"sink", id, name}` |
| `audit.retention.pruned` | `from_seq`, `to_seq`, `last_hash`, `checkpoint_seq`, `first_day`, `last_day`, `retention_days` |
| `audit.exported` | `first_seq`, `last_seq`, `from?`, `to?`, `include_recordings` |
| `recording.checkpoint`, `recording.sealed` | §10.4 |

The first two events of a new log are `seal.rotated` (setup) and `key.rotated` (setup).

## 4. Forward-secure seals

### 4.1 Keys and epochs

- At setup Ferret draws `K_0` (32 random bytes) and shows the **verification key** once:
  `fsk1:<hex K_0>:<start>:<epoch_seconds>`, where `start` is the Unix time (seconds) at which epoch 0
  begins and `epoch_seconds` the epoch length (default 900). Ferret does not keep `K_0` and never writes
  it to disk: `start` is set one epoch **before** the setup time, so the log begins in epoch 1 and the
  first `seal.key` already holds `K_1` (epoch 0 contains no events). A backup of `seal.key` taken at any
  time therefore never contains `K_0`.
- `K_{e+1} = HKDF-SHA-256(IKM = K_e, salt = empty, info = "ferret/seal/evolve", L = 32)` (RFC 5869).
- `epochAt(t) = floor((t − start) / epoch_seconds)` (0 before `start`).
- The writer evolves the key to `epochAt(now)` before writing (after downtime: as many steps as needed)
  and records `seal.rotated`. The old key is overwritten (§4.4); only the current key exists.
- Fingerprint (public, stored in `audit.db`): `hex(SHA-256("ferret/seal/fingerprint/v1" ‖ K_0)[0:16])`.

### 4.2 What the epoch proves

Someone who steals `K_e` can compute seals for epochs ≥ e only. A verifier with `K_0` therefore checks,
for each event: the seal (§4.3) **and** `epoch ≤ epochAt(ts)` (an event whose timestamp lies in an
earlier epoch than its seal was sealed with a later key: finding `epoch_ahead`). Together with
non-decreasing `ts` and `epoch` this means a history rewrite by someone who stole `K_e` at time T must move
all rewritten events to timestamps ≥ T, which contradicts TSA timestamps (§5.4) and external copies.

`epochAt` depends on `start` and `epoch_seconds`. A verifier therefore takes them **only from the
verification key** (`fsk1:` carries both; a bare `K_0` is not accepted) and reports any difference to the
schedule recorded in the input (`meta`/bundle `seal`, and the `seal.rotated` setup event) as
`seal_key_mismatch`: whoever stole `K_e` could otherwise shift the schedule in the unprotected metadata so
that resealed events appear to belong to later epochs.

### 4.3 Seal

```
seal = HMAC-SHA-256( K_epoch, "ferret/seal/v1" ‖ raw32(hash) )
```

### 4.4 `seal.key`

`<data_dir>/seal.key`, mode 0600, JSON:
`{"format":"ferret-seal-key/v1","epoch":E,"key":"<hex K_E>","start":S,"epoch_seconds":L,"fingerprint":"…"}`. `E ≥ 1`: the
file never holds `K_0`.
It is replaced atomically (write temp file, fsync, rename, fsync directory). It is intentionally not
encrypted with the master key: it only has forward value. Note that file systems may keep old blocks;
use an encrypted volume if that matters.

## 5. Signing keys and checkpoints

### 5.1 Audit signing keys

Ed25519. The private key is stored encrypted in `ferret.db` setting `audit.signing_key` (purpose
`audit:signing`); public keys are recorded in `audit.db` and announced with `key.rotated`.

- Key id: `hex(SHA-256("ferret/audit/signing-key-id/v1" ‖ public key)[0:8])`.
- Rotation statement (the signed bytes, stored verbatim as `statement`):
  `JCS({"type":"ferret/key-rotation/v1","key_id":…,"public":"<base64>","prev_key_id":"<id or empty>","ts":"<RFC 3339>"})`.
- `endorsement = base64(Ed25519-Sign(previous private key, statement))`; empty for the first key. A key
  introduced without endorsement after the first one (`reason: replaced`, e.g. the state DB was lost) is
  reported as a warning.
- Trust: either the verifier pins keys (`--trust-key`), and keys endorsed (transitively) by a pinned key
  are trusted, or all keys found in the input are trusted on first use (reported as a note).

### 5.2 Checkpoint payload

```
payload   = JCS({"type":"ferret/checkpoint/v1","seq":N,"hash":"<hash of event N>","ts":"<RFC 3339>",
                 "epoch":<epoch of event N>,"key_id":"<signing key id>"})
signature = base64(Ed25519-Sign(signing key, payload))
```

The `type` member separates checkpoint signatures from rotation statements. The checkpoint is announced
by the event `seq = N + 1` of type `audit.checkpoint` whose data repeats the payload fields and the
signature. Checkpoints are never deleted.

### 5.3 When checkpoints are written

Every 5 minutes or 1000 events (whichever comes first, only if there is something new), before the
first event of a new UTC day (sealing the previous day's segment, §9), around signing key rotations, on
demand and on shutdown.

### 5.4 RFC 3161 timestamps

If setting `audit.tsa_url` is set, Ferret requests a TimeStampToken for every checkpoint: SHA-256 message
imprint over the exact `payload` bytes, `certReq = true`, random 64-bit nonce. The DER token is stored
base64 (`tsa_token`). A verifier checks the CMS signature, that the imprint equals `SHA-256(payload)`,
optionally the TSA certificate chain (extended key usage timeStamping) against its own roots, and then:
checkpoint `ts` ≤ TSA time + 5 min, `ts` of event N ≤ TSA time + 5 min and `epoch` of event N ≤
`epochAt(TSA time + 5 min)` (findings `tsa_invalid`, `tsa_anchor`).

The request runs in the background (`tsa_state = pending`, timeout 15 s, then `done` or `failed`). A
checkpoint left `pending` by a stop during the request is requested again at the next start (or marked
`failed` if no TSA is configured any more). Sinks that wait for the token (S3) wait only while a request
is actually running; the reason is shown as the sink's `last_error`.

## 6. External sinks

Delivery is at-least-once and in order per sink (outbox with a cursor per sink, retry with exponential
backoff); receivers deduplicate by `seq`. Every minute each sink also receives a heartbeat (not part of
the chain): `{"type":"audit.heartbeat","ts":"…","head":{"seq":N,"hash":"…","ts":"…"}}`. An external
system should alarm when heartbeats stop. A sink whose oldest undelivered event is older than 5 minutes
is unhealthy; for `required` sinks this closes the `require_audit_delivery` gate and emits
`audit.sink.lag` (and again when it recovers). Retention never removes events a sink has not received.

Sink configuration is the setting `audit.sinks` (array of `{id, kind, name, required, enabled, options}`).
Secret options are passed in plain text once and stored encrypted as `<field>_enc` (base64,
`secrets.Box` purpose `audit:sink:<id>:<field>`).

### 6.1 `syslog` – RFC 5424 over TLS (RFC 5425)

Options: `address` (host:port), `ca_pem` or `ca_file`, `server_name`, `client_cert_pem`,
`client_key_pem` (secret), `hostname` (default: OS host name), `app_name` (default `ferret`), `facility`
(default 13, log audit), `sd_id` (default `ferret@32473`). TLS ≥ 1.2, octet-counting framing
(`<length> SP <message>`). Message:

```
<PRI>1 <ts with µs> <hostname> <app> - <type> [<sd_id> seq="<seq>" hash="<hash>"] BOM <event JSON>
```

PRI = facility × 8 + severity (critical 2, high 3, warning 4, notice 5, info 6). Heartbeats use MSGID
`audit.heartbeat`.

### 6.2 `webhook`

Options: `url` (https; `allow_http: true` only for tests), `secret` (secret, ≥ 16 chars), `ca_pem`.
`POST` with `Content-Type: application/json` and body `{"sink":"<id>","events":[<event>,…]}` (at most 500
events) or `{"sink":"<id>","heartbeat":{…}}`. Headers:

```
X-Ferret-Timestamp: <unix seconds>
X-Ferret-Signature: v1=<hex HMAC-SHA-256(secret, "ferret-webhook-v1" ‖ "\n" ‖ timestamp ‖ "\n" ‖ body)>
```

Receivers must compare in constant time and reject old timestamps. Any 2xx status acknowledges the batch.

### 6.3 `file`

Option `path` (absolute), `heartbeat` (default true). Appends one stored event JSON per line and fsyncs
after every batch.

### 6.4 `s3` – S3-compatible storage with Object Lock

Works with any S3-compatible store that implements versioning and Object Lock (AWS, MinIO, RustFS,
Ceph RGW, B2). Only standard calls are used (GetObjectLockConfiguration, GetBucketVersioning, PutObject
with retention and `If-None-Match: *`, ListObjectVersions, GetObject with `versionId`), path-style
addressing. The required bucket setup and credentials are described in `docs/worm-s3.md`. Options: `endpoint` (host:port or URL), `region` (default
`us-east-1`), `bucket`, `prefix`, `access_key`, `secret_key` (secret), `insecure` (plain http), `mode`
(`COMPLIANCE` default, or `GOVERNANCE`), `retention_days` (default 365), `segment_seconds` (default 60),
`heartbeat` (default false). When the sink is configured Ferret checks that Object Lock is `Enabled` on
the bucket and shows the bucket's default retention. Every object is written with
`x-amz-object-lock-mode` and `retain-until = now + retention_days`.

Objects (`P` = prefix with a trailing `/`):

| Object | Content |
|---|---|
| `P events/YYYY/MM/DD/HHMM/<first seq, 20 digits>-<last seq, 20 digits>.jsonl` | stored events of one segment window, one per line |
| `P checkpoints/<seq, 20 digits>.json` | `{"format":"ferret-checkpoint-object/v1","checkpoint":<checkpoint record §7.2>,"public":"<base64 key>"}` (written after its TSA request has finished, so it carries the token if there is one) |
| `P keys/<key_id>.json` | key record (§7.2) |
| `P heartbeat.json` | latest heartbeat (only with `heartbeat: true`, no retention) |

Every object except `heartbeat.json` is written **once**: before the PUT the sink reads the key; an
identical object (redelivery) is a no-op, a different one is never overwritten (the delivery fails with
an error). The PUT carries `If-None-Match: *`; a store that answers it with `501 NotImplemented` is
written without it (the sink detail `conditional_put` shows `false`). A segment object always holds the
events `first … last` of its name; a redelivery after a crash may produce overlapping segments with other
names, which must hold identical events.

`ferret audit verify --against s3://bucket/prefix`:

1. Checks that bucket versioning and Object Lock are enabled (`external_unprotected`; a GOVERNANCE default
   retention is a warning). If the read credentials may not query this, a note says so.
2. Lists **all object versions** under the prefix. Object Lock protects versions, not keys: a PUT to an
   existing key adds a new current version, a DELETE without version id adds a delete marker. Per key the
   **oldest** version is used. A key with a delete marker, or with further versions whose content (ETag,
   size) differs from the oldest one, is an `external_mismatch` error that names the key; further
   identical versions are a warning (redelivery by a store without conditional writes). Objects without
   version id mean the bucket is not versioned (`external_unprotected`).
3. Reads the checkpoints (all, or the newest N with `--against-latest N`) and verifies them like local
   checkpoints (§8 step 2; the key must be known locally and trusted). A different hash at the same seq
   means history was rewritten (`external_mismatch`).
4. Downloads the segments that overlap the verified range (with `--against-latest N`: from the oldest
   selected checkpoint on) and compares **every stored event byte for byte** with the local event of the
   same seq (`external_mismatch`). A segment whose content does not match its name, or two segments with
   different events for the same seq, are `external_mismatch` errors of the copy.
5. A WORM checkpoint or segment beyond the local chain end means the tail was truncated (`truncated`).

## 7. Export bundle (`ferret-audit-bundle/v1`)

An uncompressed POSIX tar with these regular files, in this order:

| Entry | Content |
|---|---|
| `manifest.json` | `{format, created, from?, to?, first_seq, last_seq, events, checkpoints, head:{seq,hash,ts}, seal:{fingerprint,start,epoch_seconds}, include_recordings, recordings:[ids], recordings_missing?:[ids]}`; `head` is the chain head at export time; `recordings_missing` lists the recordings of the range that did not exist on the bastion at export time (pruned or deleted). A verifier reports every recording with a `recording.sealed` event in the range that is neither in the bundle nor in `recordings_missing` as removed from the bundle (failure), and lists the missing ones |
| `keys.json` | array of key records |
| `checkpoints.jsonl` | checkpoint records with `seq ≤ last_seq`, ascending |
| `events.jsonl` | stored events `first_seq … last_seq`, ascending |
| `recordings/<id>/manifest.json` | for every recording with a `recording.checkpoint`/`recording.sealed` event in the range that exists on the bastion |
| `recordings/<id>/*.zst` | the chunks, only with `--include-recordings` |

The requested time range is widened so the bundle verifies on its own: `first_seq` starts right after a
checkpoint (or at the oldest retained event) and `last_seq` ends at the next checkpoint if one exists.

### 7.1 Key record

`{"key_id","public","created_at","prev_key_id","endorsement","statement","event_seq"}` (`event_seq` = seq of
the `key.rotated` event).

### 7.2 Checkpoint record

`{"seq","hash","ts","epoch","key_id","payload","signature","event_seq","tsa_state","tsa_url?","tsa_time?","tsa_token?"}`.
`payload` and `signature` are as in §5.2 (verify the signature over `payload` and check that
`seq/hash/epoch/key_id` equal the payload's). `tsa_state` is `none`, `pending`, `done` or `failed`.

## 8. Verification

Inputs: an `audit.db` or a bundle, optionally the verification key (`fsk1:…`), pinned keys, TSA roots and external checkpoints.

1. Keys (§5.1): key id matches the public key, statement matches the record, endorsement valid.
2. Checkpoints: payload well-formed and consistent, signature valid with a trusted known key, TSA token
   (§5.4).
3. Events in seq order: §2.1 hash, §2.2 rules, seal and `epoch ≤ epochAt(ts)` if `K_0` is given;
   if a checkpoint exists at this seq its hash and epoch must equal the event's; every
   `audit.checkpoint` event must match an existing checkpoint record.
4. Start: `seq` 1 with genesis `prev`, or a valid checkpoint at `first seq − 1` whose hash equals the
   first event's `prev`. Unless the input is a range export, a later event `audit.retention.pruned` must
   then exist with `to_seq = checkpoint_seq = first seq − 1`, `last_hash` = the checkpoint's hash, a
   `last_day` that is before the UTC day of (`ts` of the pruned event − `retention_days` days) and a
   checkpoint signed no later than the pruned event (finding `retention_unrecorded`; `--min-retention-days`
   additionally rejects shorter retention). External checkpoints or segments below the first event are
   then expected; without a valid retention record they mean the prefix was deleted
   (`external_mismatch`). A row in `retention_unlock` outside the retention transaction is reported as
   `retention_unrecorded` as well.
5. End: a checkpoint beyond the last event, or an external copy beyond it, means truncation. Without
   external copies a truncated tail is undetectable; say so. A bundle is a snapshot: external data is
   compared within the bundle's range only. For a bundle with `to`, data beyond its end is expected (a
   note); for a bundle without `to`, only external checkpoints signed – or segment events with a `ts` –
   no later than the bundle's `created` time prove truncation, later data is a note. To detect truncation
   of the live chain, verify `audit.db`.
6. External checkpoints (§6.4) are used only if they are signed by a known, **trusted** key; unsigned
   ones or ones signed by an untrusted key are errors and are not compared. With trust on first use the
   report says that the keys came from the input.

Finding codes (`ferret audit verify --json`): `seq_gap`, `seq_order`, `seq_mismatch` (row position ≠ `seq`),
`hash_mismatch`, `prev_mismatch`, `malformed`, `seal_invalid`, `seal_key_mismatch`, `epoch_regression`,
`epoch_ahead`, `ts_regression`, `start_unanchored`, `retention_unrecorded`, `checkpoint_signature`, `checkpoint_mismatch`, `checkpoint_missing`,
`checkpoint_orphan`, `checkpoint_beyond_head`, `key_invalid`, `key_unendorsed`, `key_untrusted`,
`key_unknown`, `tsa_invalid`, `tsa_anchor`, `truncated`, `external_mismatch`, `external_unprotected`, `uncovered_tail` (warning:
newest events not yet covered by a checkpoint). Each finding has `severity` (`error`/`warning`), `seq` and a
message. The result is OK if there is no error.

The server verifies incrementally every hour and fully every day (hashes, links, checkpoints, keys – it
cannot verify seals because it only has the current epoch key) and records `audit.verify.result`.

## 9. `audit.db` and retention

SQLite, owned by `internal/audit` (own migrations). Tables: `meta` (`seal_fingerprint`, `seal_start`,
`epoch_seconds`, verification state), `events` (`seq` primary key, the stored JSON in `body`, derived
query columns, `day` = UTC date of `ts`), `checkpoints`, `signing_keys`, `sink_cursors`. Triggers reject
`UPDATE`/`DELETE` on events, checkpoints and keys; deleting events is only possible inside the retention
transaction (marker row in `retention_unlock`). This protects against bugs, not against root.

Retention (`retention.audit_days`, default 365) removes whole UTC days only, from the oldest on, and only
days whose last event is covered by a checkpoint at exactly that seq (written at every day boundary) and
that all enabled sinks have received. It first records `audit.retention.pruned` (in the same chain, after
the pruned range, so it is retained). Afterwards verification starts at that checkpoint and requires that
record (§8 step 4): deleting a prefix without it – for example with the `retention_unlock` marker, which
anyone with write access to `audit.db` can insert – is detected. Checkpoints are kept forever.

## 10. Recordings (`ferret-recording/v1`)

### 10.1 Layout

`<data_dir>/recordings/YYYY/MM/<recording-id>/` (YYYY/MM = UTC start time; id = `rec_<32 hex>`), containing:

- `cast-NNNNNN.zst`: asciicast v2 track, one zstd frame per chunk, NNNNNN = 1-based index, 6 digits.
- `events-NNNNNN.zst`: Ferret event track (events.jsonl), chunked the same way.
- `manifest.json`: rewritten atomically (temp file, fsync, rename, fsync dir) after every completed chunk,
  every checkpoint and on seal.
- `*.part`: the chunk currently being written (or one left by a crash). It is not part of the chain and
  verifiers ignore it.
- `<data_dir>/recordings/index.db`: SQLite FTS5 search index over ANSI-stripped output (derived data,
  never part of the proof).

A chunk is completed at 256 KiB of uncompressed data, after 30 s, at every checkpoint and on close. It
counts only after fsync and rename.

### 10.2 Track content

- **cast** (absent in mode `metadata`): line 1 is the asciicast v2 header
  `{"version":2,"width":C,"height":R,"timestamp":<unix>,"env":{"TERM":…},"title":"login@target"}`. Then
  records `[t,"o",data]` (output), `[t,"i",data]` (input, only if `capture_input`) and
  `[t,"r","COLSxROWS"]`. `t` = seconds since start, 6 decimals, non-decreasing.
- **events**: one JSON object per line, `{"t":<seconds>,"kind":"<e.g. sftp.op>","data":{…}}`.
- Decompressing a track's chunks in index order and concatenating them yields the track file.

### 10.3 Hash chains (one per track)

```
h_0 = SHA-256("ferret/recording/v1/" ‖ track ‖ 0x00 ‖ recording_id)      track = "cast" | "events"
h_i = SHA-256(raw32(h_{i-1}) ‖ U_i)                                       U_i = uncompressed chunk i
```

The track head is `h_n`; with no chunks it equals `h_0`. All hashes are hex.

`manifest.json`: `format` ("ferret-recording/v1"), `id`, `session_id`, `user`, `target`, `login`, `mode`
("full"|"metadata"), `capture_input`, `cols`, `rows`, `term`, `started`, `ended`, `duration` (seconds),
`cast` and `events` (track objects), `checkpoints`, `sealed`, `sealed_seq`, `sealed_at`, `incomplete`
(true if a write error occurred).

- Track object: `{genesis: h_0, head: h_n, bytes: Σ size, chunks: [...]}`.
- Chunk entry: `{index, file, size (uncompressed), stored_size, sha256 (SHA-256 of U_i), head (h_i), t_start, t_end}`.
- Checkpoint entry: `{seq, at, head, events_head, chunks, event_chunks}` (audit seq of each `recording.checkpoint`).

The manifest itself is not authenticated; its heads are anchored by audit events.

### 10.4 Audit events

`recording.checkpoint` (every 5 min if a head changed) and `recording.sealed` (on close):
`actor.kind = system`, `subject = {kind:"recording", id, name:<target>, login}`, `session`, and `data`
keys `recording`, `dir` (relative, e.g. `2026/11/rec_…`), `mode`, `head` (cast head), `chunks`, `bytes`
(cast), `events_head`, `event_chunks`, `event_bytes`, `duration`. `recording.sealed` additionally carries
`data.ended` and, after a write error, `data.incomplete = true` with `outcome = failure`.

### 10.5 Verification

1. Check `format` and the genesis of both tracks.
2. Per track, walk the chunks with contiguous indices 1..n; check file name, decompressed size, `sha256`
   and `head`; then `head` and `bytes` of the track.
3. Every `*.zst` file must be listed in the manifest.
4. Find the `recording.sealed` event of the recording (`subject.id` = recording id, `session` = the
   manifest's `session_id`) in the **verified audit chain** – not via the manifest's `sealed_seq`, which
   is not authenticated – and compare `head`, `events_head`, `chunks`, `event_chunks`, `bytes` and
   `event_bytes` with the recomputed tracks. More than one `recording.sealed` event, or a manifest
   `sealed_seq` that differs from the event's seq, is an error. Only a match is a verified recording.
5. Without a `recording.sealed` event the recording is **not verified**: if the latest
   `recording.checkpoint` matches the first `chunks`/`event_chunks` chunks (their `head` values), those are
   anchored and the rest is unprotected (`partial`, e.g. a running or crashed session); without any
   matching event it is `unverified`. Anyone with write access to the recordings can recompute a
   consistent manifest, so steps 1–3 alone prove nothing.
