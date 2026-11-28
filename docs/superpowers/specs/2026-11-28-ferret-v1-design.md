# Ferret v1: Design-Spec

Stand: 2026-11-28 · Status: **Entwurf für v1** · Vorbild: [warp-tech/warpgate](https://github.com/warp-tech/warpgate)

> Ein Frettchen geht dorthin, wo der Warrener nicht hinkommt: in den Bau. Ferret ist der kontrollierte,
> aufgezeichnete Weg in die Hosts.

## 1. Überblick

Ferret ist ein **SSH-Bastion** als einzelnes Go-Binary. Es terminiert SSH-Verbindungen, prüft sie gegen Policies, baut
selbst die Verbindung zum Ziel auf, zeichnet die Sitzung auf und schreibt jedes relevante Ereignis in ein
**manipulationsevidentes Audit-Log**. Auf den Zielhosts läuft nur ein normales `sshd`, Ferret braucht dort keinen Agenten.

Die beiden Schwerpunkte, an denen sich alle Abwägungen orientieren:

1. **SSO zuerst.** Identitäten kommen aus einem OIDC-Provider. Der Zugang per SSH funktioniert auch ohne dauerhaft
   hinterlegte Keys: über eine Bestätigung im Browser oder über kurzlebige Zertifikate.
2. **Ein Audit, dem man glauben kann.** Ereignisse und Aufzeichnungen bilden eine Hash-Kette. Diese wird mit
   vorwärtssicheren Schlüsseln versiegelt, regelmäßig signiert und sofort nach außen gespiegelt. Weder ein Admin
   noch ein Angreifer mit Root auf dem Bastion kann die Vergangenheit unbemerkt umschreiben.

```
                     ┌───────────────────────────────────────────────────────────┐
  ssh / scp / sftp   │ ferret server                                             │
  rsync / ansible ──►│  SSH-Frontend :2222 ─┐                                    │
  (direkt oder -J)   │                      ├─► Policy ─► Target-Connector ──────┼──► sshd auf Zielen
                     │  HTTP :8080 ─────────┘     │          (SSH-Client,        │    (TrustedUserCAKeys
  Browser ──HTTPS───►│   Web-UI · REST-API ·       │           Kurzzeit-Zert.)    │     = Ferret User-CA)
  ferret CLI ───────►│   OIDC-Callback · WS        ▼                              │
                     │                     Recorder ──► recordings/ (Chunks)     │
                     │                     Audit ─────► audit.db (Hash-Kette)    │
                     │                       │         ferret.db (Zustand)       │
                     └───────────────────────┼───────────────────────────────────┘
                                             │ sofort, at-least-once
                       ┌─────────────────────┼───────────────────────┐
                       ▼                     ▼                       ▼
                 Syslog (TLS)      S3 mit Object Lock (WORM)   Webhook / Datei (JSONL)
                                   + RFC-3161-Zeitstempel
```

### Ziele

- Jeder Standard-OpenSSH-Client funktioniert ohne Plugin: `ssh`, `scp`, `sftp`, `rsync`, `ansible`, VS Code Remote.
- Kein statisches Geheimnis auf den Zielen: Ferret meldet sich mit kurzlebigen Zertifikaten an.
- Das Audit kann unabhängig von der Ferret-Instanz offline verifiziert werden (`ferret audit verify`).
- Betrieb ist einfach: ein Binary oder ein Container, SQLite, eine Config-Datei.

### Nicht-Ziele für v1

RDP/VNC, HTTP-, Datenbank- und Kubernetes-Proxy, Hochverfügbarkeit mit mehreren Nodes, Agenten auf den Zielen,
Befehls-Blocklisten als Sicherheitsgrenze. Die Architektur verbaut keinen dieser Punkte (siehe §17).

## 2. Entscheidungen

| # | Entscheidung | Begründung |
|---|---|---|
| D1 | **Go**, ein Binary `ferret` für Server und CLI | `x/crypto/ssh` bringt Server, Client und Zertifikate mit, passt zu Warrener, statisch baubar |
| D2 | Ferret **terminiert SSH** (Man-in-the-Middle by design), auch bei ProxyJump | Nur so sind Aufzeichnung, SFTP-Protokoll und Policy pro Kanal möglich |
| D3 | Zum Ziel standardmäßig **Ferret-User-CA mit Zertifikaten pro Verbindung** (Laufzeit 2 Min.) | Keine Keys auf Zielen, Rechte zusätzlich im Zertifikat begrenzt |
| D4 | **Kein Passwort-Login über SSH**: Publickey/Zertifikat oder Browser-Bestätigung | Passwörter gehören zum IdP oder ins Web-UI, nicht in den SSH-Kanal |
| D5 | **SQLite** (`modernc.org/sqlite`, ohne CGO), Zustand und Audit in **getrennten Dateien** | Einfacher Betrieb. Das Audit lässt sich isoliert sichern, verschicken und prüfen. PostgreSQL folgt später (§17) |
| D6 | Audit = **Hash-Kette + Forward-Secure Sealing + signierte Checkpoints + externe Senken** | Jede Schicht deckt einen anderen Angreifer ab (§9.1) |
| D7 | Lokales Schreiben des Audits ist **fail-closed** | Was nicht protokolliert werden kann, findet nicht statt |
| D8 | Web-UI in React, per `go:embed` im Binary | Gleiche Technik wie Warrener, trotzdem ein einzelnes Artefakt |
| D9 | Zielauswahl über den SSH-Benutzernamen (`login@target`), Identität über Key/Zertifikat/Browser | Der Ferret-User muss nicht im Benutzernamen stehen |
| D10 | Lizenz **Apache-2.0** | Wie Warrener und Warpgate |
| D11 | Rolle **`auditor`** getrennt von `admin` | Gewaltenteilung: Wer konfiguriert, kontrolliert sich nicht selbst |

## 3. Verbindungswege

### 3.1 Direkt

```
ssh -p 2222 -l root@db01 ferret.example.com        # robust
ssh -p 2222 root@db01@ferret.example.com           # OpenSSH trennt am letzten '@'
ssh -p 2222 ferret.example.com                     # ohne Ziel: Auswahlmenü (TUI)
```

Grammatik des Benutzernamens: `[<login>@]<target>`. Ohne `login` gilt der Default-Login, den die Policy für dieses
Ziel festlegt. Der Parser wird gefuzzt. Für `scp`, `rsync` und Tools mit eigener Argumentverarbeitung ist ProxyJump der
empfohlene Weg.

### 3.2 ProxyJump mit transparenter Übernahme

```
ssh root@db01.ferret          # über generierte ssh_config
# ~/.ssh/config (von `ferret config` erzeugt):
Host *.ferret
    ProxyJump ferret.example.com:2222
    UserKnownHostsFile ~/.ssh/known_hosts.ferret
# ~/.ssh/known_hosts.ferret:
@cert-authority *.ferret ssh-ed25519 AAAA… ferret-host-ca
```

Ablauf: Der Client öffnet über die äußere Verbindung einen `direct-tcpip`-Kanal nach `db01.ferret:22`. Ferret erkennt
ein SSH-Ziel (Suffix konfigurierbar, Standard `.ferret`) und startet auf diesem Kanal **einen eigenen SSH-Server**.
Gegenüber dem Client weist er sich mit einem Host-Zertifikat für `db01.ferret` aus, das die Ferret-Host-CA ausgestellt
hat. Die innere Anmeldung ist über `none` an die bereits authentifizierte äußere Verbindung gebunden
(`NoClientAuthCallback`, gleiche Identität). Danach läuft alles wie in 3.1, inklusive Aufzeichnung.

`direct-tcpip` zu anderen Ports (z. B. `db01:5432`) ist normales Port-Forwarding und nur erlaubt, wenn eine Policy es
freigibt (§6). Es wird mit Metadaten protokolliert, der Inhalt nicht.

### 3.3 Kanäle und was Ferret daraus macht

| Kanal / Request | Behandlung | Aufzeichnung |
|---|---|---|
| `session` + `pty-req` + `shell` | durchgereicht | asciicast v2: Ausgabe, Resize, Eingabe optional (Policy) |
| `session` + `exec` | durchgereicht, Befehl geprüft (nur „erlaubt ja/nein“, kein Filter) | Befehl exakt, stdout/stderr optional bis Größenlimit |
| `subsystem sftp` | Ferret parst SFTP-Pakete (v3) | Operationen (open/read/write/rename/remove/mkdir/setstat), Bytes, SHA-256 bei sequentiellen Transfers |
| Legacy-`scp` (`exec scp -t/-f`) | als exec | Dateinamen best effort |
| `direct-tcpip` | Policy `local_forward` | Ziel, Dauer, Bytes |
| `tcpip-forward` | Policy `remote_forward` | Bind-Adresse, Dauer, Bytes |
| `auth-agent-req@openssh.com` | nur mit Policy `agent_forward`, Standard aus | Ereignis |
| X11 | immer abgelehnt | Ereignis |

### 3.4 Ferret → Ziel

- **`ferret-ca`** (Standard): Für jede Verbindung erzeugt Ferret ein Ed25519-Schlüsselpaar und ein Zertifikat mit
  folgenden Eigenschaften: `principals=[login]`, Gültigkeit 2 Minuten, `source-address` = Egress-Adresse(n) von Ferret,
  Extensions nur nach Policy (`permit-pty`, `permit-port-forwarding`, `permit-agent-forwarding`), `KeyId` = Session-ID.
  Damit setzt der Ziel-`sshd` die Rechte zusätzlich selbst durch. Auf dem Ziel reichen
  `TrustedUserCAKeys` und `AuthorizedPrincipalsFile`.
- **`key`**: hinterlegter privater Schlüssel pro Ziel, verschlüsselt gespeichert (§12), für Geräte ohne CA-Unterstützung.
- **`password`**: nur für Altgeräte, in der UI als Warnung markiert.
- **Host-Key des Ziels**: entweder gepinnt (TOFU: Beim ersten Verbindungstest zeigt das UI den Fingerprint, ein Admin
  bestätigt) oder vertraut über eine vorhandene Host-CA. Weicht ein Schlüssel ab, wird die Verbindung abgelehnt und ein
  Ereignis mit hoher Schwere geschrieben.
- **Algorithmen** (beide Seiten): Kex `mlkem768x25519-sha256`, `curve25519-sha256`. Cipher `chacha20-poly1305`,
  `aes256-gcm`. Host- und User-Keys `ssh-ed25519`, `ecdsa-*`, `rsa-sha2-512/256`. SHA-1 und CBC gibt es nicht.

## 4. Authentifizierung

### 4.1 Web-Login

- **OIDC** (Authorization Code + PKCE) über `coreos/go-oidc`, mehrere Provider parallel, Discovery. Getestet gegen Dex
  (CI), Authentik, Keycloak, Pocket ID, Entra ID und Google.
- **Claim-Mapping:** Der Pfad zum Gruppen-Claim ist konfigurierbar (`groups`, `realm_access.roles`, …). Regeln bilden
  IdP-Gruppen auf Ferret-Gruppen und -Rollen ab. User werden beim ersten Login angelegt (JIT-Provisioning). Gruppen werden
  bei jedem Login synchronisiert.
- **Lokale Accounts:** Passwort (argon2id) plus TOTP oder Passkey (WebAuthn, `go-webauthn`). Für Admins ist MFA Pflicht.
- **SSO-only-Modus:** Lokale Logins sind deaktiviert, mit Ausnahme von maximal zwei **Break-Glass-Accounts**. Jede
  Nutzung eines Break-Glass-Accounts löst ein Ereignis mit hoher Schwere und eine Benachrichtigung an alle Auditoren aus.
- **Sitzungen:** Cookie `HttpOnly`, `Secure`, `SameSite=Strict`, Laufzeit 12 h. Bei OIDC prüft Ferret alle 15 Minuten
  über den Refresh-Token, ob der User beim IdP noch aktiv ist. Unterstützt wird auch
  **OIDC Back-Channel Logout**. Wird ein User deaktiviert, beendet das optional auch seine laufenden SSH-Sitzungen.
- **acr/amr:** Policies können ein Mindest-`acr` oder `amr ∋ mfa|hwk` verlangen (§6). Ferret vertraut dafür der MFA des IdP.
- **Re-Auth:** Kritische Aktionen verlangen eine Anmeldung, die höchstens 10 Minuten alt ist. Dazu gehören CA-Rotation,
  Änderungen an Aufbewahrung oder Senken, das Löschen von Usern und das Ausstellen von API-Tokens.

### 4.2 SSH-Login

Ferret ordnet jede SSH-Verbindung genau einem Ferret-User zu. Dafür gibt es drei Wege:

1. **Browser-Bestätigung** (keyboard-interactive, funktioniert mit jedem Client und ohne Key):
   ```
   $ ssh -l root@db01 ferret.example.com
   Login bestätigen: https://ferret.example.com/a/K7QM-2XRD
   Code: K7QM-2XRD · gültig 2 Min. · Enter drücken, sobald bestätigt
   ```
   Die Seite zeigt Quell-IP, Client-Version, Ziel und Login und verlangt SSO oder einen Passkey. Abwehr von
   Consent-Phishing: kurze Gültigkeit, die Quell-IP steht prominent auf der Seite, Rate-Limits, und optional muss die
   Browser-IP der SSH-Quell-IP entsprechen (`require_same_ip`). Policies können diesen Weg pro Ziel ausschließen.
2. **`ferret login` → User-Zertifikat:** Die CLI erzeugt lokal ein Ed25519-Schlüsselpaar, meldet den User per Browser
   (Loopback-Redirect + PKCE) bei Ferret an und erhält ein Zertifikat der Ferret-User-CA. Laufzeit Standard 8 h,
   `KeyId` = User-ID + Seriennummer. Das Zertifikat landet im `ssh-agent`, der private Schlüssel verlässt den Client nie.
   Deaktivierte User landen über ihre Seriennummer in einer Sperrliste.
3. **Hinterlegte Public Keys** im Profil, mit optionalem Ablaufdatum und optionaler **SSO-Frische**: Ein Key gilt nur,
   wenn der User sich in den letzten N Tagen per SSO angemeldet hat. So verliert ein beim IdP deaktivierter Account
   automatisch auch den Key-Zugang.

**Step-up pro Verbindung:** Eine Policy kann für sensible Ziele `require_confirm` setzen. Dann muss der User auch mit
gültigem Zertifikat jede Verbindung im Browser bestätigen (Passkey-Tipp). Technisch läuft das als zweiter Auth-Schritt
über `ssh.PartialSuccessError`.

**Tickets** für externe Personen ohne Account: einmalige oder begrenzte Zugänge für Ziel, Login, Zeitraum und Anzahl
Nutzungen. Der Ticket-Code wird über keyboard-interactive abgefragt und steht nie im Benutzernamen, also auch nicht in Logs.

**Schutz:** Rate-Limits pro IP (IPv6 pro /64) und pro User, schrittweise Sperre nach Fehlversuchen, `MaxAuthTries` 6.
Die Sperre pro User zählt nur Fehlversuche nach dem Besitznachweis (gültige Signatur), damit ein fremder öffentlicher
Schlüssel den Nutzer nicht aussperren kann. Browser-Logins haben ein eigenes Budget (Start-Rate pro /64 und gesamt,
wenige gleichzeitig offene pro /64 und gesamt); nur eine Verbindung mit offenem Browser-Login darf die Handshake-Frist
verlängern. Jeder Fehlversuch wird als Audit-Ereignis geschrieben; Ablehnungen durch ein Limit werden pro Quelle
zusammengefasst (das erste Ereignis immer, danach höchstens eines pro Minute mit Anzahl). Hinter einem Load-Balancer
liefert **PROXY protocol v2** am SSH-Port die echte Client-IP. Am HTTP-Port wird `X-Forwarded-For` nur von konfigurierten Proxies akzeptiert, sonst würde das Audit
falsche IPs enthalten.

## 5. Datenmodell (`ferret.db`)

```
users            id, name, email, display_name, status(active|disabled), source(local|oidc:<provider>),
                 password_hash?, created_at, last_sso_at
identities       user_id, provider, subject, claims_json, updated_at
mfa_factors      user_id, kind(totp|webauthn), data_enc, created_at, last_used_at
ssh_keys         user_id, fingerprint, public_key, comment, expires_at?, sso_freshness_days?
user_certs       serial, user_id, key_fingerprint, valid_before, revoked_at?
groups           id, name, source(local|idp), idp_ref?
group_members    group_id, user_id
roles            id, name (builtin: admin, auditor, user)
role_bindings    role_id, subject_kind(user|group), subject_id
targets          id, name (DNS-artig, unique), address, port, tags_json, auth(ferret-ca|key|password),
                 secret_enc?, host_key_pins_json, host_ca?, egress?, enabled, managed_by(ui|file)
policies         id, name, priority, effect(allow|deny), subjects_json, targets_json, logins_json,
                 permissions_json, conditions_json, recording_json, enabled, managed_by
access_requests  id, user_id, target_id, login, reason, duration, status, decided_by?, decided_at?
grants           id, user_id, target_id, login, valid_from, valid_until, source(request|ticket)
tickets          id, secret_hash, target_id, login, valid_until, uses_left, created_by
sessions         id, user_id, target_id, login, client_ip, client_version, via(direct|jump|web),
                 started_at, ended_at?, end_reason?, recording_id?
api_tokens       id, user_id, name, hash, scopes, expires_at, last_used_at
settings         key, value_json
web_sessions     id, user_id, created_at, last_seen_at, auth_time, ip, user_agent
```

Secrets (`*_enc`) sind mit dem Master-Key verschlüsselt (§12). Das Audit liegt **nicht** in dieser Datei (§9).

## 6. Policies

Es gilt Default-Deny. `allow`-Regeln öffnen Zugänge, `deny`-Regeln haben immer Vorrang. Eine Regel:

```yaml
name: db-team-prod
subjects:  { groups: [db-team], roles: [] }
targets:   { tags: { env: prod, role: database } }       # oder names: [db01, db02]
logins:    [postgres, "$user"]                           # $user = Ferret-Username
permissions:
  shell: true
  exec: true
  sftp: true
  local_forward: ["localhost:5432"]                      # erlaubte Ziele für direct-tcpip
  remote_forward: false
  agent_forward: false
conditions:
  time: { tz: Europe/Berlin, windows: ["Mon-Fri 07:00-20:00"] }
  source_cidrs: ["203.0.113.0/24"]
  require_acr: "mfa"
  require_confirm: false            # Passkey-Bestätigung pro Verbindung
  require_approval: { approvers: { groups: [db-leads] }, max_duration: 4h }
  require_audit_delivery: true      # fail-closed bei Senken-Rückstand (§9.5)
  max_session: 8h
  idle_timeout: 30m
recording:
  mode: full                        # full | metadata
  capture_input: false              # Eingaben (Achtung: sudo-Passwörter)
  capture_exec_output: 1MiB
```

- **Auswertung:** Gesucht werden alle Regeln, die auf Subjekt, Ziel und Login passen. Passt ein `deny`, wird
  abgelehnt. Sonst muss eine `allow`-Regel passen, deren Bedingungen alle erfüllt sind. Bei mehreren passenden
  `allow`-Regeln entscheidet die höchste `priority` über die Rechte, sie werden nicht vereinigt. Das hält Ergebnisse
  nachvollziehbar.
- **Neubewertung:** Bei jedem neuen Kanal und jedem Request wird erneut geprüft. Ändert sich eine Policy, prüft Ferret
  laufende Sitzungen neu und beendet sie bei Bedarf. Ebenso endet eine Sitzung, wenn das Login-Credential ungültig
  wird: User gesperrt, Ticket abgelaufen, User-Zertifikat widerrufen, SSH-Key gelöscht oder abgelaufen, oder die
  SSO-Frische eines Keys (`sso_freshness_days`) überschritten.
- **Simulator** (UI, API und CLI): `ferret policy test alice root@db01 --action shell --from 203.0.113.9 --at "Mon 09:00"`
  liefert die Entscheidung, die ausschlaggebende Regel und jede nicht erfüllte Bedingung als Begründung.
- **Admins** unterliegen denselben Policies und werden ebenfalls aufgezeichnet. Eine Rolle ohne Aufzeichnung gibt es nicht.

## 7. Just-in-Time-Zugriff

- User beantragen im Portal oder per `ferret request db01 --login root --for 2h --reason "…"` einen Zugriff.
- Die Approver aus der Policy werden benachrichtigt: Web-UI-Inbox, Webhook, ntfy, später E-Mail. Selbstgenehmigung ist
  ausgeschlossen. Optional verlangt eine Policy zwei Genehmigungen.
- Eine Genehmigung erzeugt einen zeitlich begrenzten `grant`. Antrag, Entscheidung, Nutzung und Ablauf sind
  Audit-Ereignisse.
- Wird ein Grant **widerrufen** (`ferret request --revoke`) oder läuft die Zeit ab, werden laufende Sitzungen aus diesem Grant mit
  Vorwarnung beendet.

## 8. Session-Aufzeichnung

- **Format:** asciicast v2 (JSON Lines) für PTY-Sitzungen, ergänzt um Ferret-Ereignisse (Kanäle, SFTP, Forwards) in
  einer parallelen Spur `events.jsonl`. Gespeichert wird zstd-komprimiert in **Chunks** (256 KiB oder 30 s) unter
  `recordings/<yyyy>/<mm>/<session-id>/`.
- **Integrität:** Jeder Chunk wird gehasht, die Chunks bilden eine eigene Kette
  (`h_i = SHA-256(h_{i-1} ‖ chunk_i)`). Alle 5 Minuten und am Ende schreibt Ferret ein Audit-Ereignis
  `recording.checkpoint` beziehungsweise `recording.sealed` mit dem aktuellen Kettenkopf. Dadurch ist jede Aufzeichnung
  Teil der Audit-Kette. Stürzt Ferret ab, sind höchstens die letzten 5 Minuten ungeschützt. Das Manifest einer
  Aufzeichnung ist nicht signiert (wer Schreibzugriff hat, kann es neu berechnen): Die Prüfung und das Badge vergleichen
  Kettenköpfe, Chunk-Anzahl und Größe deshalb immer mit dem `recording.sealed`-Ereignis aus der Audit-Kette. Ohne
  passendes Ereignis gilt eine Aufzeichnung als „nicht verifiziert“ (laufend: nur bis zum letzten Checkpoint).
- **Speicher:** lokales Dateisystem. Optional werden fertige Aufzeichnungen nach S3 gespiegelt, auf Wunsch mit Object
  Lock.
- **Wiedergabe:** Player im Web-UI mit Zeitleiste der Ereignisse, Springen zu Ereignissen, Geschwindigkeit, Volltextsuche
  in der Ausgabe (Index auf entfärbtem Text, SQLite FTS5) und einem Badge „Integrität geprüft“. Jede Wiedergabe ist ein
  Audit-Ereignis (`recording.viewed`): Auch Auditoren werden auditiert.
- **Live:** Laufende Sitzungen kann man live mitlesen (WebSocket) oder mit Begründung beenden. Der User sieht dann eine
  Meldung im Terminal. Ein Mitschreiben im fremden Terminal (Join) kommt nach v1.
- **Aufbewahrung:** pro Policy oder global (Standard 90 Tage). Gelöscht wird nur über den Retention-Job (§9.6).

## 9. Audit und Integrität

### 9.1 Bedrohungsmodell

| Angreifer | Was er tun will | Schutz |
|---|---|---|
| Admin über UI/API | eigene Spuren löschen, Retention verkürzen, Senke abschalten | Es gibt keine API zum Ändern oder Löschen. Integritätsrelevante Einstellungen erzeugen Ereignisse hoher Schwere und Benachrichtigungen, optional mit Vier-Augen-Pflicht (§9.7) |
| Jemand mit Dateizugriff auf `audit.db` | Ereignis ändern, löschen, umsortieren, den Anfang der Kette löschen | Die Hash-Kette bricht, die Hintergrundverifikation meldet es. Ein fehlender Anfang gilt nur mit passendem `audit.retention.pruned` als Retention (§9.6) |
| Root auf dem Bastion (zum Zeitpunkt T kompromittiert) | Vergangenheit vor T umschreiben und die Kette neu berechnen | **Forward-Secure Sealing:** Schlüssel vor T sind gelöscht, alte Siegel lassen sich nicht fälschen. Zusätzlich liegen **externe Checkpoints** und Senken außerhalb seiner Reichweite |
| Root auf dem Bastion | das Ende der Kette abschneiden (Tail-Truncation), die WORM-Kopie überschreiben oder verstecken | Lässt sich lokal grundsätzlich nicht erkennen. Erkannt wird es nur über externe Senken und Checkpoints. Darum ist die Spiegelung **sofort** und nicht nur täglich. Root kennt die S3-Zugangsdaten (Master-Key): Object Lock schützt nur Versionen, ein PUT auf denselben Key oder ein Delete-Marker verdeckt das Original. Ferret schreibt jedes Objekt genau einmal (`If-None-Match: *`), `verify --against` liest **alle Versionen**, nimmt je Key die älteste, meldet Überschreiben und Delete-Marker und vergleicht jedes Ereignis der Segmente byte-genau mit der lokalen Kette. Voraussetzung: Bucket mit Versionierung und Object Lock COMPLIANCE, Bastion-Zugangsdaten ohne Lösch- und Bypass-Rechte (`docs/worm-s3.md`) |
| Root auf dem Bastion | ab T Ereignisse unterdrücken | Lässt sich nicht verhindern. Die Lücke wird aber sichtbar: Senken-Heartbeats (§9.5) bleiben aus, das löst einen externen Alarm aus |

Ziel ist **Manipulationsevidenz**, nicht Unveränderbarkeit. Wer die Maschine besitzt, kann Bytes ändern. Er kann es
aber nicht unbemerkt tun, sobald auch nur eine externe Kopie oder der Offline-Seal-Key existiert.

### 9.2 Ereignisformat

```json
{
  "seq": 18234,
  "id": "0193d2c4-7b1e-7c2a-9e55-3f0c2a1b9d10",
  "ts": "2026-11-28T09:14:03.221Z",
  "type": "session.started",
  "severity": "info",
  "actor":  { "kind": "user", "id": "u_7f3", "name": "alice", "ip": "203.0.113.9", "auth": "cert", "acr": "mfa" },
  "subject": { "kind": "target", "id": "t_12", "name": "db01", "login": "root" },
  "session": "s_0193d2c4",
  "outcome": "success",
  "data": { "via": "jump", "policy": "db-team-prod", "client": "SSH-2.0-OpenSSH_10.2" },
  "epoch": 412,
  "prev": "b3f1…9a0c",
  "hash": "7c2e…41d8",
  "seal": "e09b…77f1"
}
```

- `hash = SHA-256("ferret/audit/v1" ‖ prev ‖ JCS(event ohne hash, seal))`, mit Kanonisierung nach RFC 8785 (JCS)
- `seal = HMAC-SHA-256(K_epoch, "ferret/seal/v1" ‖ hash)` (§9.3; normatives Format inkl. Domain-Separation in `docs/audit-format.md`)
- `seq` lückenlos und monoton, `id` als UUIDv7
- Secrets erscheinen nie im Klartext. Bei Konfigurationsänderungen enthält `data` ein Diff, in dem Secrets durch
  `"<redacted:sha256:…>"` ersetzt sind.

**Ereignistypen (Auszug):** `auth.attempt`, `auth.success`, `auth.failure`, `auth.breakglass`, `cert.issued`,
`cert.revoked`, `session.started`, `session.ended`, `session.terminated`, `channel.opened`, `channel.denied`,
`exec`, `sftp.op`, `forward.opened`, `forward.closed`, `policy.decision` (Ablehnungen immer, Zulassungen über
`session.started`), `recording.checkpoint`, `recording.sealed`, `recording.viewed`, `request.created`, `request.decided`,
`grant.used`, `grant.expired`, `config.changed`, `user.*`, `role.*`, `policy.*`, `target.*`, `hostkey.mismatch`,
`audit.checkpoint`, `audit.exported`, `audit.verify.result`, `audit.sink.lag`, `audit.retention.pruned`, `seal.rotated`,
`system.started`, `system.stopped`.

### 9.3 Forward-Secure Sealing

Die Idee stammt von `systemd-journald` FSS, umgesetzt mit einer einfachen Schlüsselkette:

- Beim Setup erzeugt Ferret `K_0` (32 Byte, zufällig) und zeigt ihn **einmalig** als **Verification Key** an, als Text und
  QR-Code. Er gehört offline in einen Passwortmanager oder auf Papier. Ferret behält ihn nicht und schreibt ihn nie auf
  die Platte: Der Epochenplan beginnt eine Epoche vor dem Setup, `seal.key` enthält von Anfang an `K_1`. Ein Backup von
  `seal.key` verrät `K_0` deshalb nie.
- Pro Epoche (Standard 15 Minuten) gilt `K_{e+1} = HKDF-SHA-256(K_e, info="ferret/seal/evolve")`. Beim Wechsel
  überschreibt Ferret `K_e` in `seal.key` und synchronisiert mit `fsync`. Danach existiert nur noch der aktuelle Schlüssel.
- Der Verification Key `fsk1:<K_0>:<start>:<Epochenlänge>` enthält auch den Epochenplan. Die Prüfung nimmt den Plan nur
  aus ihm (ein bloßer `K_0` wird abgelehnt) und meldet jede Abweichung zu den Angaben in `audit.db` oder im Bundle.
  Sonst könnte jemand mit gestohlenem `K_e` den Plan dort verschieben und die `epoch_ahead`-Prüfung aushebeln.
- Wer aus `K_0` vorwärts ableitet, kann jedes Siegel prüfen. Wer `K_e` stiehlt, kann Siegel **ab** Epoche `e`
  fälschen, aber nicht davor, denn HKDF lässt sich nicht umkehren.
- Ohne `K_0` bleibt die Prüfung der Hash-Kette und der signierten Checkpoints möglich, die Siegelprüfung entfällt.

### 9.4 Signierte Checkpoints

- Alle 5 Minuten oder alle 1000 Ereignisse, je nachdem was früher eintritt, schreibt Ferret einen Checkpoint
  `{seq, hash, ts, epoch}`. Er wird mit dem Ed25519-**Audit-Signing-Key** der Instanz signiert und selbst als Ereignis
  `audit.checkpoint` in die Kette geschrieben.
- Optional holt Ferret für jeden Checkpoint einen **RFC-3161-Zeitstempel** bei einer konfigurierten TSA. Das belegt
  unabhängig von der Uhr des Bastions, dass dieser Kettenstand zu diesem Zeitpunkt existierte.
- Checkpoints gehen an alle Senken. Bei S3 mit Object Lock entsteht so eine WORM-Kette von Kettenköpfen, die der
  Bastion selbst nicht mehr ändern kann – sofern Bucket und Zugangsdaten wie in `docs/worm-s3.md` eingerichtet sind
  (Versionierung, COMPLIANCE, keine Lösch- und Bypass-Rechte). Überschriebene oder per Delete-Marker versteckte
  Objekte erkennt `verify --against` an den Objektversionen.
- Wird der Signing-Key rotiert, ist das ein Ereignis. Der neue öffentliche Schlüssel wird vom alten signiert.

### 9.5 Externe Senken

| Senke | Inhalt | Hinweis |
|---|---|---|
| Syslog RFC 5424 über TLS (RFC 5425) | jedes Ereignis als JSON | für SIEM und Loki über Vector o. ä. |
| HTTP-Webhook | Ereignisse in Batches, HMAC-signiert | für eigene Pipelines |
| Datei JSONL | jedes Ereignis | für lokale Log-Shipper |
| **S3 mit Object Lock** | Segmente (z. B. 1 Minute) + Checkpoints, Compliance-Mode mit Retention | AWS, MinIO, RustFS, Backblaze B2, Ceph RGW. Ferret prüft beim Einrichten, ob Object Lock wirklich aktiv ist |

- **Zustellung:** Eine Outbox in `audit.db` hält pro Senke einen Cursor. Zugestellt wird at-least-once in Reihenfolge,
  Empfänger deduplizieren über `seq`. Der Rückstand jeder Senke ist eine Metrik und erscheint auf der Integrity-Seite.
- **Heartbeat:** Jede Minute schreibt Ferret ein leichtes `audit.heartbeat` an alle Senken (nicht in die Kette). Bleibt
  er aus, kann das externe System alarmieren. Das ist die einzige Möglichkeit, eine Unterdrückung ab Zeitpunkt T zu
  erkennen.
- **Fail-closed:** Lokal ist es immer fail-closed (D7). Extern ist es pro Policy wählbar über `require_audit_delivery`:
  Liegt der Rückstand einer Pflicht-Senke über einem Schwellwert (Standard 5 Minuten), nimmt Ferret für diese Ziele
  keine neuen Sitzungen an.

### 9.6 Aufbewahrung ohne Kettenbruch

- `audit.db` ist in **Segmente** geteilt (Standard: Tag). Der Retention-Job löscht nur ganze, versiegelte Segmente
  älter als die Aufbewahrungsfrist. Davor schreibt er ein Ereignis `audit.retention.pruned` mit dem Bereich `seq` und
  dem letzten Hash.
- Die Verifikation beginnt dann am ältesten erhaltenen Checkpoint. Dessen Hash ist der `prev` des ersten erhaltenen
  Ereignisses. Zusätzlich muss das passende `audit.retention.pruned` (Bereich bis genau zu diesem Checkpoint, gleicher
  Hash, plausibel zur Frist) in der erhaltenen Kette stehen. Fehlt es, wurde der Anfang der Kette außerhalb der
  Retention gelöscht (`retention_unrecorded`), auch wenn ein gültiger Checkpoint ihn verankert. Checkpoints selbst
  werden nie gelöscht, sie sind klein.
- Lokal setzen SQLite-Trigger `UPDATE` und `DELETE` auf Ereignistabellen außer Kraft (`RAISE(ABORT)`), außer im
  Retention-Pfad, der eine eigene Verbindung mit gesetztem Pragma-Flag nutzt. Das ist nur Defense in Depth und schützt
  vor Fehlern, nicht vor Root.
- Aufzeichnungen folgen derselben Frist. Ihre `recording.sealed`-Ereignisse bleiben bis zum Löschen ihres Segments in
  der Kette.

### 9.7 Gewaltenteilung

- Die Rolle `auditor` liest Audit, Aufzeichnungen und die Integrity-Seite, ändert aber keine Konfiguration. `admin`
  konfiguriert, hat aber standardmäßig **keinen** Zugriff auf fremde Aufzeichnungen (per Einstellung zuschaltbar, das
  wird protokolliert).
- **Vier-Augen-Pflicht** (optional, empfohlen): Integritätsrelevante Änderungen werden erst wirksam, wenn ein zweiter
  Admin oder Auditor zugestimmt hat. Dazu gehören Retention verkürzen, eine Senke entfernen oder deaktivieren,
  `require_audit_delivery` lockern, Admins auf Aufzeichnungen zulassen und den Signing-Key ersetzen.
- Jede dieser Änderungen benachrichtigt alle Auditoren, auch wenn die Vier-Augen-Pflicht aus ist.

### 9.8 Verifikation und Export

- **Hintergrund:** Stündlich prüft Ferret inkrementell (neue Ereignisse), täglich die ganze Kette, jeweils Hashes und
  Checkpoint-Signaturen. Siegel kann der Server selbst nicht prüfen, denn er kennt nur den aktuellen Epochenschlüssel. Die
  Siegelprüfung ist der Offline-Prüfung mit `K_0` vorbehalten. Genau das macht sie wertvoll. Das Ergebnis ist ein Ereignis. Ein Bruch löst einen Alarm aus und
  erscheint als Banner im UI.
- **Export:** `ferret audit export --from 2026-11-01 --to 2026-11-30 -o nov.ferret-audit` erzeugt ein Bundle (tar):
  Ereignisse (JSONL), Checkpoints, TSA-Antworten, öffentliche Signing-Keys, Manifeste der Aufzeichnungen und optional die
  Aufzeichnungen selbst.
- **Offline-Prüfung:** `ferret audit verify nov.ferret-audit [--seal-key fsk1:…] [--against s3://bucket/prefix]` prüft
  Kette, Signaturen, Zeitstempel und Siegel. Mit `--against` vergleicht es zusätzlich mit den WORM-Checkpoints und
  erkennt so Tail-Truncation. Ein Bundle ist ein Schnappschuss: Verglichen wird nur sein Bereich; WORM-Daten nach dem
  Export (bzw. nach `--to`) sind kein Truncation-Befund. Versiegelte Aufzeichnungen des Bereichs müssen im Bundle stehen,
  außer der Export hat sie als auf dem Bastion fehlend vermerkt. Die Prüfung braucht keinen laufenden Server. Das Format wird in
  `docs/audit-format.md` versioniert dokumentiert, damit Dritte eigene Prüfer schreiben können.

## 10. Web-UI

Designsprache, Seitenstruktur und Bewegung stehen in `docs/design/webui-design.md`, ein klickbarer Prototyp liegt in
`docs/design/webui-mockup.html`. Seiten:

| Bereich | Seiten | Rollen |
|---|---|---|
| Zugang | Login, SSH-Login-Bestätigung, Profil (Keys, MFA, Tokens, `ssh_config`-Download) | alle |
| Portal | My targets (kopierbarer Befehl, Verbinden im Browser, Zugriff beantragen), Web-Terminal, meine Anträge | user |
| Betrieb | Sessions (live und Historie), Session-Detail mit Player, Access Requests (Inbox) | admin, Approver |
| Audit | Audit-Log (Filter, Event-Detail mit Kettenposition), **Integrity** (Kette, Checkpoints, Senken, Seal-Epoche, Verifikation), Export | auditor |
| Konfiguration | Targets (Verbindungstest, Host-Key-Bestätigung), Users & Groups, Identity Providers (Claim-Mapping mit Vorschau aus dem letzten Login), Policies (Editor und Simulator), Settings (CAs, Aufbewahrung, Senken) | admin |

**Technik:** React 19, Vite, React Router, TanStack Query, ein eigenes Designsystem mit CSS-Variablen ohne
UI-Bibliothek, `xterm.js` für Terminal und Player. Live-Daten kommen per SSE (Sessions, Integrity) beziehungsweise
WebSocket (Terminal, Live-Ansicht). Der Build wird per `go:embed` eingebettet. Oberfläche auf Englisch (Quelle) und
Deutsch. CSP ohne `unsafe-inline`, CSRF-Token für alle schreibenden Requests.

## 11. API und CLI

**REST-API** unter `/api/v1`, beschrieben in `docs/openapi.yaml`. Authentifizierung per Session-Cookie oder API-Token
(`Authorization: Bearer fer_…`, Scopes: `read`, `targets:write`, `policies:write`, `audit:read`, `audit:export`,
`requests:decide`). Jeder schreibende API-Call ist ein Audit-Ereignis mit Token-ID.

**CLI** (`ferret`, dasselbe Binary):

```
ferret server [--config ferret.yaml]           # Server
ferret login https://ferret.example.com        # SSO → User-Zertifikat in den ssh-agent
ferret ls                                      # erreichbare Ziele mit Logins
ferret ssh root@db01                           # Komfort-Wrapper um ssh (holt ggf. neues Zert.)
ferret config [--write]                        # ssh_config + known_hosts.ferret erzeugen
ferret request db01 --login root --for 2h --reason "…"
ferret policy test alice root@db01 --action shell
ferret apply -f ferret.d/                      # Targets, Gruppen, Policies deklarativ (GitOps)
ferret audit export | verify | tail
ferret admin init | seal-key | rotate-ca | user …
```

Mit `ferret apply` angelegte Objekte tragen `managed_by=file` und sind im UI schreibgeschützt.

## 12. Konfiguration und Secrets

`ferret.yaml` enthält nur Bootstrap-Werte. Alles andere liegt in der DB und wird über UI, API oder `apply` gepflegt.

```yaml
listen:
  ssh: ":2222"
  http: ":8080"
  proxy_protocol: false
  trusted_proxies: ["192.0.2.10/32"]
public_url: https://ferret.example.com
data_dir: /var/lib/ferret               # ferret.db, audit.db, seal.key, recordings/
master_key_file: /run/secrets/ferret_master_key
jump_suffix: .ferret
oidc:
  - id: corp
    issuer: https://idp.example.com
    client_id: ferret
    client_secret_file: /run/secrets/oidc_corp
    groups_claim: groups
```

- **Master-Key** (32 Byte) aus Datei oder Env-Variable. Envelope-Verschlüsselung mit XChaCha20-Poly1305 und Key-ID für
  Rotation (`ferret admin rotate-master-key`). Verschlüsselt werden Ziel-Secrets, MFA-Daten, die CA-Schlüssel und der
  Audit-Signing-Key. `seal.key` ist bewusst **nicht** mit dem Master-Key verschlüsselt: Er evolviert ständig und hat nur
  vorwärts Wert.
- **Ferret-Host-Key** (äußerer SSH-Server) als Ed25519. Für Clients gibt es zusätzlich ein Host-Zertifikat der Host-CA.
- **Später:** PKCS#11, TPM oder KMS für CA- und Signing-Keys.

## 13. Betrieb

- **Artefakte:** statische Binaries (linux/amd64, linux/arm64), ein Container-Image (distroless, nonroot, SSH auf 2222),
  ein systemd-Unit mit Hardening (`ProtectSystem=strict`, `NoNewPrivileges`, …) und `.deb`/`.rpm` über GoReleaser.
- **Beobachtung:** `/healthz` und `/readyz`, Prometheus `/metrics` (Sitzungen, Auth-Ergebnisse, Policy-Ablehnungen,
  Senken-Rückstand, Verifikationsstatus, Zeit seit dem letzten Checkpoint) sowie strukturierte Logs (`log/slog`, JSON).
  Betriebslogs sind kein Audit: Das Audit ist ausschließlich die Kette.
- **Backup:** `ferret admin backup` erstellt einen konsistenten Snapshot (SQLite Online Backup API) von `ferret.db`
  und `audit.db`, die Aufzeichnungen werden als Dateien gesichert. Ein Restore des Audits auf einen älteren Stand
  erkennt Ferret beim Start über die externen Checkpoints und meldet es.
- **Uhrzeit:** NTP ist Voraussetzung. Ferret warnt, wenn die Systemzeit stark von der Zeit der TSA oder der S3-Server
  abweicht.

## 14. Sicherheit (Querschnitt)

- **Datenschutz:** Aufzeichnungen enthalten personenbezogene Daten. Darum gibt es kurze Standard-Fristen, einen
  rollenbasierten und protokollierten Zugriff, standardmäßig keine Eingabeaufzeichnung und einen Hinweistext im
  SSH-Banner („Diese Sitzung wird aufgezeichnet“, konfigurierbar).
- **Abhängigkeiten:** Für Krypto und SSH nur `x/crypto` und die Standardbibliothek. `govulncheck` läuft in der CI, Builds
  sind reproduzierbar, Releases signiert (cosign) und mit SBOM.
- **Fuzzing:** Benutzernamen-Parser, SFTP-Paketparser, asciicast-Writer und JCS-Kanonisierung.
- **Security-Policy** (`SECURITY.md`) mit privatem Meldeweg ab dem ersten öffentlichen Release.

## 15. Repo-Layout

```
cmd/ferret/              main, cobra-Kommandos
internal/sshd/           äußerer SSH-Server, Auth-Flows, Benutzernamen-Parser, TUI-Auswahl
internal/intercept/      innerer SSH-Server auf direct-tcpip (ProxyJump)
internal/proxy/          Kanal-Bridging, SFTP-Parser, Forwards
internal/connector/      SSH-Client zu Zielen, Host-Key-Prüfung
internal/ca/             User-CA, Host-CA, Zertifikate, Sperrliste
internal/policy/         Modell, Auswertung, Simulator
internal/auth/           lokal, OIDC, WebAuthn, TOTP, Web-Sessions, Browser-Bestätigung
internal/recording/      asciicast, Chunks, Hash-Kette, FTS-Index
internal/audit/          Kette, Seal, Checkpoints, Outbox, Senken, Retention, Verify, Export
internal/store/          SQLite, Migrationen (goose), Queries (sqlc)
internal/api/            HTTP-Router (chi), REST, SSE, WebSocket
internal/secrets/        Master-Key, Envelope-Verschlüsselung
internal/notify/         Webhook, ntfy
web/                     React-App (Vite), Build → internal/api/webdist (embed)
docs/                    Spec, audit-format.md, openapi.yaml, design/
deploy/                  Dockerfile, compose, systemd, GoReleaser
test/e2e/                Container-Lab: OpenSSH-Ziele, Dex, RustFS (Object Lock)
```

Bibliotheken: `golang.org/x/crypto/ssh`, `coreos/go-oidc/v3`, `golang.org/x/oauth2`, `go-webauthn/webauthn`,
`pquerna/otp`, `modernc.org/sqlite`, `pressly/goose`, `sqlc`, `go-chi/chi`, `klauspost/compress`, `minio/minio-go`
(Object-Lock-API), `digitorus/timestamp` (RFC 3161), `gowebpki/jcs`, `spf13/cobra`, `prometheus/client_golang`.

## 16. Meilensteine

| M | Inhalt | Ergebnis |
|---|---|---|
| M0 | Gerüst: Repo, CI (lint, test, govulncheck), `ferret server`, Store, Migrationen, Master-Key | baut und startet |
| M1 | SSH-Kern: äußerer Server, Publickey-Login, Benutzernamen-Parser, Targets mit Key-Auth, shell/exec/sftp-Bridging, Policies (YAML/`apply`), **Audit-Kette mit fail-closed** | `ssh -l root@db01 ferret` funktioniert und wird protokolliert |
| M2 | **SSO und Web**: OIDC, lokale Accounts mit MFA, Web-UI-Grundgerüst, Browser-Bestätigung für SSH, Portal, Audit-Log-Seite | Login per SSO, auch am SSH |
| M3 | Aufzeichnung: asciicast-Chunks, Recording-Kette, Player, Live-Ansicht, Beenden, Retention | Sitzungen ansehen |
| M4 | **Integrität**: Seal (FSS), signierte Checkpoints, Senken (Syslog, Webhook, Datei, S3 Object Lock), Heartbeat, Integrity-Seite, `audit export/verify`, Vier-Augen-Pflicht | manipulationsevidentes Audit, offline prüfbar |
| M5 | CA: User- und Host-CA, Zertifikate zum Ziel (`ferret-ca`), `ferret login`, ProxyJump-Übernahme, `ferret config` | keine Keys auf Zielen, `ssh db01.ferret` |
| M6 | JIT-Anträge, Tickets, Web-Terminal, Policy-Simulator im UI, Benachrichtigungen | v1.0 |

M1 schreibt die Audit-Kette bereits im endgültigen Format, damit M4 nur Schichten ergänzt und nichts migrieren muss.

## 17. Nach v1

PostgreSQL mit INSERT-only-Rolle für Audit-Tabellen und HA (mehrere Nodes, Leader für Checkpoints), SCIM-Provisioning,
Join in fremde Sitzungen, HTTP(S)-Proxy für interne Web-UIs hinter SSO, PostgreSQL- und MySQL-Proxy mit Query-Audit,
Kubernetes-API, `ferret witness` (kleiner Gegenzeichnungsdienst für Checkpoints auf einer zweiten Maschine),
Hardware-Keys für CAs, Inklusionsbeweise per Merkle-Baum für einzelne Ereignisse.

## 18. Tests

- **Unit:** Policy-Auswertung (tabellengetrieben), Benutzernamen-Parser, Kette, Seal-Ableitung, JCS-Testvektoren,
  SFTP-Parser.
- **Manipulationstests** für das Audit: Ereignis ändern, löschen, vertauschen, einfügen, Ende abschneiden, Siegel mit
  späterem Schlüssel fälschen, Checkpoint-Signatur verändern. Jeder Fall muss von `verify` mit präziser Meldung erkannt
  werden, Tail-Truncation nur mit `--against`.
- **E2E** (Container): echter OpenSSH-Client gegen Ferret gegen OpenSSH-Ziele. Abgedeckt sind `ssh` direkt und mit `-J`,
  `scp` (SFTP und Legacy), `sftp`, `rsync`, Port-Forwards, abgelehnte Kanäle, Host-Key-Mismatch, Zertifikate zum Ziel,
  Dex als IdP für Web- und Browser-Bestätigung sowie RustFS mit Object Lock als Senke.
- **Testdaten** sind ausschließlich neutral (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `ferret.example.com`,
  db01/cobalt/hydra). Das Repo ist öffentlich.

## 19. Offene Punkte

- **Namenskollision:** `MontFerret/ferret` ist ein bekanntes Go-Projekt (Web-Scraping) mit CLI `ferret`. Das
  Modul `github.com/devpatf/ferret` ist eindeutig, der Binary-Name kann aber kollidieren. Mögliche Alternative für das
  Binary: `fe`/`ferretd`. Das sollte vor dem ersten Release entschieden werden.
- Standard-Port 2222 oder 22 (mit `CAP_NET_BIND_SERVICE`)?
- Soll die Browser-Bestätigung zusätzlich den Ferret-User im SSH-Benutzernamen erlauben (`alice/root@db01`), damit ein
  Link nur für diesen User gilt? Das wäre eine stärkere Abwehr gegen Consent-Phishing, kostet aber Komfort.
- Eingabeaufzeichnung: Soll es eine Heuristik geben, die Eingaben bei abgeschaltetem Echo (Passwortprompts) automatisch
  auslässt?
