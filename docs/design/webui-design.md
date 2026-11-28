# Ferret Web-UI: Designsprache

Status: Entwurf · Prototyp: [`webui-mockup.html`](webui-mockup.html) (eine Datei, im Browser öffnen)

## 1. Leitbild

**Ein Beweisstück, kein Dashboard.** Ferret steht zwischen Menschen und Servern und muss im Nachhinein belegen
können, wer wann was getan hat. Das UI wirkt deshalb wie ein gut geführtes Protokollbuch: ruhig, exakt, lückenlos.
Jede Ansicht beantwortet zwei Fragen: *Was ist passiert?* und *Kann ich dem trauen?*

- **Vertrauen wird gezeigt, nicht behauptet.** Hashes, Signaturen und Kettenpositionen sind sichtbar und
  prüfbar. Ein grünes Häkchen steht nie allein, sondern immer zusammen mit dem, was geprüft wurde.
- **SSO und Integrität stehen im Zentrum.** Der Integritätsstatus steht dauerhaft in der Kopfzeile. Die Anmeldung
  beginnt mit dem SSO-Button. Lokale Konten sind der Notweg.
- **Bewegung zeigt Kausalität.** Animiert wird, was Zustand oder Zusammenhang erklärt: Glieder rasten in die
  Kette ein, ein Prüflauf wandert über die Kette, ein Policy-Ergebnis entsteht Schritt für Schritt.
- **Gewaltenteilung ist sichtbar.** `auditor` sieht dieselben Beweise wie `admin`, aber keine Steuerelemente, die
  Konfiguration oder laufende Sessions verändern. Die Kopfzeile zeigt die aktive Rolle.

Verwandtschaft zum Schwesterprojekt (WireGuard-Plattform): gleiche Regeln für Bewegung, Chips und Tiefe. Eigene Identität über Akzent
(Indigo statt Petrol), Typografie (IBM Plex statt Inter) und Motiv (Spur/Kette statt Tunnel-Bögen).

## 2. Farben

Neutrale Basis aus kühlem Schiefer mit leichtem Indigo-Stich. Hell und Dunkel sind gleichwertig gestaltet,
nicht invertiert: Dunkel nutzt eine tiefe Tinte (`oklch(0.17 0.014 270)`) mit etwas helleren Flächen statt
Schatten.

| Token | Hell | Dunkel | Verwendung |
|---|---|---|---|
| `--bg` | `oklch(0.982 0.004 270)` | `oklch(0.165 0.014 270)` | Seitengrund |
| `--surface` | `oklch(1 0 0)` | `oklch(0.205 0.016 270)` | Karten, Tabellen |
| `--surface-2` | `oklch(0.962 0.007 270)` | `oklch(0.245 0.018 270)` | eingelassene Flächen, Hover |
| `--line` | `oklch(0.905 0.008 270)` | `oklch(0.30 0.018 270)` | 1-px-Linien |
| `--fg` / `--fg-muted` | `oklch(0.23 0.02 270)` / `0.48` | `oklch(0.94 0.008 270)` / `0.72` | Text |
| `--accent` **Iris** | `oklch(0.51 0.17 268)` | `oklch(0.74 0.13 272)` | Interaktion, Fokus, Auswahl |
| `--seal` **Siegel** | `oklch(0.56 0.10 75)` | `oklch(0.80 0.10 82)` | ausschließlich Signaturen und Checkpoints |
| `--ok` | `oklch(0.53 0.13 155)` | `oklch(0.76 0.14 155)` | intakt, erlaubt, verbunden |
| `--warn` | `oklch(0.62 0.16 50)` | `oklch(0.78 0.15 58)` | verzögert, Genehmigung nötig |
| `--err` | `oklch(0.55 0.20 25)` | `oklch(0.71 0.17 25)` | Bruch, verweigert, abgebrochen |
| `--term-bg` | `oklch(0.20 0.016 270)` | `oklch(0.125 0.012 270)` | Terminal und Player, in beiden Themes dunkel |

Regeln:
- **Ein** Akzent (Iris) für alles Bedienbare. Statusfarben nur für Status.
- **Siegel-Messing** ist reserviert für kryptografisch Signiertes (Checkpoints, Seal-Epochen, signierte
  Exporte). Es tritt immer zusammen mit der Siegel-Form auf (Kreis mit Zackenkranz) und darf deshalb nie mit
  `--warn` verwechselt werden.
- Rot ist selten. Ein Kettenbruch ist der einzige Zustand, der ein seitenübergreifendes Banner erzeugt.
- Kontrast: Text auf Flächen mindestens 4.5:1, Statusfarben auf `--surface` mindestens 3:1 und nie als einzige
  Kodierung (zusätzlich Icon und Text).

## 3. Typografie

- **IBM Plex Sans** (400/500/600) für die Oberfläche. Ingenieurhaft und sachlich, mit genug Charakter in `a`,
  `g` und `t`, damit Ferret sich von Inter-Oberflächen abhebt.
- **IBM Plex Mono** (400/500) für alles Maschinelle: Hashes, Fingerprints, IPs, Logins, Befehle, Seq-Nummern.
- Selbst gehostet über `@fontsource/ibm-plex-sans` und `@fontsource/ibm-plex-mono`, keine Requests an Dritte.
- Skala (rem): 0.75 Label · 0.8125 klein · 0.875 Standard · 1 Betonung · 1.25 Abschnitt · 1.625 Seitentitel ·
  2.25 Status-Held (nur Integrity und Login). Labels in Versalien mit `letter-spacing: .06em`.
- Zahlen immer `tabular-nums`. Seq-Nummern mit schmalem Tausendertrenner (`#48 213`).
- Hashes werden in Viererblöcken gesetzt; Anfangs- und Endblock sind kräftiger, weil Menschen genau diese
  vergleichen.

## 4. Formen und Tiefe

- Radius: 10 px Karten, 6 px Controls, 4 px Chips. Keine Pillen außer bei Status-Badges.
- 1-px-Linien statt Schatten. Schatten nur für schwebende Ebenen (Drawer, Menü, Toast).
- Tiefe über Flächenhelligkeit: `--bg` < `--surface` < `--surface-2` (dunkel umgekehrt hell nach oben).
- Dichte: Tabellenzeilen 40 px, kompakt 32 px. Seitenrand 24 px, auf dem Handy 16 px.

## 5. Komponenten

| Komponente | Gestalt |
|---|---|
| **Hash-Chip** | Mono, gekürzt `9f3c·1a…·e21a`, davor ein 6-Feld-**Vergleichsstreifen** aus den ersten Bytes (feste Palette `--h0…--h7`). Zwei gleiche Hashes erkennt man am Streifen, bevor man liest. Tooltip mit vollem Wert, Copy-Aktion. |
| **Fingerprint-Chip** | `SHA256:` + gekürzter Base64-Wert, Algorithmus als kleines Präfix (`ED25519`). Im Target-Detail zusätzlich die **Randomart** wie bei `ssh-keygen -lv`, damit der Abgleich mit dem Terminal funktioniert. |
| **Integritäts-Badge** | Drei Zustände mit eigener Form: *versiegelt* (Siegel + Messing), *verifiziert* (Kettenglied + Grün), *Bruch* (offenes Glied + Rot). Immer mit Text, z. B. „Sealed · checkpoint #48 200“. |
| **Status-Punkt** | 8 px. Live-Sessions „atmen“ (Opazität 0.55 → 1, 2.4 s), Fehler blinken nie. |
| **Ketten-Schiene** | Vertikale Linie links im Audit-Log, ein Knoten pro Ereignis, Checkpoints als Siegelknoten. Zeigt die Hash-Verkettung als Form. |
| **Erklär-Pfad** | Folge von Schritten (Identity → Rules → Login → Conditions → Decision) mit Status pro Schritt. Wird im Policy-Simulator, bei der SSH-Bestätigung und bei „Verify inclusion“ benutzt. |
| **Befehls-Chip** | Kopierbarer `ssh`-Befehl in Mono mit Prompt-Zeichen. Copy-Icon morpht zum Haken. |
| **Code-Kacheln** | Bestätigungscode `KQ7-M4X` in großen Mono-Kacheln, damit Abgleich mit dem Terminal leicht fällt. |
| **Drawer** | Detailansichten (Event, Target) öffnen rechts, Liste bleibt sichtbar. Auf dem Handy als Vollbild. |

## 6. Bewegung

| Wo | Was | Warum |
|---|---|---|
| Login | Im Hintergrund ziehen sich wenige gebogene Gänge; ein kurzes Leuchtsegment (die „Spur“) läuft langsam hindurch. Nach dem SSO-Redirect sammelt sich die Spur im Logo. | zeigt das Produkt: jemand geht hinein, und der Weg bleibt sichtbar |
| SSH-Bestätigung | Code-Kacheln erscheinen nacheinander (40 ms Versatz). Nach „Confirm“ läuft der Erklär-Pfad durch (Passkey → Policy → Zertifikat), und im Terminal-Abbild erscheint der Prompt. | Ursache und Wirkung zwischen Browser und Terminal |
| Audit-Log | Neue Ereignisse **rasten ein**: Zeile gleitet 6 px herab, der Verbindungsstrich zur Vorgängerzeile zeichnet sich (`scaleY`), der Knoten federt kurz. | die Kette wächst sichtbar |
| Integrity | „Verify now“ schickt einen Lichtpunkt über die Checkpoint-Leiste; geprüfte Glieder werden grün, Siegel „stempeln“ (Skalierung 1.06 → 1 mit Ring). Bei Bruch stoppt der Lauf am Glied, das sich öffnet. | macht den Prüflauf nachvollziehbar |
| Seal-Epoche | Fortschrittsring zur nächsten Rotation; beim Wechsel dreht sich die Siegelzahl einmal weiter. | Forward-Secure Sealing als Takt sichtbar |
| Policy-Simulator | Schritte erscheinen nacheinander (80 ms), der erste nicht erfüllte Schritt bleibt rot stehen, die folgenden bleiben grau. | erklärt das Ergebnis, nicht nur Ja/Nein |
| Session-Player | Abspielkopf auf der Zeitleiste; Ereignismarker werden beim Passieren kurz hervorgehoben. Klick auf Marker springt dorthin. | verbindet Terminalinhalt und Audit-Ereignis |
| Live-Sessions | REC-Punkt atmet, Dauer zählt sekundengenau. | „läuft“, ohne zu blinken |
| Navigation | View Transitions: Inhalt blendet mit 4 px Anstieg ein. | Orientierung |
| Kopieren | Copy-Icon morpht zu Haken (Strich zeichnet sich). | Feedback |
| Laden | Skeletons mit sehr leisem Schimmer, keine Vollseiten-Spinner. | ruhig |

Regeln:
- Feedback 120 bis 220 ms, Übergänge höchstens 300 ms, Ease `cubic-bezier(.2,.8,.2,1)`.
- Ambiente Bewegung (nur Login) ist langsam (≥ 8 s pro Zyklus) und kontrastarm.
- Animiert werden nur `transform`, `opacity` und `stroke-dashoffset`.
- `prefers-reduced-motion: reduce`: keine ambiente Bewegung, kein Atmen, Prüflauf und Erklär-Pfad erscheinen
  sofort im Endzustand, Übergänge nur als Fade. Alle Informationen bleiben ohne Animation verfügbar.
- Sicherheitszustände werden nie nur durch Bewegung vermittelt. Ein Bruch ist auch als Standbild eindeutig.
- Animationen pausieren in unsichtbaren Tabs (`visibilitychange`).

## 7. Seitenstruktur

```
┌──────────────┬───────────────────────────────────────────────────────────────┐
│ ⟜ ferret     │ Audit log            ⌘K Search   [◈ Chain intact #48 213]  ☾ AL│
│              ├───────────────────────────────────────────────────────────────┤
│ WORKSPACE    │ [Type ▾] [Actor ▾] [Target ▾] [Last 24 h ▾]     Export ▾       │
│ My targets   │ ┌────────────────────────────────────────────┐ ┌─────────────┐ │
│ Requests  ②  │ │ ●  #48 213  session.start  alice → db01    │ │ Event       │ │
│ OVERSIGHT    │ │ │                                          │ │ #48 207     │ │
│ Sessions  ●2 │ │ ●  #48 212  auth.ssh.confirm  alice        │ │ hash  ▮▮▮ … │ │
│ Audit log    │ │ │                                          │ │ prev  ▮▮▮ … │ │
│ Integrity ◈  │ │ ✪  #48 200  checkpoint.sign (sealed)       │ │ checkpoint  │ │
│ CONFIG       │ │ │                                          │ │ [Verify]    │ │
│ Targets      │ └────────────────────────────────────────────┘ └─────────────┘ │
│ Users/Groups │                                                                │
│ Identity     │                                                                │
│ Policies     │                                                                │
│ Settings     │                                                                │
└──────────────┴───────────────────────────────────────────────────────────────┘
```

- **Kopfzeile:** Seitentitel, Befehlspalette (⌘K: Targets, Users, Events per Seq-Nummer, Aktionen wie
  „Simulate access“), **Integritäts-Pille** (immer sichtbar, Klick führt zu Integrity), Theme, Benutzer mit Rolle.
- **Navigation** in drei Gruppen. `user` sieht nur *Workspace*; `auditor` sieht *Workspace* und *Oversight*;
  `admin` alles. Konfigurationsseiten sind für `auditor` nicht nur ausgeblendet, sondern serverseitig verboten.
- **Bruch-Banner:** bei Kettenbruch rot über allen Seiten, nicht schließbar, mit Link zur Integrity-Seite.
- **Standalone-Seiten** ohne Navigation: Login, SSH-Login-Bestätigung (`/c/<code>`), Web-Terminal (Vollbild-Option).
- **Leerzustände** erklären den nächsten Schritt mit kopierbarem Befehl, z. B. `ssh -J ferret.example.com root@db01`.
- **Handy:** Navigation als Overlay, Tabellen scrollen in ihrem Container, Drawer als Vollbild. Die
  SSH-Bestätigung ist zuerst für das Handy gestaltet, weil der Link oft dort landet.
- Sprache: `en` ist die Quelle. Deutsche Übersetzung mit „Sie“; Fachbegriffe (Session, Target, Policy, Checkpoint)
  bleiben englisch.

## 8. Logo und Motiv

- **Logo:** eine gebogene Linie aus drei Gliedern, die in einen Ring taucht. Lesbar als Frettchen, das in den Bau
  schlüpft, als Hash-Kette und als Weg durch den Bastion-Host. Funktioniert einfarbig ab 16 px.
- **Motiv „Spur“:** gestrichelte, verbundene Glieder. Es zieht sich durch Ketten-Schiene, Checkpoint-Leiste,
  Session-Zeitleiste, Ladeanimation (drei Glieder, die nacheinander aufleuchten) und Leerzustände.
- **Siegel:** Kreis mit feinem Zackenkranz, reserviert für Signiertes.

## 9. Frontend-Technik

- React 19, Vite, React Router, **TanStack Query** (Cache; Invalidierung über SSE-Events `/api/v1/events`, z. B.
  `audit.appended`, `session.updated`, `integrity.changed`).
- Kein UI-Framework: eigenes Designsystem aus CSS-Variablen (Tokens wie oben) und CSS Modules, ca. 20 Komponenten
  (`Button`, `HashChip`, `FingerprintChip`, `IntegrityBadge`, `ExplainPath`, `Drawer`, `DataTable`, …).
- Animation mit CSS, WAAPI und View Transitions. Keine Animationsbibliothek.
- Terminal: `xterm.js` für das Web-Terminal und denselben Renderer für die asciicast-Wiedergabe (Player liest
  asciicast v2 als Stream, Seek über Keyframe-Index).
- Passkeys über WebAuthn (`navigator.credentials`), SSO als OIDC Authorization Code + PKCE, Redirect serverseitig.
- Build-Ergebnis wird mit `embed.FS` in das Go-Binary eingebettet. Strikte CSP (`default-src 'self'`), keine
  externen Fonts oder Skripte, Hash-basierte Asset-Namen mit langem Cache.
- i18n mit ICU-Messages, `en` als Quelle, `de` gepflegt.
