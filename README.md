# Separ

![Separ — The Fire Shield Against Network Attacks](Separ.png)

[![Version 3.1](https://img.shields.io/badge/Version-3.1-0E7490)](https://github.com/parsabe/Separ/releases/tag/v3.1)
[![Evaluated core v2.4](https://img.shields.io/badge/Evaluated%20core-v2.4-475569)](docs/v2.4-evaluation.md)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-0E7490)](https://www.python.org/)
[![GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-475569)](LICENSE)

<p align="center">
  <a href="#english"><img alt="English" src="https://img.shields.io/badge/%F0%9F%87%AC%F0%9F%87%A7-English-0E7490?style=flat-square"></a>
  <a href="#deutsch"><img alt="Deutsch" src="https://img.shields.io/badge/%F0%9F%87%A9%F0%9F%87%AA-Deutsch-475569?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://github.com/parsabe/Separ/releases/tag/v3.1"><img alt="Download and install" src="https://img.shields.io/badge/Download%20%26%20install-v3.1-0E7490?style=for-the-badge&logo=github&logoColor=white"></a>
  <a href="https://parsabe.com/separ/docs/"><img alt="Documentation" src="https://img.shields.io/badge/Documentation-parsabe.com-0E7490?style=for-the-badge&logo=readthedocs&logoColor=white"></a>
  <!-- Paper: replace https://www.researchgate.net/ with the ResearchGate preprint link -->
  <a href="https://www.researchgate.net/publication/418870518_Separ_A_Fire_Shield_Against_Network_Attacks"><img alt="Paper (preprint on ResearchGate)" src="https://img.shields.io/badge/Paper-ResearchGate-00CCBB?style=for-the-badge&logo=researchgate&logoColor=white"></a>
</p>
<p align="center">
  <a href="https://parsabe.com/separ/docs/assistant.html"><img alt="Local assistant" src="https://img.shields.io/badge/Local%20assistant-explain--only-334155?style=for-the-badge&logo=ollama&logoColor=white"></a>
  <a href="https://parsabe.com/separ/docs/api.html"><img alt="API" src="https://img.shields.io/badge/API-reference-334155?style=for-the-badge&logo=openapiinitiative&logoColor=white"></a>
  <a href="it-service-desk/guide.pdf"><img alt="IT guide (English)" src="https://img.shields.io/badge/IT%20guide-English-475569?style=for-the-badge&logo=readme&logoColor=white"></a>
  <a href="it-service-desk/guide-de.pdf"><img alt="IT-Leitfaden (Deutsch)" src="https://img.shields.io/badge/IT--Leitfaden-Deutsch-475569?style=for-the-badge&logo=readme&logoColor=white"></a>
</p>

<a id="english"></a>

## English

Separ monitors behaviour on Linux endpoints and servers. Every decision is based on
three questions: where the input came from, whether the process broke its role contract,
and what effect the action could have. The daemon evaluates those questions under
signed policy and fingerprints raw command text before writing telemetry.

### Separ Desktop

Run `separ gui` as your normal user. Separ opens the installed desktop application or falls
back to the browser dashboard. The desktop has a live Overview, event and incident views,
signed policy details, and an assistant panel. It bundles English and German translations,
fonts, charts, and both themes for offline use.

<table>
  <tr>
    <td><img src="docs/images/dashboard-light.png" alt="Separ Overview in the light theme"></td>
    <td><img src="docs/images/dashboard-dark.png" alt="Separ Overview in the dark theme"></td>
  </tr>
  <tr><td>Light theme</td><td>Dark theme</td></tr>
</table>

The screenshots show synthetic demonstration data. Exports contain pseudonymised verdicts
and support CSV and the system Print / Save PDF dialog.

| Platform | Installer (one file) | Protection |
|---|---|---|
| Debian 13 and Ubuntu 24.04 or newer | `separ_3.1.0_amd64.deb` | Linux daemon with configured sensors |
| Fedora 39 or newer | `separ-3.1.0-1.x86_64.rpm` | Linux daemon with configured sensors |
| Windows 10 and 11 (x64) | `separ-3.1.0-x64-setup.exe` | Diagnostic sidecar, local chat and read-only Linux dashboards. Windows sensors are inactive in 3.1. |

Each Linux installer holds the dashboard, the CLI and the daemon. When Separ opens, the
startup screen shows the Separ artwork and a progress bar while it connects and loads the
dashboard. Minimizing or closing the window, or the tray button in the top bar, keeps Separ
running in the system tray on Windows, Linux and macOS. Click the tray icon or use its menu to
reopen the dashboard; choose **Quit Separ** there to exit. On a desktop that shows no tray icon
(GNOME without the AppIndicator extension), start Separ again and the running window comes back.

For a remote read-only dashboard, forward the daemon's loopback port using SSH and use its scoped
`dashboard.token`. See [the dashboard API and token scope](docs/api.md#read-only-dashboard).

### What's new in 3.1

- **One installer per platform.** A `.deb`, an `.rpm` and a Windows setup `.exe`, each a single
  file. The Linux packages carry the core, the daemon and the desktop (they replace the separate
  `separ-app` package and the AppImage of 3.0); the Windows setup carries the desktop, the
  diagnostic sidecar and the WebView2 runtime, so it installs offline.
- **Startup screen.** The Separ artwork, an animated progress bar and the current step appear the
  moment the window opens, then fade into the dashboard.
- **System tray on every platform.** Minimizing or closing the window keeps Separ running in the
  tray; **Quit Separ** in the tray menu exits ([A90, A91](docs/design-decisions.md)).
- **Windows sidecar fix.** The 3.0 Windows sidecar stopped at start (`os.getuid` does not exist on
  Windows); it now serves the dashboard and reports the Linux-only scanners as unavailable.
- **One version.** `separ --version`, the desktop and the installers are all 3.1.0. The detection
  rules, weights and evaluation (tag `v2.4`, seed 335384967) are unchanged.

### Installation

1. **Download** the one file for your platform from the
   [v3.1 release](https://github.com/parsabe/Separ/releases/tag/v3.1) and compare its SHA-256
   checksum with the one on the release page:

   | Platform | File |
   |---|---|
   | Windows 10 / 11 (x64) | [`separ-3.1.0-x64-setup.exe`](https://github.com/parsabe/Separ/releases/download/v3.1/separ-3.1.0-x64-setup.exe) |
   | Ubuntu 24.04+ / Debian 13 | [`separ_3.1.0_amd64.deb`](https://github.com/parsabe/Separ/releases/download/v3.1/separ_3.1.0_amd64.deb) |
   | Fedora 39+ | [`separ-3.1.0-1.x86_64.rpm`](https://github.com/parsabe/Separ/releases/download/v3.1/separ-3.1.0-1.x86_64.rpm) |

2. **Install and set up** with the step-by-step guide:
   [Installation](https://parsabe.com/separ/docs/installation.html) ·
   [Quick start](https://parsabe.com/separ/docs/quick-start.html) ·
   [Troubleshooting](https://parsabe.com/separ/docs/troubleshooting.html).
   IT administrators find the server setup in the [IT guide](it-service-desk/guide.pdf).

### License

Separ is free software under the [GNU General Public License v3.0 or later](LICENSE).
The licenses of its dependencies are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

### Contributing

Issues and pull requests are welcome on [GitHub](https://github.com/parsabe/Separ).

- Open an [issue](https://github.com/parsabe/Separ/issues) first for larger changes, so the
  approach can be agreed on.
- Keep commits small and add tests: `pip install -e ".[dev]"`, then `pytest` and `ruff check`
  must pass.
- Detection rules and weights are frozen; a change needs a reason that does not name a test
  scenario and is evaluated on a newly recorded seed ([CLAUDE.md](CLAUDE.md), Part C11).
- Never add real malware or exploit code: test stand-ins are harmless and self-made.
- Report security problems privately through GitHub (**Security → Report a vulnerability**),
  not in a public issue.

---

<a id="deutsch"></a>

## Deutsch

Separ überwacht das Verhalten von Linux-Arbeitsplätzen und -Servern. Jede Entscheidung beruht
auf drei Fragen: Woher kam die Eingabe, hat der Prozess seinen Rollenvertrag gebrochen, und
welche Wirkung könnte die Aktion haben? Der Daemon beantwortet diese Fragen nach einer signierten
Richtlinie und ersetzt Befehlstext durch Fingerabdrücke, bevor er etwas protokolliert.

### Separ Desktop

Starten Sie `separ gui` als normaler Benutzer. Separ öffnet die installierte Desktop-Anwendung
oder ersatzweise das Dashboard im Browser. Der Desktop zeigt eine Live-Übersicht, Ereignisse und
Vorfälle, die signierte Richtlinie und einen Assistenten. Er enthält deutsche und englische
Texte, Schriften, Diagramme und beide Farbschemata und funktioniert ohne Internet.

<table>
  <tr>
    <td><img src="docs/images/dashboard-light.png" alt="Separ-Übersicht im hellen Farbschema"></td>
    <td><img src="docs/images/dashboard-dark.png" alt="Separ-Übersicht im dunklen Farbschema"></td>
  </tr>
  <tr><td>Hell</td><td>Dunkel</td></tr>
</table>

Die Bildschirmfotos zeigen synthetische Beispieldaten. Exporte enthalten pseudonymisierte
Urteile und können als CSV oder über den Druckdialog des Systems als PDF gespeichert werden.

| Plattform | Installationsprogramm (eine Datei) | Schutz |
|---|---|---|
| Debian 13 und Ubuntu 24.04 oder neuer | `separ_3.1.0_amd64.deb` | Linux-Daemon mit eingerichteten Sensoren |
| Fedora 39 oder neuer | `separ-3.1.0-1.x86_64.rpm` | Linux-Daemon mit eingerichteten Sensoren |
| Windows 10 und 11 (x64) | `separ-3.1.0-x64-setup.exe` | Diagnose-Dienst, lokaler Chat und schreibgeschützte Linux-Dashboards. Windows-Sensoren sind in 3.1 noch nicht aktiv. |

Jedes Linux-Paket enthält das Dashboard, die Kommandozeile und den Daemon. Beim Start zeigt
Separ sein Logo und einen Fortschrittsbalken, während es sich verbindet und das Dashboard lädt.
Minimieren oder Schließen des Fensters, ebenso die Tray-Schaltfläche oben, lässt Separ unter
Windows, Linux und macOS im Infobereich (System-Tray) weiterlaufen. Ein Klick auf das Symbol oder
sein Menü öffnet das Dashboard wieder; **Quit Separ** beendet es. Zeigt die Arbeitsumgebung kein
Tray-Symbol (GNOME ohne AppIndicator-Erweiterung), holt ein erneuter Start von Separ das laufende
Fenster zurück.

Für ein entferntes, schreibgeschütztes Dashboard leiten Sie den lokalen Port des Daemons per SSH
weiter und verwenden dessen eingeschränktes `dashboard.token`. Siehe
[Dashboard-API und Token](docs/api.md#read-only-dashboard).

### Neu in 3.1

- **Ein Installationsprogramm je Plattform.** Eine `.deb`-, eine `.rpm`- und eine Windows-Setup-
  `.exe`-Datei. Die Linux-Pakete enthalten Kern, Daemon und Desktop (sie ersetzen das getrennte
  Paket `separ-app` und das AppImage von 3.0); das Windows-Setup enthält Desktop,
  Diagnose-Dienst und die WebView2-Laufzeit und installiert daher ohne Internet.
- **Startbildschirm.** Logo, animierter Fortschrittsbalken und der aktuelle Schritt erscheinen
  sofort beim Öffnen und gehen dann in das Dashboard über.
- **Infobereich auf allen Plattformen.** Minimieren oder Schließen lässt Separ im Infobereich
  weiterlaufen; **Quit Separ** im Menü beendet es ([A90, A91](docs/design-decisions.md)).
- **Korrektur für Windows.** Der Diagnose-Dienst von 3.0 brach beim Start ab (`os.getuid` gibt
  es unter Windows nicht); jetzt liefert er das Dashboard und meldet die Linux-Scanner als nicht
  verfügbar.
- **Eine Version.** `separ --version`, Desktop und Installationsprogramme heißen 3.1.0. Regeln,
  Gewichte und Evaluation (Tag `v2.4`, Seed 335384967) sind unverändert.

### Installation

1. **Laden Sie** die eine Datei für Ihre Plattform aus dem
   [Release v3.1](https://github.com/parsabe/Separ/releases/tag/v3.1) herunter und vergleichen
   Sie ihre SHA-256-Prüfsumme mit der auf der Release-Seite:

   | Plattform | Datei |
   |---|---|
   | Windows 10 / 11 (x64) | [`separ-3.1.0-x64-setup.exe`](https://github.com/parsabe/Separ/releases/download/v3.1/separ-3.1.0-x64-setup.exe) |
   | Ubuntu 24.04+ / Debian 13 | [`separ_3.1.0_amd64.deb`](https://github.com/parsabe/Separ/releases/download/v3.1/separ_3.1.0_amd64.deb) |
   | Fedora 39+ | [`separ-3.1.0-1.x86_64.rpm`](https://github.com/parsabe/Separ/releases/download/v3.1/separ-3.1.0-1.x86_64.rpm) |

2. **Installieren und einrichten** Sie Separ mit der Schritt-für-Schritt-Anleitung (Englisch):
   [Installation](https://parsabe.com/separ/docs/installation.html) ·
   [Schnellstart](https://parsabe.com/separ/docs/quick-start.html) ·
   [Fehlerbehebung](https://parsabe.com/separ/docs/troubleshooting.html).
   Die Einrichtung auf Servern beschreibt der [IT-Leitfaden](it-service-desk/guide-de.pdf).

### Lizenz

Separ ist freie Software unter der [GNU General Public License v3.0 oder neuer](LICENSE).
Die Lizenzen der Abhängigkeiten stehen in [THIRD_PARTY.md](THIRD_PARTY.md).

### Mitwirken

Issues und Pull Requests sind auf [GitHub](https://github.com/parsabe/Separ) willkommen.

- Öffnen Sie vor größeren Änderungen ein [Issue](https://github.com/parsabe/Separ/issues), damit
  der Ansatz vorher abgestimmt werden kann.
- Halten Sie Commits klein und fügen Sie Tests hinzu: `pip install -e ".[dev]"`, danach müssen
  `pytest` und `ruff check` fehlerfrei durchlaufen.
- Erkennungsregeln und Gewichte sind eingefroren; eine Änderung braucht eine Begründung, die kein
  Testszenario nennt, und wird auf einem neu aufgezeichneten Seed bewertet
  ([CLAUDE.md](CLAUDE.md), Teil C11).
- Fügen Sie niemals echte Schadsoftware oder Exploit-Code hinzu: Testattrappen sind harmlos und
  selbst geschrieben.
- Melden Sie Sicherheitsprobleme vertraulich über GitHub (**Security → Report a vulnerability**),
  nicht in einem öffentlichen Issue.
