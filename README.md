# Sentinel Commander

![Sentinel Commander](assets/banner.gif)

Central monitoring for Linux machines and networks. It collects reports from agents and logs, turns them into findings in plain language
(English or Czech), says why each one matters and what to do, and tells the right person at the right time.

- [How it works](#how-it-works) · [What it catches](#what-it-catches-and-what-it-does-then) · [Installation](#installation) ·
  [Configuration](#configuration) · [Security](#security) · [Limits](#limits)
- The full documentation (English and Czech) is built in: the book icon in the top bar, package `sentinel-docs`.

## How it works

```
 agents on machines ── HTTPS, signed ──┐                       ┌─► web interface, console, phone application
 logs on the server ── detectors ──────┼─► Sentinel :5050 ─────┼─► notifications to people and teams
 Alert, Aegis, Overwatch ── HTTPS ─────┘   findings, history,  ├─► daily digest, predictions, reports
                                           trends (SQLite)     └─► optional: AI, reactions
```

1. **Agents** check their machines about once a minute and connect by themselves; Sentinel opens no connection to them. **Detectors** read logs.
2. The same problem on the same machine is **one finding**, however many times it is reported. It closes when its source stops reporting it. A critical
   security finding waits for a person.
3. **People choose** what reaches them, by category, severity, machine and time: the phone application, Home Assistant, e-mail, ntfy, Teams or a
   webhook, with a backup way for each category. The person on duty gets critical findings always.
4. **AI is optional.** Any OpenAI-compatible model can explain findings, answer questions and propose fixes; a person approves them.

## What it catches and what it does then

| What | Who sees it | What happens |
|---|---|---|
| Signs of an attack: reverse shell, mining, rootkit, changed keys, a decoy file that was read | agent | a critical finding, announced at once, also in quiet hours |
| Attacks from the network | [Alert](https://github.com/foxik0070/sentinel-alert), [Aegis](https://github.com/foxik0070/sentinel-aegis) | a finding; optional block on the router or on the sensor; the traps of Alert in detail inside Sentinel |
| Vulnerable packages, old systems, weak settings | agent + Sentinel | the vulnerability window and Security Center, with those that are exploited first |
| Failed services, full disks, worn disks, heat, old backups, ending certificates | agent, detectors | a finding, a prediction when the disk fills up |
| A machine, a sensor or a log fell silent | Sentinel | a finding of its own, because silence is not good news |
| Sentinel itself: disk, database, backups, certificate, memory | self-check, every hour | a finding |

Nothing is repaired, banned or updated by itself until you switch it on. Commands proposed by AI go through a safety check and wait for approval.

**Settings of an Aegis sensor.** A superadmin can change the home networks, the addresses never blocked and the
report interval of each sensor (Aegis window, tab *Sensor settings*). The sensor fetches them with its report, checks
them again and may refuse them (`remote_settings: false`); ports and interfaces stay in its local file. Changes are in
the audit log.

## Installation

Needs Python 3.11 or newer (the package picks the newest one it finds), 2 GB of memory without a local model, and access to PyPI during the
installation, because the package builds its own virtual environment.

Signed packages (the last three versions) are in the package repository <https://repo.foxik-iot.cz/sentinel>.
Add it once; updates then come with the usual system upgrade.

```bash
# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-commander

# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-commander
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

### First steps

1. Create the configuration and set the account, the password and `secret_key` in it:

   ```bash
   sudo install -d -m 750 -o root -g sentinel-commander /etc/sentinel
   sudo install -m 640 -o root -g sentinel-commander /opt/sentinel-commander/config.yaml.example /etc/sentinel/config.yaml
   sudoedit /etc/sentinel/config.yaml
   sudo /opt/sentinel-commander/venv/bin/python -m sentinel --check-config
   ```
2. Start it: `sudo systemctl enable --now sentinel-commander`, and open `http://<server>:5050`. The account from `web.username` is the superadmin.
3. Switch on HTTPS (`sudo sentinel-tls` or a reverse proxy) before anybody signs in over a network.
4. Install [sentinel-agent](https://github.com/foxik0070/sentinel-agent) on the machines you want to watch.
5. In *My notifications* choose what reaches you and send yourself a test.

Details, upgrades and running from source: [INSTALL.md](INSTALL.md).

## Configuration

Everything is in `/etc/sentinel/config.yaml`; [`config.yaml.example`](config.yaml.example) lists the options with comments. The most important ones:

| Key | Meaning |
|---|---|
| `web.host`, `web.port` | where it listens (5050); behind a reverse proxy on the same machine use `127.0.0.1` |
| `web.username`, `web.password` or `web.password_hash` | the local superadmin |
| `web.secret_key` | signs logins; `python3 -c "import secrets; print(secrets.token_hex(32))"` |
| `ldap` | sign-in of other people; who is an admin or a viewer is listed there |
| `https`, `trusted_proxies` | HTTPS in Sentinel itself, proxies whose headers count |
| `auto_register_token` | machines may register themselves; each waits until a superadmin approves it |
| `plugin_dir`, `detectors` | which logs are read and by what |
| `ai_gateway` | the language model, directly or through [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway) |
| `duty` | who is on duty, read from a Google table |
| `autonomy` | actions without a person, off by default |

A value `"{SECRET:NAME}"` is read from the environment.

## Security

- The service runs under its own account without root and is locked down by systemd. The configuration is readable only by root and its group.
- Roles, permissions and a scope of machines per person; two-factor login with a code or a passkey (fingerprint, face, phone,
  security key); API keys with their own scope that can be revoked.
- A screen on a wall gets a key of the scope `read:display`, which may call only `GET /api/display`.
- Agents sign their requests. A machine cannot report for another one, and what comes from logs is treated as untrusted also by the AI.
- Every action of a person is in an audit log whose records are chained, so a removed or changed one is noticed.
- Commands on machines need an SSH account you prepare, limited by `sudo` to what you allow. Without it Sentinel cannot run anything anywhere.
- With an external AI provider the text of findings leaves your network. Use a local model if it must not.

## Limits

- It cannot tell you that it is down itself. Watch `/healthz` from another place: no login, `200 {"ok": true}`, or
  `503` when a collecting loop has stopped or the database does not answer.
- It is one service with one SQLite database: no cluster and no failover. Back it up.
- It sees what its sources report. A check that is off in the agent finds nothing.
- AI explains and proposes; it can be wrong. Severity and closing of findings do not depend on it.

## Development

```bash
make lint   # ruff
make test   # the whole test suite
make build  # minify JS and CSS
```

The code is in `sentinel/`:

| Area | Modules |
|---|---|
| Start and web | `__main__.py` (entry point, systemd watchdog), `chat_service.py` (Flask app, Socket.IO, background loops), `config.py`, `auth.py`, `routes/` |
| Findings | `state.py` + `state_*.py` (SQLite), `issue_lifecycle.py`, `channels.py`, `finding_text.py`, `watcher.py`, `plugin_manager.py`, `plugins/` |
| Agents | `agent_protocol.py`, `agent_signing.py`, `agent_proposals.py`, `agent_hints.py`, `agent_relay.py`, `late_reports.py`, `agentless.py`, `root_audit.py` |
| Security | `vulndb.py`, `vercmp.py`, `security_center.py`, `audit.py`, `backup.py`, `gdpr.py`, `selfcheck.py`, `permissions.py`, `scope_policy.py`, `socket_scope.py` |
| Notifications and duty | `notifier.py`, `user_notify.py`, `notify_app.py`, `notify_web.py`, `outbound.py`, `notify_log.py`, `duty.py`, `duty_config.py`, `duty_people.py` |
| Aegis | `state_aegis.py`, `aegis_block.py`, `routes/aegis.py` |
| AI | `ollama_service.py`, `ai_guard.py`, `ai_verify.py`, `ai_profiles.py`, `ai_runtime.py`, `rag.py`, `rag_utils.py`, `diagnostics.py`, `remediation.py`, `remediation_plan.py`, `fix_verify.py`, `policy.py`, `safety.py`, `actions.py`, `autonomy.py` |
| Analysis | `analytics.py`, `correlate.py`, `incident_analysis.py`, `trend_detect.py`, `baseline.py`, `alert_quality.py`, `foresight.py`, `predictions.py`, `playbooks.py`, `infra_audit.py`, `dependencies.py`, `unmatched.py`, `knowledge.py` |
| UI | `static/`, `templates/`, `theme.py`, `docs_view.py` |

A fuller map is in the built-in documentation (*For developers → Architecture*). How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md).

## Related

| Project | What it is |
|---|---|
| [sentinel-agent](https://github.com/foxik0070/sentinel-agent) | the agent for monitored machines |
| [sentinel-alert](https://github.com/foxik0070/sentinel-alert) | honeypot and network dashboard |
| [sentinel-aegis](https://github.com/foxik0070/sentinel-aegis) | network sensor (Suricata on a bridge) |
| [sentinel-overwatch](https://github.com/foxik0070/sentinel-overwatch) | read-only reporter for infrastructure servers |
| [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway) | one address in front of several language models |
| [sentinel-app](https://github.com/foxik0070/sentinel-app) | Android application |
| [sentinel-console](https://github.com/foxik0070/sentinel-console) | terminal client |
| [sentinel-hw](https://github.com/foxik0070/sentinel-hw) | Raspberry Pi robot |
| [sentinel-dashboard](https://github.com/foxik0070/sentinel-dashboard) | read-only wall display of one or more Sentinels |
| [sentinel-notify](https://github.com/foxik0070/sentinel-notify) | carries encrypted notifications to the phone application |
| [sentinel-docs](https://github.com/foxik0070/sentinel-docs) | the documentation shown in Sentinel |

Not released yet: **Sentinel Beacon**, a tray watcher for Windows and Linux.

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Bundled third-party libraries (`sentinel/static/vendor/`, Socket.IO client, Font Awesome and others) keep their own licenses, stated in their files.

Copyright © 2026 foxik0070.
