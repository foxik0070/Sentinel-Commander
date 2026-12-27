# Sentinel Commander

![Sentinel Commander](assets/banner.gif)

![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-cyan.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

**Hybrid AI Log Monitor & Analyzer for Linux Infrastructure**

Sentinel Commander is an advanced AI-powered monitoring system for Linux and enterprise infrastructure. It combines a **Pull** approach (inotify log tailing + SSH orchestration) with a **Push** approach (remote Python agents POST alerts) into a single unified dashboard.

---

## Features

| Category | What it does |
|---|---|
| **Log monitoring** | inotify tailing, plugin system (hot-reload), pattern matching |
| **AI analysis** | Any OpenAI-compatible API or sentinel-ai-gateway (CPU, NPU, external), ChromaDB RAG |
| **AI Autofix** | SSH-based remediation with safety classifier, modal approval, AI confidence score |
| **AI insights** | RAG learning from resolved issues, daily digest, eval suite, per-user chat memory, token tracking |
| **AI diagnostics** | Fixed read-only command catalog — the model picks IDs, never writes shell; executes and interprets real output |
| **AI verification** | Every fix attempt is re-checked after ~15 min (deterministic, time-based); failures feed back so the same command is flagged next time |
| **AI safety** | Prompt-injection defence for untrusted log content, hourly action cap, loop detection, hallucination check, full decision audit trail |
| **AI correlation** | Causal chains, change correlation, cascade detection, cross-host patterns, incident timelines, ranked hypotheses |
| **Sub-threshold detection** | Silent degradation (regression + r²), missing signals, per-host baselines, distributed brute-force, false-alarm mining |
| **Push agents** | REST ingest: sentinel-agent nodes (`/api/v1/agent/ingest`, signed requests, token rotation, emergency pause, reactions waiting for approval), Windows agents (`/api/ingest/windows`), network sensors ([sentinel-aegis](https://github.com/foxik0070/sentinel-aegis)) |
| **Vulnerabilities and posture** | Package inventory matched against offline OSV / CISA KEV / EPSS data, a page per CVE; Security Center (end of support, firewall, SSH settings, accounts), machines without an agent seen by a TCP connect |
| **Access control** | Roles, 12 permissions and a scope of machines and clusters per user (optional), API keys with a machine scope, 2FA, hash-chained audit log, backups, personal data export and erasure |
| **Self-monitoring** | 14 hourly self-checks (disk, database, backups, audit chain, certificate, AI gateway ...), an agent that stops reporting raises its own finding |
| **Alerts** | 13 channels — Teams, Slack, ntfy, SMTP, Telegram, Matrix, HA, Gotify, PagerDuty, MQTT, Syslog, Webhook, SMS |
| **RT integration** | Request Tracker ticket detection, queue grouping, SLA tracking, inline actions (take, comment, status change) |
| **Security** | LDAP/AD auth, 2FA TOTP, bcrypt passwords, CSRF, API keys (self-service), audit trail, **least-privilege SSH remediation** (dedicated `sentinel` user + sudo whitelist), default `viewer` for unknown LDAP users |
| **Observability** | Prometheus `/metrics`, Swagger UI `/api/docs`, health `/api/status_check`, SLO error budgets, DNS/webhook delivery monitoring |
| **Dashboard** | Real-time Socket.IO web UI, topology map, analytics, runbooks, drag-drop widgets |
| **CLI** | `sentinel-cli` — stdlib-only client (status, issues, ack/resolve, agents, digest, slo) via REST API |

---

## Quick Start

### Requirements

> Monitored hosts need a small amount of preparation for the AI diagnostics —
> see *Host Setup (AI)* in the built-in documentation.

- Python 3.10+ (the package picks the newest interpreter it finds)
- An OpenAI-compatible AI API (directly, or through [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway)) — optional
- SQLite (built-in)

### Install

Signed packages, all versions, are in the package repository <https://repo.foxik-iot.cz/sentinel>.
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

Then configure and start:

```bash
sudo install -d -m 750 -o root -g sentinel-commander /etc/sentinel
sudo install -m 640 -o root -g sentinel-commander /opt/sentinel-commander/config.yaml.example /etc/sentinel/config.yaml
sudoedit /etc/sentinel/config.yaml            # account, secret_key
sudo systemctl enable --now sentinel-commander
```

Details, updating and running from source: [INSTALL.md](INSTALL.md).

## Configuration

All configuration is in `config.yaml`. See `config.yaml.example` for all options with comments.

Critical values to set:

```yaml
web:
  password: CHANGE_ME          # bcrypt-hashed or plain (auto-hashed on first start)
  secret_key: CHANGE_ME        # generate: python3 -c "import secrets; print(secrets.token_hex(32))"
```

Sensitive values can be loaded from environment variables:

```yaml
web:
  password: "{SECRET:WEB_PASS}"
```

---

## Architecture

```
Log files (inotify) ──► detectors (plugin_dir) ──► SQLite WAL
Agents   (POST /api/v1/agent/ingest)  ───────────────┤
Windows  (POST /api/ingest/windows)   ───────────────┤
Aegis    (POST /api/aegis/ingest)     ───────────────┘
                                                      │
                          maintenance loops (cleanup, selfcheck, reports)
                                                      │ notifier.py / user_notify.py
                                                      ▼
Web UI (Socket.IO) ◄──── REST API ◄──── Flask blueprints (routes/)
```

### Directory structure

The code is in `sentinel/`; the main parts:

| Area | Modules |
|---|---|
| Start and web | `__main__.py` (entry point, systemd watchdog), `chat_service.py` (Flask app, Socket.IO, background loops), `config.py`, `auth.py`, `routes/` |
| Findings | `state.py` + `state_*.py` (SQLite), `issue_lifecycle.py`, `channels.py`, `finding_text.py`, `watcher.py`, `plugin_manager.py`, `plugins/` |
| Agents | `agent_protocol.py`, `agent_signing.py`, `agent_proposals.py`, `agent_hints.py`, `agentless.py`, `root_audit.py` |
| Security | `vulndb.py`, `vercmp.py`, `security_center.py`, `audit.py`, `backup.py`, `gdpr.py`, `selfcheck.py`, `permissions.py`, `scope_policy.py`, `socket_scope.py` |
| Notifications | `notifier.py`, `user_notify.py`, `notify_log.py` |
| Aegis | `state_aegis.py`, `aegis_block.py`, `routes/aegis.py` |
| AI | `ollama_service.py`, `ai_guard.py`, `ai_verify.py`, `ai_profiles.py`, `ai_runtime.py`, `rag.py`, `rag_utils.py`, `diagnostics.py`, `remediation.py`, `remediation_plan.py`, `fix_verify.py`, `policy.py`, `safety.py`, `actions.py`, `autonomy.py` |
| Analysis | `analytics.py`, `correlate.py`, `incident_analysis.py`, `trend_detect.py`, `baseline.py`, `alert_quality.py`, `foresight.py`, `predictions.py`, `playbooks.py`, `infra_audit.py`, `dependencies.py`, `unmatched.py`, `knowledge.py` |
| UI | `static/`, `templates/`, `theme.py`, `docs_view.py` |

A fuller map is in the built-in documentation (*For developers → Architecture*).

---

## Testing

```bash
make lint   # ruff (also a CI step)
make test   # the full pytest suite (about 2 200 tests)
make build  # minify JS/CSS
```

---

## Documentation

Full documentation (EN + CS) is built into Sentinel — the book icon in the top bar. Install the `sentinel-docs` package (or point `docs_dir` in `config.yaml` at a checkout of the sentinel-docs repository).

Start with *Host Setup (AI)* (preparing a monitored host: `sentinel` user,
`systemd-journal` group, sudoers scope, required packages) and *Troubleshooting*.

> **Without the host setup above, Sentinel still reports problems but cannot
> investigate them** — diagnostics return nothing and the AI answers from a
> single log line. Start there.

---

## Related Modules

| Module | Description |
|---|---|
| [sentinel-agent](https://github.com/foxik0070/sentinel-agent) | Push agent for monitored Linux nodes |
| [sentinel-alert](https://github.com/foxik0070/sentinel-alert) | Network security dashboard and honeypot |
| [sentinel-aegis](https://github.com/foxik0070/sentinel-aegis) | Network sensor (Suricata on an inline bridge) |
| [sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway) | One OpenAI-compatible endpoint in front of several models |
| [sentinel-console](https://github.com/foxik0070/sentinel-console) | TUI terminal client |
| [sentinel-app](https://github.com/foxik0070/sentinel-app) | Android mobile client |
| [sentinel-hw](https://github.com/foxik0070/sentinel-hw) | Raspberry Pi hardware robot |
| [sentinel-docs](https://github.com/foxik0070/sentinel-docs) | Documentation (built into Sentinel) |

---

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Bundled third-party libraries (`sentinel/static/vendor/`, Socket.IO client, Font Awesome and others) keep their own licenses, stated in their files.

Copyright © 2026 foxik0070.
