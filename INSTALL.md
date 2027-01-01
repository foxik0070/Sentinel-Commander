# Installing Sentinel

The full guide (EN + CS) is part of the built-in documentation: *For administrators →
Installation*. This file is the short version.

## From packages (recommended)

The signed `.deb` and `.rpm` packages are in the repository <https://repo.foxik-iot.cz/sentinel> (the last three
versions). How to add it and check its key is in the [README](README.md#installation). Then:

```bash
sudo apt install sentinel-commander          # Debian and Ubuntu
sudo dnf install sentinel-commander          # RHEL and derivatives
```

Optional companion: `sentinel-docs` (built-in documentation).

| Path | Content |
|---|---|
| `/opt/sentinel-commander/` | code and its virtual environment (`venv/`, built by the package) |
| `/usr/lib/systemd/system/sentinel-commander.service` | service (Type=notify, watchdog) |
| `/etc/sentinel/config.yaml` | configuration — created by you |
| `/var/lib/sentinel-commander/` | database and other data |

```bash
sudo install -d -m 750 -o root -g sentinel-commander /etc/sentinel
sudo install -m 640 -o root -g sentinel-commander /opt/sentinel-commander/config.yaml.example /etc/sentinel/config.yaml
sudoedit /etc/sentinel/config.yaml            # web.username / password / secret_key
sudo /opt/sentinel-commander/venv/bin/python -m sentinel --check-config
sudo systemctl enable --now sentinel-commander
```

The service runs as the user `sentinel-commander`: the configuration holds passwords, so it belongs to root, is
readable by that group and by nobody else.

The web UI listens on port 5050. The account from `web.username` gets the superadmin role.

Requirements: Python 3.11+ (the package picks the newest interpreter it finds), 2 GB RAM
without a local model, internet access during installation (the package installs its
Python dependencies into the virtual environment).

### Securing the installation (optional)

Nothing here is switched on by the installation.

- **HTTPS:** `sudo sentinel-tls` makes a self-signed certificate and prints the configuration lines to add. With a
  certificate the browsers trust, `hsts_seconds` in `config.yaml` also sends `Strict-Transport-Security`.
- **Firewall:** port 5050 (web interface and agents) should be reachable only from your management network and the
  networks of your agents. Sample rules for nftables and firewalld are in `/usr/share/sentinel-commander/firewall/`;
  put your own addresses in them and keep a second SSH session open while you try them.

### A wall display (optional)

To connect sentinel-dashboard, open it on its screen and choose **Add a display** here as an administrator; type the code
it shows and your password. The server finds it in the local network with `avahi-browse` (package `avahi-utils`, with
`avahi-daemon`); without it, it asks for the address of the dashboard.

### Upgrading from the package `sentinel` (before 2026.12.183)

The package, service, paths and user are now `sentinel-commander`; `/etc/sentinel` stays. On Debian run
`sudo apt-get install sentinel-commander` and then `sudo apt-get purge sentinel`; on RHEL `sudo dnf upgrade` does it.
Data and settings are moved, and the old server is put back when anything fails. Read the documentation page
"Upgrading from the package sentinel" first: your own scripts that use the old names must be changed.

### Updating

```bash
sudo apt-get install --only-upgrade sentinel-commander     # or: sudo dnf upgrade sentinel-commander
```

The configuration and the database are kept.

## From source (development)

```bash
git clone https://github.com/foxik0070/Sentinel-Commander
cd Sentinel-Commander
python3 -m venv venv && . venv/bin/activate
pip install --require-hashes --only-binary :all: --no-deps -r requirements-py312.lock     # the lock of your Python, 3.11 to 3.13
sudo install -D -m 640 -g "$(id -gn)" config.yaml.example /etc/sentinel/config.yaml   # the only place it is read from
sudoedit /etc/sentinel/config.yaml
python -m sentinel --check-config
python -m sentinel
```

It also writes to `/var/lib/sentinel-commander` and `/var/log/sentinel-commander` (the account needs both), so run it
from source only in a disposable VM or container.

On systems whose SQLite is older than 3.35 (RHEL 8/9), ChromaDB needs `pysqlite3-binary`
(`pip install pysqlite3-binary`); the package adds it by itself.

## AI

AI features are optional. Sentinel talks to any OpenAI-compatible API, directly or through
[sentinel-ai-gateway](https://github.com/foxik0070/sentinel-ai-gateway), which adds backend
fallback, a queue and limits. Configure it in the AI window of the UI or in the `ai_gateway`
section of `config.yaml`.
