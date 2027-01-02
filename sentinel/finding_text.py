"""Readable agent finding texts in the user's language (CS/EN).

The agent sends an English message in a fixed format. Values are extracted from
it here and a short sentence is built: what happened · where · what to do. Works
for older agents too (no new protocol). An unknown message is returned unchanged.

The agent also sends file changes in structured form (params.files) — the
sentence is built from them directly, without regexes.
"""
import re
import time
from datetime import datetime, timezone

# (regex over the English message, cs template, en template). First match wins.
_CATALOG = [
    # Sentinel's own checks of addresses, certificates and domains (chat_reports)
    (r"^Heartbeat URL '(?P<u>.+)' returned HTTP (?P<n>\d+)$",
     "Sledovaná adresa {u} odpověděla chybou HTTP {n}.", "Watched address {u} answered HTTP {n}."),
    (r"^Heartbeat URL '(?P<u>.+)' answered HTTP (?P<n>\d+) without the expected text '(?P<x>.*)'$",
     "Sledovaná adresa {u} odpověděla HTTP {n}, ale bez očekávaného textu „{x}“.",
     "Watched address {u} answered HTTP {n} without the expected text '{x}'."),
    (r"^Heartbeat URL '(?P<u>.+?)' unreachable: (?P<r>.+)$",
     "Sledovaná adresa {u} není dostupná: {r}", "Watched address {u} is unreachable: {r}"),
    (r"^SSL cert for '(?P<h>[^']+)' expires in (?P<n>-?\d+) days \((?P<d>[^)]*)\)$",
     "Certifikát {h} vyprší za {n} dní ({d}). Obnovte ho.", "The certificate of {h} expires in {n} days ({d}). Renew it."),
    (r"^DNS (?P<t>\w+) for (?P<d>\S+) does not resolve: (?P<r>\w+)$",
     "Záznam DNS {t} pro {d} neexistuje ({r}).", "The DNS {t} record for {d} does not resolve ({r})."),
    (r"^DNS (?P<t>\w+) for (?P<d>\S+) fails \((?P<r>\w+)\), other domains resolve$",
     "Dotaz DNS {t} pro {d} selhává ({r}), ostatní domény se překládají.",
     "The DNS {t} query for {d} fails ({r}), other domains resolve."),
    (r"^DNS (?P<t>\w+) record of (?P<d>\S+) changed: (?P<c>.+)$",
     "Záznam DNS {t} domény {d} se změnil: {c}. Není-li to záměr, prověřte správu domény.",
     "The DNS {t} record of {d} changed: {c}. If nobody meant to, check who manages the domain."),
    (r"^Copies of the agent configuration or token that every user can read \((?P<n>\d+)\): (?P<f>.+)\. "
     r"Delete them; if one holds a token that is still valid, replace the token\.$",
     "Kopie konfigurace nebo tokenu agenta, které přečte kterýkoli uživatel ({n}): {f}. Smažte je; obsahuje-li některá dosud platný token, token vyměňte.",
     "Copies of the agent configuration or token that every user can read ({n}): {f}. Delete them; if one holds a token that is still valid, replace the token."),
    (r"^No copy of the agent configuration or token is readable by every user\.$",
     "Žádnou kopii konfigurace ani tokenu agenta nemůže číst každý uživatel.",
     "No copy of the agent configuration or token is readable by every user."),
    (r"^The audit daemon is running but its log (?P<p>.+) has not been written since (?P<d>[\d-]+): ",
     "Auditd běží, ale do logu {p} od {d} nezapsal: události se nezaznamenávají. Zkontrolujte volné místo na disku a journalctl -u auditd.",
     "The audit daemon is running but has not written {p} since {d}: events are not being recorded. Check the free disk space and journalctl -u auditd."),
    (r"^The audit daemon is running but its log (?P<p>.+) does not exist: ",
     "Auditd běží, ale jeho log {p} neexistuje: události se nezaznamenávají. Zkontrolujte volné místo na disku a journalctl -u auditd.",
     "The audit daemon is running but its log {p} does not exist: events are not being recorded. Check the free disk space and journalctl -u auditd."),
    (r"^The audit log is being written\.$", "Audit log se zapisuje.", "The audit log is being written."),
    (r"^The audit log is no longer checked: auditd is not running or is not set to write one\.$",
     "Audit log se už nekontroluje: auditd neběží nebo nemá zapisovat do souboru.",
     "The audit log is no longer checked: auditd is not running or is not set to write one."),
    # overwatch (local reporter on infrastructure servers)
    # the state may end with signs of Slurm (* ~ # $ @ + ...), which say nothing to a reader
    (r"^(?P<n>\d+) nodes in state (?P<s>[\w+-]*\w)[^\w\s:]*: (?:not responding to slurmctld|Not responding)$",
     "Uzlů ve stavu {s}: {n} — neodpovídají slurmctld.",
     "Nodes in state {s}: {n} — not responding to slurmctld."),
    (r"^(?P<n>\d+) nodes in state (?P<s>[\w+-]*\w)[^\w\s:]*: (?P<r>.+)$",
     "Uzlů ve stavu {s}: {n} — důvod: {r}",
     "Nodes in state {s}: {n} — reason: {r}"),
    (r"^(?P<c>[\w ]+) check failed, its findings stay open: (?P<r>.+)$",
     "Kontrola {c_cs} selhala, její nálezy zůstávají otevřené: {r}",
     "The {c} check failed, its findings stay open: {r}"),
    (r"^Source failed \((?P<c>[^()]+)\): (?P<r>.+)$",
     "Zdroj {c} odpovídá chybou, jeho nálezy zůstávají otevřené: {r}",
     "Source {c} answers with an error, its findings stay open: {r}"),
    (r"^RT tickets: (?P<n>\d+) open, (?P<a>\d+) past SLA, (?P<b>\d+) unassigned",
     "Tikety RT: {n}, po lhůtě: {a}, bez řešitele: {b}",
     "RT tickets: {n}, past SLA: {a}, unassigned: {b}"),
    (r"^no monitored InfiniBand port is ACTIVE \((?P<n>\d+) ports\)",
     "Žádný sledovaný port InfiniBand není aktivní (portů: {n}).",
     "No monitored InfiniBand port is active ({n} ports)."),
    (r"^InfiniBand port (?P<p>\S+) is not ACTIVE \((?P<st>[^)]*)\)",
     "Port InfiniBand {p} není aktivní ({st}).",
     "InfiniBand port {p} is not active ({st})."),
    (r"^sssd is not active \((?P<st>[^)]*)\)",
     "Služba sssd neběží ({st}) — přihlašování přes adresář nemusí fungovat.",
     "The sssd service is not running ({st}) — directory logins may fail."),
    (r"^unit (?P<u>\S+) failed$",
     "Jednotka {u} selhala. Příčinu ukáže: systemctl status {u}",
     "Unit {u} failed. Find the cause: systemctl status {u}"),
    (r"^slurmctld is not responding and sinfo fails too",
     "slurmctld neodpovídá a sinfo také selhává.",
     "slurmctld is not responding and sinfo fails too."),
    (r"^(?P<v>.+): (?P<n>\d+) occurrences at the end of the log$",
     "{v}: {n}× na konci logu.",
     "{v}: {n} times at the end of the log."),
    (r"^AI agent running as root: (?P<ai>.+?)\.?$",
     "AI agent běží pod rootem: {ai_cs}.",
     "AI agent running as root: {ai}."),
    (r"Systemd service '(?P<s>[^']+)' shifted to unexpected state: (?P<st>[\w-]+)",
     "Služba {s} je ve stavu „{st}“. Zkontrolujte ji: systemctl status {s}.",
     "Service {s} is in state '{st}'. Check: systemctl status {s}."),
    (r"Systemd subsystem alert! Failed units detected: (?P<u>.+)",
     "Selhané jednotky systemd: {u}. Příčinu ukáže: systemctl status {u1}",
     "Failed systemd units: {u}. Find the cause: systemctl status {u1}"),
    (r"Storage path '(?P<p>[^']+)' did not respond within (?P<t>[\d.]+)s",
     "Svazek {p} je připojený, ale neodpovídá (víc než {t} s). Zkontrolujte síťové úložiště.",
     "Mount {p} is mounted but not responding (over {t} s). Check the network storage."),
    (r"Storage path '(?P<p>[^']+)' is missing or detached",
     "Svazek {p} není připojený.",
     "Mount {p} is not mounted."),
    (r"Storage target '(?P<p>[^']+)' has exceeded (?P<l>warning|critical) capacity threshold\..*?Space Used: (?P<u>[\d.]+)%",
     "Disk {p} je zaplněný na {u} %.",
     "Disk {p} is {u}% full."),
    (r"RAM utilization has exceeded (?P<l>warning|critical) threshold",
     "Dochází paměť RAM (překročen {l_cs} práh).",
     "RAM is running low ({l} threshold exceeded)."),
    (r"Swap space utilization has exceeded (?P<l>warning|critical) threshold",
     "Swap je využitý nad {l_cs} práh.",
     "Swap usage exceeded the {l} threshold."),
    (r"CPU thermal (crisis|pressure)!.*?Current temperature: (?P<t>[\d.]+)C",
     "Teplota CPU je {t} °C. Zkontrolujte chlazení.",
     "CPU temperature is {t} °C. Check the cooling."),
    (r"I/O Hang Detected! Processes stuck in uninterruptible sleep: (?P<p>.+)",
     "Procesy čekají na disk nebo síťové úložiště (stav D): {p}.",
     "Processes are stuck waiting for disk or network storage (state D): {p}."),
    (r"Out-Of-Memory \(OOM\) killer context triggered\. (?P<n>\d+) processes terminated",
     "Došla paměť — jádro muselo ukončit procesy (počet: {n}).",
     "Out of memory — the kernel killed {n} processes (OOM)."),
    (r"Drive '(?P<d>[^']+)' reports failing sectors: (?P<f>.+?)\. Back up",
     "Disk {d} má vadné sektory ({f_cs}). Zálohujte data a disk vyměňte.",
     "Drive {d} has failing sectors ({f}). Back up and replace the drive."),
    (r"SMART health FAILED for drive '(?P<d>[^']+)'",
     "Disk {d} neprošel testem SMART. Zálohujte a disk vyměňte.",
     "Drive {d} failed its SMART health check. Back up and replace it."),
    (r"Remaining Life Estimate: (?P<p>\d+)%",
     "SSD má odhadem {p} % zbývající životnosti.",
     "The SSD has about {p}% of its rated life left."),
    (r"RAID Matrix Alert! Degraded",
     "Pole RAID je degradované. Zkontrolujte /proc/mdstat a vyměňte disk.",
     "A RAID array is degraded. Check /proc/mdstat and replace the drive."),
    (r"RAID Matrix Warning\. Active reconstruction",
     "Pole RAID se právě obnovuje (resync).",
     "A RAID array is rebuilding (resync)."),
    (r"Unregistered listening ports identified after initialization: (?P<pl>\[[^\]]*\]|.+)(?:\. Owners: (?P<o>.+))?",
     "Nové naslouchající porty: {pl_x}.{o_cs} Pokud jsou očekávané, povolte je v allowed_ports (číslo portu) nebo allowed_port_owners (proces / user:účet).",
     "New listening ports: {pl_x}.{o_en} If expected, add them to allowed_ports (port number) or allowed_port_owners (process / user:account)."),
    (r"Blocked after repeated failed logins \((?P<n>\d+) in the last (?P<h>\d+) h\): (?P<l>.+?)\. A person must review and close this\.",
     "Zablokováno kvůli opakovaným neúspěšným přihlášením ({n} za posledních {h} h): {l}. Případ musí zkontrolovat a uzavřít člověk.",
     "Blocked after repeated failed logins ({n} in the last {h} h): {l}. A person must review and close this."),
    (r"No source was blocked for repeated failed logins in the last (?P<h>\d+) h\.",
     "Za posledních {h} h nebyl kvůli neúspěšným přihlášením zablokován žádný zdroj.",
     "No source was blocked for repeated failed logins in the last {h} h."),
    (r"A ban did not go through for: (?P<l>.+)\.",
     "Zablokování se nepodařilo pro: {l}. Zkontrolujte fail2ban jaily na stroji.",
     "A ban did not go through for: {l}. Check the fail2ban jails on the machine."),
    (r"Repeated failed logins in the last (?P<w>\d+)m \((?P<n>[\d-]+) attempts\), most from (?P<z>.+?)\.(?=\s+Most|\s*$)(?: Most tried key: (?P<k>\S+?)\.)?(?: Most targeted account: (?P<a>[^.]+)\.)?",
     "Neúspěšná přihlášení za {w} min: {n}, nejvíc z {z}{k_cs}{a_cs}.",
     "Failed logins in {w} min: {n}, mostly from {z}{k_en}{a_en}."),
    (r"Privilege escalation attempts! (?P<n>\d+) sudo/su authentication failures",
     "{n} neúspěšných pokusů o sudo/su od posledního cyklu.",
     "{n} failed sudo/su attempts since the last cycle."),
    (r"User SSH keys present where they are not allowed: (?P<n>\d+) user\(s\) with ~/\.ssh/authorized_keys: (?P<u>.+)",
     "Uživatelé s vlastními SSH klíči, kde nejsou povolené ({n}): {u}.",
     "Users with their own SSH keys where not allowed ({n}): {u}."),
    (r"Security updates pending for (?P<n>\d+) package\(s\): (?P<s>[^.]+)\. Top: (?P<t>.+)",
     "Čekají bezpečnostní aktualizace, počet balíčků: {n} ({s_sev}). Nejzávažnější: {t_sev}",
     "Security updates pending: {n} packages ({s}). Most severe: {t}"),
    (r"Security updates pending longer than (?P<h>\d+) h for (?P<n>\d+) package\(s\) \(oldest (?P<d>\d+) d\): (?P<p>.+)",
     "Bezpečnostní aktualizace čekají déle než {h} h, počet balíčků: {n} (nejstarší {d} d): {p}",
     "Security updates waiting longer than {h} h: {n} packages (oldest {d} d): {p}"),
    (r"System is vulnerable! Found (?P<n>\d+) unpatched security updates/CVE vectors\. Affected: (?P<p>.+)",
     "Čekající bezpečnostní aktualizace ({n}): {p}",
     "{n} security updates pending: {p}"),
    (r"System software array is drifting out of date\. Found (?P<n>\d+) pending updates",
     "Čeká {n} aktualizací.",
     "{n} updates pending."),
    (r"Newer kernel installed \((?P<k>[^)]+)\) but (?P<r>\S+) is running",
     "Je nainstalované novější jádro ({k}), běží {r}. Opravy platí až po restartu.",
     "A newer kernel ({k}) is installed but {r} is running. Fixes apply after a reboot."),
    (r"Reboot required! Installed security patches",
     "Nainstalované opravy platí až po restartu.",
     "Installed fixes take effect after a reboot."),
    (r"^The PBS backup check has no permission to read (?P<l>.+); those backups were not checked",
     "Kontrola záloh PBS nemá oprávnění číst: {l}. Tyto zálohy nezkontrolovala; nejde o selhání záloh.",
     "The PBS backup check has no permission to read {l}; those backups were not checked. This is not a backup failure."),
    (r"^The PBS backup check can read all datastores",
     "Kontrola záloh PBS má přístup ke všem datastorům.",
     "The PBS backup check can read all datastores."),
    (r"PBS backups are stale or missing in (?P<n>\d+) group\(s\): (?P<g>.+)",
     "Zálohy PBS chybí nebo jsou staré ({n} skupin): {g}",
     "PBS backups missing or stale ({n} groups): {g}"),
    (r"Unable to resolve test target domain '(?P<d>[^']+)'",
     "Nefunguje DNS: nepřeloží se {d}.",
     "DNS is not working: {d} does not resolve."),
    (r"System reference clock drift warning",
     "Čas není synchronizovaný (NTP).",
     "The clock is not synchronised (NTP)."),
    (r"Suspicious process activity detected: '(?P<pr>[^']+)' \(PID (?P<pid>\d+)\) running from deleted binary: (?P<b>\S+)",
     "Proces {pr} (PID {pid}) běží ze souboru, který mezitím zmizel: {b}. Bývá to po aktualizaci programu; neznámý proces prověřte.",
     "Process {pr} (PID {pid}) runs from a file that has since been deleted: {b}. Common after a program update; check it if unknown."),
    (r"Suspicious process activity detected: (?P<f>.+)",
     "Podezřelý proces: {f}",
     "Suspicious process: {f}"),
    (r"Userland rootkit suspected! /etc/ld\.so\.preload is active with: (?P<c>.+)",
     "Možný rootkit: /etc/ld.so.preload obsahuje {c}.",
     "Possible rootkit: /etc/ld.so.preload contains {c}."),
    (r"Non-root accounts with UID 0: (?P<u>.+)",
     "Účty s UID 0 kromě roota: {u}.",
     "Accounts with UID 0 besides root: {u}."),
    (r"SUID binaries planted in temp dirs.*?: (?P<f>.+)",
     "SUID soubory v dočasném adresáři: {f}.",
     "SUID files in a temp directory: {f}."),
    (r"New SUID/SGID binaries appeared since baseline: (?P<f>.+)",
     "Nové SUID/SGID soubory: {f}",
     "New SUID/SGID files: {f}"),
    (r"The decoy file cannot work on this host: (?P<f>\S+) is on a file system mounted with noatime, which keeps no access times, and (?P<x>.+?)\. A read.*",
     "Návnada na tomto stroji nemůže fungovat: {f} leží na souborovém systému připojeném s noatime, který nevede časy čtení, a auditní log její čtení nezaznamená. Čtení nikdo neohlásí. Nainstalujte auditd (v kontejneru nepomůže), dejte checks.decoy.path jinam, nebo návnadu vypněte (checks.decoy.enabled: false).",
     "The decoy file cannot work on this host: {f} is on a file system mounted with noatime, which keeps no access times, and {x}. A read will not be noticed. Set checks.decoy.path to a file system without noatime, or switch the decoy off (checks.decoy.enabled: false)."),
    (r"Changes of (?P<f>.+?) are not watched: the agent cannot read them\..*",
     "Změny souborů {f} se nehlídají: agent je nemůže přečíst. Zkontrolujte pomocníka s právy roota (journalctl -u 'sentinel-agent-root@*') a práva souborů.",
     "Changes of {f} are not watched: the agent cannot read them. Check the root helper (journalctl -u 'sentinel-agent-root@*') and the rights of the files."),
    (r"The SUID/SGID scan does not get through all of: (?P<f>.+?)\. There are too many files.*",
     "Kontrola SUID/SGID souborů nestihne projít celé: {f}. Je tam příliš mnoho souborů.",
     "The SUID/SGID scan does not get through all of: {f}. There are too many files."),
    (r"Security settings in the wrong place of the configuration have no effect: (?P<f>.+?)\. They belong.*",
     "Bezpečnostní volby na špatném místě konfigurace nemají žádný účinek: {f}. Patří do checks.security (zkontrolujte odsazení).",
     "Security settings in the wrong place of the configuration have no effect: {f}. They belong to checks.security (look at the indentation)."),
    (r"Web directories cannot be examined, the user of the agent may not read: (?P<f>.+?)\. New scripts.*",
     "Webové adresáře nejde zkontrolovat, uživatel agenta je nesmí číst: {f}. Nové skripty a web shelly tam nejsou vidět.",
     "Web directories cannot be examined, the user of the agent may not read: {f}. New scripts and web shells there are not seen."),
    (r"Storage target '(?P<f>.+?)' does not answer.*",
     "Úložiště {f} neodpovídá (zaseknutý síťový disk?), jeho zaplnění není známé.",
     "Storage {f} does not answer (a hung network mount?), its capacity is not known."),
    (r"Package updates cannot be checked: apt-get ended with an error \(exit code (?P<c>-?\d+)\)\.\s*(?P<e>.*)",
     "Aktualizace balíčků nejde zkontrolovat: apt-get skončil chybou (kód {c}). {e}",
     "Package updates cannot be checked: apt-get ended with an error (exit code {c}). {e}"),
    (r"New kernel module\(s\) loaded since baseline: (?P<m>[^.]+)",
     "Načten nový modul jádra: {m}.",
     "New kernel module loaded: {m}."),
    (r"New member\(s\) added to privilege-granting groups: (?P<m>[^.]+)",
     "Noví členové privilegovaných skupin: {m}.",
     "New members of privileged groups: {m}."),
    (r"Network interface\(s\) in promiscuous mode.*?: (?P<i>.+)",
     "Síťové rozhraní v promiskuitním režimu (odposlech): {i}.",
     "Network interface in promiscuous mode (sniffing): {i}."),
    (r"SSL Certificate target '(?P<c>[^']+)'.*?Days remaining: (?P<d>-?\d+)",
     "Certifikát {c} vyprší za {d} dní.",
     "Certificate {c} expires in {d} days."),
    (r"Defunct process accumulation detected.*?Active Defunct Count: (?P<n>\d+)",
     "Zombie procesů: {n}.",
     "Zombie processes: {n}."),
    (r"UPS '(?P<u>[^']+)' on battery",
     "UPS {u} běží na baterii — výpadek proudu.",
     "UPS {u} is on battery — mains power lost."),
    (r"Disk (?P<p>\S+) will be full in about (?P<d>\d+) days at the current rate \((?P<u>\d+)% used, \+(?P<r>[\d.]+)% per day\)",
     "Disk {p} se při současném tempu zaplní asi za {d} dní (teď {u} %, +{r} % denně).",
     "Disk {p} will be full in about {d} days at the current rate ({u}% now, +{r}% a day)."),
    (r"^(?P<w>.+?) on (?P<d>\S+) grew from (?P<a>\d+) to (?P<b>\d+) in the last 7 days",
     "{w_cs} na {d} za 7 dní přibylo: {a} → {b}. Předzvěst poruchy hardwaru.",
     "{w} on {d} grew from {a} to {b} in 7 days — early sign of hardware failure."),
    (r"Integrity Alert! Critical auth files modified since baseline: (?P<f>[^.]+?)\. Verify",
     "Změnily se soubory s účty: {f}. Ověřte, že šlo o správu účtů.",
     "Account files changed: {f}. Verify it was account administration."),
    (r"Persistence Alert! SSH keys / cron entries changed since baseline: (?P<f>[^.]+?)\. Attackers",
     "Změnily se SSH klíče nebo plánované úlohy: {f}. Ověřte, že ji udělal správce.",
     "SSH keys or scheduled jobs changed: {f}. Verify an administrator made it."),
    (r"Fail2ban blocking (?P<n>[\d-]+) attackers across: (?P<j>[^.]+)",
     "Fail2ban právě blokuje {n} útočníků ({j}).",
     "Fail2ban is blocking {n} attackers ({j})."),
    (r"Kernel status flag is TAINTED \(Value: (?P<v>\d+)\)",
     "Jádro je označené jako „tainted“ (hodnota {v}) — proprietární moduly nebo hlášená chyba hardwaru.",
     "The kernel is tainted (value {v}) — proprietary modules or a reported hardware error."),
    (r"AI processes would be terminated \(rezim dry_run[^)]*\): (?P<p>.+?)\.?$",
     "Nepovolené AI nástroje (jen záznam, nic se neukončilo): {p}.",
     "Unapproved AI tools (record only, nothing was stopped): {p}."),
    (r"AI processes terminated by automatic response: (?P<p>.+?)\.?$",
     "Automatická reakce ukončila AI nástroje: {p}.",
     "Automatic response stopped AI tools: {p}."),
    # ── log detectors and Sentinel's own detectors ──
    # ── Nagios/Icinga check output (generic plugin shapes) ──
    (r"^connect to address (?P<ip>\S+) and port (?P<p>\d+): Connection refused",
     "Služba na {ip}, port {p}, odmítá spojení.",
     "The service on {ip}, port {p}, refuses connections."),
    (r"^CRITICAL - Socket timeout",
     "Kontrola nedostala odpověď (vypršel čas spojení).",
     "The check got no answer (connection timed out)."),
    (r"NFS CRITICAL: (?P<a>\d+) of (?P<b>\d+) mandatory mounts available",
     "Připojeno je jen {a} z {b} povinných NFS svazků.",
     "Only {a} of {b} required NFS mounts are available."),
    (r"^(?P<n>[\w.-]+) (?P<s>drain|down|fail)[*$~#]* (?P<r>.+)",
     "Uzel {n} je ve Slurmu ve stavu {s}: {r}.",
     "Node {n} is in Slurm state {s}: {r}."),
    (r"^CHECK_NRPE: Error - Could not connect to (?P<ip>[^:]+): (?P<e>.+)",
     "Monitoring se nespojil s agentem NRPE na {ip}: {e}.",
     "Monitoring could not reach the NRPE agent on {ip}: {e}."),
    (r"^PING CRITICAL - Packet loss = (?P<p>\d+)%",
     "Stroj neodpovídá na ping (ztráta {p} %).",
     "The host does not answer ping ({p} % loss)."),
    (r"^CRITICAL - load average per CPU: (?P<a>[\d.]+)",
     "Vysoká zátěž: {a} na jedno jádro.",
     "High load: {a} per CPU core."),
    (r"^PROCS CRITICAL: (?P<n>\d+) processes with STATE = Z",
     "Na stroji je {n} zombie procesů.",
     "The host has {n} zombie processes."),
    (r"^SYSTEMD CRITICAL - (?P<u>\S+): (?P<s>\w+)",
     "Jednotka {u} je ve stavu {s}.",
     "Unit {u} is {s}."),
    (r"^CRITICAL - Host Unreachable \((?P<ip>[^)]+)\)",
     "Stroj {ip} je nedostupný.",
     "Host {ip} is unreachable."),
    (r"^NTP CRITICAL: Offset unknown",
     "Nejde zjistit odchylku času (NTP neodpovídá).",
     "The clock offset cannot be determined (NTP not answering)."),
    (r"^CRITICAL: (?P<n>\d+) interface\(s\) down: (?P<i>\S+)",
     "Síťové rozhraní {i} je vypnuté (down).",
     "Network interface {i} is down."),
    (r"^CRITICAL: postfix mailq is (?P<n>\d+)",
     "Ve frontě pošty čeká {n} zpráv.",
     "{n} messages are waiting in the mail queue."),
    (r"^CRITICAL - Plugin timed out",
     "Kontrola nestihla doběhnout (vypršel čas).",
     "The check did not finish in time."),
    (r"^CHECK_NRPE: Error - Could not connect to (?P<ip>[\d.]+)\. Check system logs",
     "Monitoring se nespojil s agentem NRPE na {ip}.",
     "Monitoring could not reach the NRPE agent on {ip}."),
    (r"^NRPE: Call to popen\(\) failed",
     "Agent NRPE nedokázal spustit kontrolu.",
     "The NRPE agent could not run the check."),
    (r"^PROCS CRITICAL: (?P<n>\d+) processes$",
     "Na stroji běží {n} procesů, nad limitem.",
     "{n} processes are running, above the limit."),
    (r"^CRITICAL: Interface (?P<i>\S+) has wrong MTU value set: (?P<a>\d+) instead of (?P<b>\d+)",
     "Rozhraní {i} má MTU {a} místo {b}.",
     "Interface {i} has MTU {a} instead of {b}."),
    (r"^CRITICAL: interfaces reporting incorrect statuses: (?P<i>.+)",
     "Rozhraní hlásí chybný stav: {i}.",
     "Interfaces report a wrong state: {i}."),
    (r"^SNMP CRITICAL - (?P<m>\S+) \*(?P<v>[^*]+)\*",
     "Hodnota {m} je mimo rozsah: {v}.",
     "Value {m} is out of range: {v}."),
    (r"^CRITICAL: lustre filesystem not available",
     "Souborový systém Lustre není dostupný.",
     "The Lustre filesystem is not available."),
    (r"^SMC CRITICAL - (?P<a>\d+) of (?P<b>\d+) sensors on (?P<h>\S+) need attention",
     "{a} z {b} čidel na {h} hlásí problém.",
     "{a} of {b} sensors on {h} need attention."),
    (r"^ILO2_HEALTH CRITICAL - (?P<r>.+)",
     "Hardware podle iLO hlásí problém: {r}",
     "Hardware reports a problem via iLO: {r}"),
    (r"^CRITICAL - At least one run failed in last (?P<n>\d+) minutes",
     "Za posledních {n} minut selhal aspoň jeden běh.",
     "At least one run failed in the last {n} minutes."),
    (r"^CRITICAL: (?P<n>\S+) state is not running",
     "Kontejner {n} neběží.",
     "Container {n} is not running."),
    (r"^HTTP CRITICAL(?: -|:) (?:Invalid HTTP response received from host on port \d+: )?HTTP/[\d.]+ (?P<c>\d{3}) (?P<t>[A-Za-z -]+?)(?: -|$)",
     "Web vrací chybu {c} ({t}).",
     "The web returns error {c} ({t})."),
    (r"^CRITICAL: Interface (?P<i>\S+) is down",
     "Síťové rozhraní {i} je vypnuté (down).",
     "Network interface {i} is down."),
    (r"^CRITICAL: Bonding interface (?P<i>\S+) .*is down",
     "Agregované rozhraní {i} je vypnuté (down).",
     "Bonded interface {i} is down."),
    (r"^CRITICAL: Could not write in (?P<p>\S+) in (?P<n>\d+) sec",
     "Do {p} nejde zapisovat ani za {n} s — svazek nejspíš visí.",
     "Cannot write to {p} within {n} s — the mount is probably stale."),
    (r"^CRITICAL: (?P<p>\S+): SFP Send and Receive Error",
     "Port {p} hlásí chyby přenosu (SFP).",
     "Port {p} reports transfer errors (SFP)."),
    (r"^DISK CRITICAL - (?P<r>.+)",
     "Kritický stav disku: {r}",
     "Disk critical: {r}"),
    # ── Sentinel log detectors ──
    (r"^Security: Port list changed on (?P<h>\S+)\. Added: (?P<a>[\d,]+)",
     "Na {h} se otevřely nové síťové porty: {a}.",
     "New network ports opened on {h}: {a}."),
    (r"^Security: Port list changed on (?P<h>\S+)\. Removed: (?P<a>[\d,]+)",
     "Na {h} se zavřely síťové porty: {a}.",
     "Network ports closed on {h}: {a}."),
    (r"^Podpeti nebo vypadek v siti \((?P<v>[\d.]+) V\): (?P<e>.+)",
     "Nízké napětí nebo výpadek v síti: {v} V ({e}).",
     "Low voltage or power outage: {v} V ({e})."),
    (r"^Dostupna aktualizace: (?P<n>.+)",
     "Dostupná aktualizace: {n}.",
     "Update available: {n}."),
    (r"^Systemd service failed: (?P<s>\S+) on (?P<h>\S+)",
     "Na {h} selhala služba {s}. Zjistit příčinu: systemctl status {s}.",
     "Service {s} failed on {h}. Find out why: systemctl status {s}."),
    (r"^Local disk capacity warning on (?P<p>\S+): (?P<n>\d+)% used",
     "Disk {p} je zaplněný na {n} %.",
     "Disk {p} is {n} % full."),
    (r"^Critical: Node (?P<h>\S+) is unreachable via ICMP",
     "Stroj {h} neodpovídá na ping.",
     "Host {h} does not answer ping."),
    (r"^Server (?P<h>\S+) se necekane probudil",
     "Stroj {h} je zase dostupný.",
     "Host {h} is reachable again."),
    (r"^System reboot required",
     "Je potřeba restart systému (čekají aktualizace jádra nebo knihoven).",
     "A system reboot is required (kernel or library updates are pending)."),
    (r"^Warning: High temperature: (?P<t>[\d.]+)C",
     "Vysoká teplota: {t} °C.",
     "High temperature: {t} °C."),
    (r"^High brute-force pressure detected\. Fail2ban actively blocking (?P<n>\d+) attackers",
     "Silný tlak na přihlášení: fail2ban právě blokuje {n} útočníků.",
     "Heavy login pressure: fail2ban is blocking {n} attackers right now."),
    (r"(?:OOM Killer invoked: |kernel: ).*?Killed process (?P<pid>\d+) \((?P<p>[^)]+)\)",
     "Došla paměť: jádro ukončilo proces {p} (PID {pid}).",
     "Out of memory: the kernel killed process {p} (PID {pid})."),
    (r"^CRITICAL: OOM Killer invoked: (?:\(\d+x událostí\) Poslední: )?(?P<l>.+)",
     "Došla paměť, jádro ukončuje procesy: {l}",
     "Out of memory, the kernel is killing processes: {l}"),
    (r"^CRITICAL: Kernel event: (?:\(\d+x událostí\) Poslední: )?(?P<l>.+)",
     "Vážná chyba jádra: {l}",
     "Serious kernel error: {l}"),
    (r"^Firewall ruleset changed(?: \((?P<t>\w+)\))?[.:] *(?P<l>.*)",
     "Změnila se pravidla firewallu. {l}",
     "The firewall rules changed. {l}"),
    (r"^Routing table changed\. *(?P<l>.*)",
     "Změnilo se směrování. {l}",
     "The routing changed. {l}"),
    (r"^DNS configuration changed\. *(?P<l>.*)",
     "Změnilo se nastavení DNS. {l}",
     "The DNS settings changed. {l}"),
    (r"^NEW host (?P<ip>\S+) \([^)]*\) ports=(?P<p>\S+)",
     "V síti se objevil nový stroj {ip} (otevřené porty: {p_cs}).",
     "A new host appeared on the network: {ip} (open ports: {p_en})."),
    (r"^Filesystem\(s\) remounted READ-ONLY[^:]*: (?P<m>.+)",
     "Souborový systém {m} se přepnul jen pro čtení — disk nebo SD karta nejspíš selhává.",
     "Filesystem {m} was remounted read-only — the disk or SD card is probably failing."),
    (r"^Nenačetlo se (?P<n>\d+) z (?P<m>\d+) detektorů z config\.yaml: (?P<s>[^.]+)\.",
     "Nenačetlo se {n} z {m} detektorů: {s}. Logy, které mají na starost, nikdo nezpracovává.",
     "{n} of {m} detectors failed to load: {s}. Nobody processes the logs they are responsible for."),
    (r"^Persistence Alert! SSH keys / cron entries changed since baseline: (?P<f>.+?)\. Attackers",
     "Změnil se soubor, kterým se útočník může na stroji uchytit (SSH klíče, cron): {f}. Ověřte, že změna byla oprávněná.",
     "A file an attacker could use to persist changed (SSH keys, cron): {f}. Verify the change was legitimate."),
    (r"^Checks paused after repeatedly failing or running too slow: (?P<c>.+?)\. The other checks carry on",
     "Kontroly agenta jsou pozastavené, protože opakovaně selhaly nebo běžely příliš dlouho: {c}. Ostatní kontroly běží dál a pozastavené se po čase zkusí znovu.",
     "Agent checks are paused because they repeatedly failed or ran too slow: {c}. The other checks carry on and the paused ones are tried again after a while."),
    (r"^The local record of the agent's reactions \((?P<p>[^)]+)\) was tampered with or damaged: (?P<w>.+)\.$",
     "Místní záznam reakcí agenta ({p}) byl změněn nebo poškozen: {w}. Někdo mohl zakrývat stopy; porovnejte s hlášeními reakcí na serveru.",
     "The local record of the agent's reactions ({p}) was tampered with or damaged: {w}. Someone may be covering tracks; compare with the reaction reports on the server."),
    (r"^The agent is being traced \(ptrace\) by PID (?P<p>\d+) \((?P<n>[^)]*)\)",
     "K agentovi je připojen jiný proces přes ptrace (PID {p}, {n}): někdo čte nebo mění jeho paměť. Zjistěte, co to je; u ladění správcem to je očekávané, jinak jde o útok na monitoring.",
     "Another process is attached to the agent with ptrace (PID {p}, {n}): someone is reading or changing its memory. Find out what it is; expected during debugging by an administrator, otherwise an attack on the monitoring."),
    (r"^Executable code from a writable or deleted location is mapped into the agent: (?P<f>.+?)(?: \.\.\.)?\.$",
     "V agentovi je namapovaný spustitelný kód z místa, kam smí zapisovat běžný uživatel, nebo ze smazaného souboru: {f}. Může jít o vložení kódu do agenta.",
     "Executable code from a place a normal user can write to, or from a deleted file, is mapped into the agent: {f}. This may be code injected into the agent."),
    (r"^The agent was started with LD_PRELOAD=(?P<v>.+)\.$",
     "Agent byl spuštěn s LD_PRELOAD={v}: knihovna se vloží do každého jeho volání. Zkontrolujte jednotku a prostředí služby.",
     "The agent was started with LD_PRELOAD={v}: that library is loaded into every call it makes. Check the unit and the service environment."),
    (r"^The agent configuration, which holds the token, was read by another program: (?P<w>.+?)\. If that was not you",
     "Konfiguraci agenta, která obsahuje token, přečetl jiný program: {w}. Pokud to nebyli vy ani vaše automatizace, považujte token za odcizený a vyměňte ho.",
     "The agent configuration, which holds the token, was read by another program: {w}. If that was not you or your automation, treat the token as stolen and rotate it."),
    (r"^Log files that record logins were truncated or removed \(covering tracks\?\): (?P<f>.+)\.$",
     "Soubory s logy přihlášení byly zkráceny nebo odstraněny (zahlazování stop?): {f}. Zkontrolujte, kdo byl v tu dobu přihlášen, a porovnejte se záznamy na serveru.",
     "Log files that record logins were truncated or removed (covering tracks?): {f}. Check who was logged in at that time and compare with the records on the server."),
    (r"^A logging service that was running is stopped or disabled: (?P<s>.+)\.$",
     "Logovací služba, která dřív běžela, je zastavená nebo zakázaná: {s}. Pokud to nebyla plánovaná změna, někdo vypíná záznam událostí.",
     "A logging service that was running is stopped or disabled: {s}. Unless that was a planned change, someone is switching off event recording."),
    (r"^Agent proposes (?P<n>\d+) reaction\(s\) waiting for approval: (?P<s>.+)\.$",
     "Agent navrhuje reakce ({n}), které čekají na schválení: {s}. Rozhodněte v okně „Reakce čekající na schválení“; bez vašeho souhlasu se nic neprovede.",
     "The agent proposes reactions ({n}) waiting for approval: {s}. Decide in the window \"Reactions waiting for approval\"; nothing is run without your consent."),
    (r"^Approval of account locking is not verified by the root helper: there is no public key at (?P<p>\S+)\. Copy it from the Sentinel server\.$",
     "Root pomocník neověřuje schválení zámku účtu: chybí veřejný klíč {p}. Zkopírujte ho ze serveru Sentinelu.",
     "The root helper does not verify the approval of an account lock: there is no public key at {p}. Copy it from the Sentinel server."),
    (r"^Approved account locks are refused: the public key (?P<p>\S+) (?P<w>.+)\.$",
     "Schválené zámky účtů se odmítají: veřejný klíč {p} nelze použít ({w}).",
     "Approved account locks are refused: the public key {p} {w}."),
    (r"^Approved reaction was carried out \((?P<t>[^)]+)\)\.$",
     "Schválená reakce byla provedena ({t}).",
     "The approved reaction was carried out ({t})."),
    (r"^Approved reaction was not carried out \((?P<t>[^)]+)\): (?P<r>.+)\.$",
     "Schválená reakce nebyla provedena ({t}): {r}.",
     "The approved reaction was not carried out ({t}): {r}."),
    (r"^The agent could not reach the server and dropped (?P<n>\d+) event\(s\) \(the offline buffer holds only (?P<m>\d+)\); last loss at (?P<t>[\d: -]+)\. Evidence",
     "Agent se nemohl spojit se serverem a zahodil {n} událostí (paměť na neodeslané pojme jen {m}); poslední ztráta {t}. Důkazy z té doby chybí.",
     "The agent could not reach the server and dropped {n} event(s) (the offline buffer holds only {m}); last loss at {t}. Evidence from that period is missing."),
    (r"^The clock of this machine is about (?P<n>\d+) minutes behind Sentinel's time\. The agent signs with the corrected time, but the machine's own time is wrong: check NTP\.$",
     "Hodiny tohoto stroje jdou pozadu za časem Sentinelu o asi {n} min. Agent podepisuje opraveným časem, ale vlastní čas stroje je špatný: zkontrolujte NTP.",
     "The clock of this machine is about {n} minutes behind Sentinel's time. The agent signs with the corrected time, but the machine's own time is wrong: check NTP."),
    (r"^The clock of this machine is about (?P<n>\d+) minutes ahead of Sentinel's time\. The agent signs with the corrected time, but the machine's own time is wrong: check NTP\.$",
     "Hodiny tohoto stroje předbíhají čas Sentinelu o asi {n} min. Agent podepisuje opraveným časem, ale vlastní čas stroje je špatný: zkontrolujte NTP.",
     "The clock of this machine is about {n} minutes ahead of Sentinel's time. The agent signs with the corrected time, but the machine's own time is wrong: check NTP."),
    (r"^Agent updated from (?P<a>\S+) to (?P<b>\S+): the first cycle ran (?P<n>\d+) checks, (?P<m>\d+) failed: (?P<c>.+)$",
     "Agent byl aktualizován z verze {a} na {b}: první cyklus spustil {n} kontrol, {m} selhalo: {c}. Zkontrolujte log agenta.",
     "Agent updated from {a} to {b}: the first cycle ran {n} checks, {m} failed: {c}. Check the agent log."),
    (r"^Agent updated from (?P<a>\S+) to (?P<b>\S+): the first cycle ran (?P<n>\d+) checks, 0 failed$",
     "Agent byl aktualizován z verze {a} na {b}: první cyklus spustil {n} kontrol, všechny proběhly.",
     "Agent updated from {a} to {b}: the first cycle ran {n} checks, all of them ran."),
    (r"^The agent has not reached Sentinel by its first route \((?P<a>[^)]+)\) for more than an hour; it uses route (?P<n>\d+) of (?P<m>\d+) \((?P<b>[^)]+)\)\.$",
     "Agent se už déle než hodinu nedostal k Sentinelu první cestou ({a}); hlásí se cestou {n} z {m} ({b}).",
     "The agent has not reached Sentinel by its first route ({a}) for more than an hour; it uses route {n} of {m} ({b})."),
    (r"^The connection to Sentinel is not protected: the certificate of the server is not verified \(verify_tls: false\); the token is sent unencrypted \(allow_insecure_http\)\.$",
     "Spojení se Sentinelem není chráněné: certifikát serveru se neověřuje (verify_tls: false); token se posílá nešifrovaně (allow_insecure_http).",
     "The connection to Sentinel is not protected: the certificate of the server is not verified (verify_tls: false); the token is sent unencrypted (allow_insecure_http)."),
    (r"^The connection to Sentinel is not protected: the certificate of the server is not verified \(verify_tls: false\)\.$",
     "Spojení se Sentinelem není chráněné: certifikát serveru se neověřuje (verify_tls: false).",
     "The connection to Sentinel is not protected: the certificate of the server is not verified (verify_tls: false)."),
    (r"^The connection to Sentinel is not protected: the token is sent unencrypted \(allow_insecure_http\)\.$",
     "Spojení se Sentinelem není chráněné: token se posílá nešifrovaně (allow_insecure_http).",
     "The connection to Sentinel is not protected: the token is sent unencrypted (allow_insecure_http)."),
    (r"^The connection to Sentinel is protected\.$",
     "Spojení se Sentinelem je chráněné.",
     "The connection to Sentinel is protected."),
    (r"^The state file of the agent could not be read \((?P<w>.+)\): it started with new baselines, so changes made "
     r"before are not seen\. Look at why the file was damaged\.$",
     "Stavový soubor agenta nešel přečíst ({w}): agent začal s novými výchozími stavy, takže dřívější změny neuvidí. Zjistěte, proč se soubor poškodil.",
     "The state file of the agent could not be read ({w}): it started with new baselines, so changes made before are not seen. Look at why the file was damaged."),
    (r"^The state file of the agent is read again\.$",
     "Stavový soubor agenta se zase čte.",
     "The state file of the agent is read again."),
    # Sentinel Proxy
    (r"^(?P<n>\d+) stored requests wait \((?P<m>\d+) KB, (?P<p>\d+%) of the limit\)\. The server does not take them: (?P<pw>.+)\.$",
     "Uložená hlášení čekající na doručení: {n} ({m} KB, {p} limitu). Sentinel je nepřijímá: {pw_cs}.",
     "Stored reports waiting for delivery: {n} ({m} KB, {p} of the limit). Sentinel does not take them: {pw_en}."),
    (r"^(?P<n>\d+) stored requests wait \((?P<m>\d+) KB, (?P<p>\d+%) of the limit\)\.$",
     "Uložená hlášení čekající na doručení: {n} ({m} KB, {p} limitu). Až se fronta naplní, další hlášení proxy neuloží.",
     "Stored reports waiting for delivery: {n} ({m} KB, {p} of the limit). When the queue is full, the proxy stores no more."),
    (r"^Reports of agents were lost: (?P<pr>.+)\. The last one (?P<t>[\d: -]+ UTC)\.$",
     "Proxy ztratila hlášení agentů: {pr_cs}. Naposledy {t}.",
     "The proxy lost reports of agents: {pr_en}. The last one {t}."),
    (r"^The server was unreachable from (?P<a>[\d: -]+ UTC) to (?P<b>[\d: -]+ UTC)\.$",
     "Proxy neměla spojení se Sentinelem {ab_cs}.",
     "The proxy had no connection to Sentinel for {ab_en}."),
    (r"^The certificate of the (?P<l>proxy|server) ends (?P<t>[\d: -]+ UTC), days left: (?P<n>-?\d+)\."
     r"(?P<d> The file on the disk is newer: restart sentinel-proxy\.)?$",
     "Certifikát {l_cs} platí do {t} (zbývá dní: {n}). Pak se přes proxy nikdo nepřipojí.{d_cs}",
     "The certificate of {l_en} is valid until {t} (days left: {n}). After that nobody connects through the proxy.{d}"),
    (r"^Requests refused in the last hour: (?P<pr>.+)\. The log names the addresses\.$",
     "Proxy za poslední hodinu odmítla požadavky: {pr_cs}. Adresy jsou v jejím logu.",
     "The proxy refused requests in the last hour: {pr_en}. The addresses are in its log."),
    (r"^The decoy key from host (?P<h>\S+) was used from (?P<ip>\S+): somebody read that file\.$",
     "Návnadový klíč ze stroje {h} byl použit z adresy {ip}: někdo ten soubor přečetl. Přečíst ho může jen root, zkontrolujte stroj {h} i {ip}.",
     "The decoy key from host {h} was used from {ip}: somebody read that file. Only root can read it, so check both {h} and {ip}."),
    (r"^An attacker took the bait and is playing the decoy game \(first seen from (?P<ip>\S+)\)\.$",
     "Útočník se chytil na návnadu a hraje hru v pasti (poprvé z adresy {ip}). Nic neotevřel ani nespustil, jen ztrácí čas.",
     "An attacker took the bait and is playing the decoy game (first seen from {ip}). Nothing was opened or run, they are only losing time."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+? Audit log: (?P<who>.+)\.$",
     "Návnadový soubor {p} byl {d} přečten. Četl: {who}. K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. Read by: {who}. It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+? Who read it is unknown: no audit watch.+$",
     "Návnadový soubor {p} byl {d} přečten. Kdo ho četl, se neví: na stroji chybí auditd nebo neběží či je zamčený. K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. Who read it is unknown: auditd is missing, stopped or locked on this host. It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+? Who read it is not visible inside a container: .+$",
     "Návnadový soubor {p} byl {d} přečten. Kdo ho četl, uvnitř kontejneru není vidět: audit log patří hostiteli. Na Proxmox hostiteli s auditním pravidlem pro tuto návnadu nahlásí čtenáře agent hostitele. K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. Who read it is not visible inside a container: the audit log belongs to its host. On a Proxmox host with an audit rule for this decoy, the agent of the host reports the reader. It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+? Who read it is unknown: the audit log.+ Check that auditd is really writing \(.+$",
     "Návnadový soubor {p} byl {d} přečten. Kdo ho četl, se neví: audit log o přístupu nemá záznam. Ověřte, že auditd opravdu zapisuje (čas nejnovějšího záznamu v jeho logu). K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. Who read it is unknown: the audit log has no record of the access. Check that auditd is really writing (the time of the newest entry in its log). It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+? Who read it is unknown: the audit log.+$",
     "Návnadový soubor {p} byl {d} přečten. Kdo ho četl, se neví: audit log o přístupu nemá záznam. K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. Who read it is unknown: the audit log has no record of the access. It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The decoy file (?P<p>\S+) was read on (?P<d>\d{4}-\d\d-\d\d(?: \d\d:\d\d)?)\. It serves no purpose.+$",
     "Návnadový soubor {p} byl {d} přečten. K ničemu neslouží a otevřít ho může jen root: zjistěte, kdo tam byl (pokud ho čte záloha nebo antivir, nastavte výjimku nebo checks.decoy.enabled: false).",
     "The decoy file {p} was read on {d}. It serves no purpose and only root can open it: check who was there (a backup or antivirus scan reading it needs an exception or checks.decoy.enabled: false)."),
    (r"^The last Alert backup cannot be restored: (?P<d>.+)$",
     "Poslední záloha Alertu nejde obnovit: {d}. Záloha se tedy nedá použít; zkontrolujte místo na disku a složku záloh Alertu a vyžádejte novou zálohu v nastavení.",
     "The last Alert backup cannot be restored: {d}. It cannot be used; check the disk space and Alert's backup folder and make a new backup in the settings."),
    (r"^Alert backup was not written: (?P<d>.+)$",
     "Záloha Alertu nevznikla: {d}. Zkontrolujte místo na disku, složku záloh Alertu a klíč záloh (backup_public_key) a vyžádejte novou zálohu v nastavení.",
     "Alert backup was not written: {d}. Check the disk space, Alert's backup folder and the backup key (backup_public_key) and make a new backup in the settings."),
    (r"^GeoLite2 database missing or older than (?P<n>\d+) days: (?P<d>.+)$",
     "Databáze GeoLite2 chybí nebo je starší než {n} dní: {d}. Stáhněte ji z MaxMind a vložte do data/ Alertu, jinak bude mapa útoků a pravidla zemí a ASN pracovat se zastaralými údaji.",
     "GeoLite2 database missing or older than {n} days: {d}. Download it from MaxMind and place it in Alert's data/ directory, otherwise the attack map and the country and ASN rules work with outdated data."),
    (r"^A remote session comes from (?P<a>.+?), which nothing protects from the ban of failed logins\. Add its network to checks\.security\.auto_response\.protected_networks, otherwise a mistyped password can lock you out\.$",
     "Vzdálené přihlášení přichází z {a}, které nic nechrání před blokací neúspěšných přihlášení. Přidejte jeho síť do checks.security.auto_response.protected_networks, jinak vás překlep v hesle může zamknout venku.",
     "A remote session comes from {a}, which nothing protects from the ban of failed logins. Add its network to checks.security.auto_response.protected_networks, otherwise a mistyped password can lock you out."),
    (r"^Services restarted by systemd (?P<n>\d+) or more times: (?P<u>.+)$",
     "Služby, které systemd restartoval {n}krát nebo víckrát: {u}. Zjistěte příčinu: systemctl status <služba>, journalctl -u <služba>.",
     "Services restarted by systemd {n} or more times: {u}. Find the cause: systemctl status <service>, journalctl -u <service>."),
    (r"^Backup is stale or missing in (?P<n>\d+) repository\(ies\): (?P<r>.+)$",
     "Záloha je zastaralá nebo chybí v {n} repozitářích: {r}. Zkontrolujte, zda záložní úloha běží (cron, časovač) a zda je cílové úložiště dostupné.",
     "Backup is stale or missing in {n} repository(ies): {r}. Check that the backup job runs (cron, timer) and that the target storage is reachable."),
    (r"^Containers with excessive privileges: (?P<c>.+)$",
     "Kontejnery s nadměrnými oprávněními: {c}. Privilegovaný kontejner nebo přístup k socketu kontejnerů je prakticky root na hostiteli; odeberte oprávnění, nebo kontejner uveďte v `allow`.",
     "Containers with excessive privileges: {c}. A privileged container or access to the container socket is effectively root on the host; remove the privilege, or list the container in `allow`."),
    (r"^Files of the agent package were changed outside the package manager \((?P<n>\d+)\): (?P<f>.+?)(?: \.\.\.)?\. Reinstall",
     "Soubory balíčku agenta byly změněny mimo správce balíčků ({n}): {f}. Přeinstalujte balíček a hledejte příčinu; někdo mohl agenta podvrhnout.",
     "Agent package files were changed outside the package manager ({n}): {f}. Reinstall the package and look for the cause; someone may have tampered with the agent."),
    (r"^The agent configuration changed at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(keys: (?P<k>.+?)\)\. Check that",
     "Konfigurace agenta se změnila v {t} (klíče: {k}). Ověřte, že změnu udělali vy nebo vaše automatizace; hodnoty se neposílají.",
     "The agent configuration changed at {t} (keys: {k}). Check that the change was made by you or your automation; values are not reported."),
    (r"^The agent configuration (?P<p>\S+) has mode (?P<m>\d+): it holds the token",
     "Konfigurace agenta {p} má oprávnění {m}: obsahuje token a nesmí být čitelná pro ostatní uživatele (chmod 600).",
     "The agent configuration {p} has mode {m}: it holds the token and must not be readable by other users (chmod 600)."),
    (r"^The Sentinel packages on this machine have all their services need\.$",
     "Balíčky Sentinelu na tomto stroji mají vše, co jejich služby potřebují.",
     "The Sentinel packages on this machine have all their services need."),
    (r"^The package could not give its service all it needs: (?P<s>.+)\. Correct the cause and install the package again\.$",
     "Balíček nemohl dát své službě vše, co potřebuje: {s}. Odstraňte příčinu a balíček nainstalujte znovu.",
     "The package could not give its service all it needs: {s}. Correct the cause and install the package again."),
    (r"^The agent's systemd unit has lost protection or was changed: (?P<s>.+)\.$",
     "Jednotka agenta přišla o ochranu nebo se změnila: {s}.",
     "The agent's systemd unit has lost protection or was changed: {s}."),
    (r"^The agent that started at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) did not stop cleanly \(crash, SIGKILL, watchdog or power loss\)\.(?: Automatic restarts by systemd since the service was started: (?P<n>\d+)\.)?",
     "Agent spuštěný v {t} neskončil čistě (pád, SIGKILL, watchdog nebo výpadek proudu). Pokud se to opakuje, něco agenta zabíjí.",
     "The agent that started at {t} did not stop cleanly (crash, SIGKILL, watchdog or power loss). If it repeats, something is killing the agent."),
    (r"^The agent was stopped and started again by hand at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(no package manager was running\)\. Logged in at that moment: (?P<w>.+)\.$",
     "Agent byl ručně zastaven a znovu spuštěn v {t} (žádný správce balíčků neběžel). V tu chvíli byl přihlášen: {w}.",
     "The agent was stopped and started again by hand at {t} (no package manager was running). Logged in at that moment: {w}."),
    (r"^The agent was restarted by a package update at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(version (?P<a>\S+) to (?P<b>\S+)\)\.$",
     "Agent byl restartován aktualizací balíčku v {t} (verze {a} na {b}).",
     "The agent was restarted by a package update at {t} (version {a} to {b})."),
    (r"^The agent was restarted by a package manager at (?P<t>\d{4}-\d\d-\d\d \d\d:\d\d) \(version (?P<v>\S+)\)\.$",
     "Agent byl restartován správcem balíčků v {t} (verze {v}).",
     "The agent was restarted by a package manager at {t} (version {v})."),
    (r"^Agent check cycle is slower than the limit \((?P<l>\d+) s\); slowest checks: (?P<k>[^.]+)\.(?: Last cycle (?P<c>\d+) s)?",
     "Cyklus kontrol agenta trvá déle než limit ({l} s, naposledy {c} s); nejpomalejší: {k}. Server ho mezi odesláními vidí jako bez spojení.",
     "Agent check cycle is slower than the limit ({l} s, last {c} s); slowest: {k}. Between pushes the server sees it as offline."),
    (r"^Agent check cycle is back within the limit",
     "Cyklus kontrol agenta je zase v limitu.",
     "Agent check cycle is back within the limit."),
    (r"^Insecure installation \[initial_password\]: (?P<f>.+)$",
     "Není nastavené heslo webu, používá se náhodné počáteční heslo ze souboru {f} (čte ho jen root). Nastavte web.password_hash v config.yaml a službu restartujte; soubor se pak smaže.",
     "No web password is configured; the random initial password from {f} (readable by root only) is in use. Set web.password_hash in config.yaml and restart; the file is then removed."),
    (r"^Insecure installation \[weak_secret_key\]: (?P<f>.+)$",
     "Hodnota web.secret_key v config.yaml je vzorová nebo příliš krátká, proto se nepoužívá. Relace podepisuje vygenerovaný klíč ze souboru {f}. Řádek smažte, nebo nastavte náhodnou hodnotu aspoň o 32 znacích.",
     "The web.secret_key in config.yaml is the example value or too short, so it is not used. Sessions are signed with the generated key from {f}. Delete the line, or set a random value of at least 32 characters."),
    (r"^Insecure installation \[plaintext_password\]: (?P<f>.+)$",
     "Heslo účtu {f} je v config.yaml uložené čitelně. Uložte bcrypt otisk jako web.password_hash: python3 -c \"import bcrypt,getpass;print(bcrypt.hashpw(getpass.getpass().encode(),bcrypt.gensalt()).decode())\" a řádek web.password smažte.",
     "The password of account {f} is stored readable in config.yaml. Store a bcrypt hash as web.password_hash: python3 -c \"import bcrypt,getpass;print(bcrypt.hashpw(getpass.getpass().encode(),bcrypt.gensalt()).decode())\" and delete the web.password line."),
    (r"^Insecure installation \[plain_http\]: (?P<f>.+)$",
     "Webové rozhraní ({f}) je dostupné po síti přes holé HTTP: přihlášení a cookie čte každý na síti. Zapněte HTTPS (příkaz sentinel-tls, pak sekce https v config.yaml), nebo nastavte web.host na 127.0.0.1 a dejte před něj reverzní proxy s TLS.",
     "The web interface ({f}) is reachable over plain HTTP: logins and cookies can be read by anyone on the network. Enable HTTPS (the sentinel-tls command, then the https section of config.yaml), or set web.host to 127.0.0.1 and put a TLS reverse proxy in front."),
    (r"^Insecure installation \[config_readable\]: (?P<f>.+)$",
     "Konfigurace čitelná pro všechny uživatele stroje: {f}. Obsahuje hesla a tokeny. Spusťte chmod 640 a nastavte skupinu služby.",
     "The configuration is readable by every user of the machine: {f}. It holds passwords and tokens. Run chmod 640 and set the service group."),
    (r"^Insecure installation \[secret_files\]: (?P<f>.+)$",
     "Soubory s tajemstvími jsou přístupné dalším uživatelům: {f}. Spusťte chmod 600 na každý z nich.",
     "Secret files are accessible to other users: {f}. Run chmod 600 on each."),
    (r"^Insecure installation \[data_dir_open\]: (?P<f>.+)$",
     "Datový adresář je otevřený ostatním uživatelům: {f}. Obsahuje databáze. Spusťte chmod 750 (nebo 700).",
     "The data directory is open to other users: {f}. It holds the databases. Run chmod 750 (or 700)."),
    (r"^Insecure installation \[db_readable\]: (?P<f>.+)$",
     "Databáze nebo zálohy přečte kterýkoli uživatel stroje: {f}. Obsahují nálezy, účty a tokeny. Spusťte chmod 640 (u záloh 600).",
     "Databases or backups are readable by every user of the machine: {f}. They hold findings, accounts and tokens. Run chmod 640 (600 for backups)."),
    (r"^Insecure installation \[ssh_key_open\]: (?P<f>.+)$",
     "Soukromý SSH klíč Sentinelu je přístupný dalším uživatelům: {f}. Spusťte chmod 600.",
     "The private SSH key of Sentinel is accessible to other users: {f}. Run chmod 600."),
    (r"^Insecure installation \[ldap_plain\]: (?P<f>.+)$",
     "Přihlášení přes LDAP ({f}) jde po síti nešifrovaně. Použijte ldaps:// nebo ldap.use_ssl: true.",
     "LDAP login ({f}) goes over the network unencrypted. Use ldaps:// or ldap.use_ssl: true."),
    (r"^Sentinel health \[config_not_loaded\]: (?P<f>.+)$",
     "Uložená konfigurace se nenačetla, platí předchozí: {f}. Opravte config.yaml (kontrola: python -m sentinel --check-config); po uložení se načte znovu.",
     "The saved configuration was not loaded, the previous one is in use: {f}. Fix config.yaml (check: python -m sentinel --check-config); it is loaded again when saved."),
    (r"^Sentinel health \[disk_low\]: (?P<f>.+)$",
     "Na disku databází zbývá málo místa: {f}. Při zaplnění přestane Sentinel ukládat nálezy. Uvolněte místo, zkraťte retenci (okno Zálohy a retence) nebo disk zvětšete.",
     "The disk of the databases is running out of space: {f}. When it is full Sentinel cannot store findings. Free space, shorten the retention (Backups and retention window) or enlarge the disk."),
    (r"^Sentinel health \[db_large\]: (?P<f>.+)$",
     "Databáze je velká: {f}. Zkraťte retenci telemetrie a nálezů (okno Zálohy a retence) a zvažte VACUUM.",
     "A database is large: {f}. Shorten the retention of telemetry and findings (Backups and retention window) and consider VACUUM."),
    (r"^Sentinel health \[wal_large\]: (?P<f>.+)$",
     "Write-ahead log je neobvykle velký: {f}. Obvykle ho drží dlouho otevřené čtení; restart služby ho ořízne, pokud se vrací, hledejte zaseklou úlohu.",
     "The write-ahead log is unusually large: {f}. A long-running read usually holds it; a restart of the service trims it, if it comes back look for a stuck task."),
    (r"^Sentinel health \[db_integrity\]: (?P<f>.+)$",
     "Kontrola integrity databáze selhala: {f}. Databáze je poškozená: obnovte ji ze zálohy (python -m sentinel --restore-backup) a zjistěte příčinu (disk, vypnutí napájení).",
     "The database integrity check failed: {f}. The database is damaged: restore it from a backup (python -m sentinel --restore-backup) and find the cause (disk, power loss)."),
    (r"^Sentinel health \[backup_old\]: (?P<f>.+)$",
     "Zálohy jsou zastaralé: {f}. Podívejte se do logu na chybu zálohování a v okně Zálohy a retence vytvořte zálohu ručně.",
     "Backups are out of date: {f}. Look for a backup error in the log and make one by hand in the Backups and retention window."),
    (r"^Sentinel health \[backup_unverified\]: (?P<f>.+)$",
     "Nejnovější záloha neprošla kontrolou: {f}. Záloha, ze které nejde obnovit, nemá cenu: vytvořte novou v okně Zálohy a retence a zjistěte, proč se poškodila (disk, místo).",
     "The newest backup failed its check: {f}. A backup that cannot be restored is worth nothing: make a new one in the Backups and retention window and find out why it was damaged (disk, space)."),
    (r"^Sentinel health \[backup_failed\]: (?P<f>.+)$",
     "Záloha nevznikla: {f}. Dokud se to nespraví, další záloha nebude; nešifrovaná se místo ní nevytvoří. Opravte příčinu a vytvořte zálohu v okně Zálohy a retence.",
     "The backup was not made: {f}. There will be no other until this is fixed; no unencrypted one is made instead. Fix the cause and make a backup in the Backups and retention window."),
    (r"^Sentinel health \[backup_plain\]: (?P<f>.+)$",
     "Zálohy nejsou šifrované: {f}. Zálohování běží jako dosud. Klíč vyrobí příkaz python -m sentinel --new-backup-key; postup je v dokumentaci, Zálohy a retence.",
     "Backups are not encrypted: {f}. They are made as before. The command python -m sentinel --new-backup-key makes the key; the steps are in the documentation, Backups and Retention."),
    (r"^Sentinel health \[audit_chain\]: (?P<f>.+)$",
     "Řetěz auditu je porušený: {f}. Někdo záznam změnil nebo smazal, nebo se poškodil soubor auditu. Okno Audit ukáže, od kterého záznamu; porovnejte s kontrolním bodem v logu aplikace.",
     "The audit chain is broken: {f}. A record was changed or removed, or the audit file is damaged. The Audit window shows from which record; compare with the checkpoint in the application log."),
    (r"^Sentinel health \[vuln_data_old\]: (?P<f>.+)$",
     "Data o zranitelnostech jsou zastaralá: {f}. Zkontrolujte, že server dosáhne na osv-vulnerabilities.storage.googleapis.com, cisa.gov a epss.empiricalsecurity.com, nebo data aktualizujte v okně Zranitelnosti.",
     "The vulnerability data are out of date: {f}. Check that the server can reach osv-vulnerabilities.storage.googleapis.com, cisa.gov and epss.empiricalsecurity.com, or update the data in the Vulnerabilities window."),
    (r"^Sentinel health \[vuln_no_data\]: (?P<f>.+)$",
     "Pro systém těchto strojů nejsou data o zranitelnostech, proto u nich žádné neuvidíte: {f}. Ověřte verzi systému, kterou stroj hlásí.",
     "There are no vulnerability data for the system of these machines, so none are shown there: {f}. Check the system version the machine reports."),
    (r"^Sentinel health \[webhooks_failing\]: (?P<f>.+)$",
     "Odchozí webhooky selhávají: {f}. Zkontrolujte adresu a dostupnost příjemce.",
     "Outgoing webhooks are failing: {f}. Check the address and that the receiver is reachable."),
    (r"^Sentinel health \[notify_given_up\]: (?P<f>.+)$",
     "Některá upozornění se nepodařilo doručit: {f}. Zkontrolujte, že cíl odpovídá (log upozornění v nastavení).",
     "Some notifications could not be delivered: {f}. Check that their target answers (the notification log in the settings)."),
    (r"^Sentinel health \[notify_app_down\]: it does not answer \((?P<f>.+)\)$",
     "Služba, která posílá zprávy do telefonů, neodpovídá ({f}). Do aplikace teď nic nechodí, kritické nálezy jdou záložní cestou. Zkontrolujte službu a adresu v nastavení notifikací.",
     "The service that sends messages to phones does not answer ({f}). Nothing reaches the application now, critical findings go the backup way. Check the service and its address in the settings of notifications."),
    (r"^Sentinel health \[notify_app_down\]: it refuses the source key$",
     "Služba, která posílá zprávy do telefonů, odmítá klíč tohoto Sentinelu. Do aplikace teď nic nechodí, kritické nálezy jdou záložní cestou. Vložte nový klíč zdroje v nastavení notifikací.",
     "The service that sends messages to phones refuses the key of this Sentinel. Nothing reaches the application now, critical findings go the backup way. Enter a new source key in the settings of notifications."),
    (r"^Sentinel health \[notify_app_down\]: it refuses messages, the clock of this server may be wrong$",
     "Služba, která posílá zprávy do telefonů, odpovídá, ale zprávy odmítá. Nejčastější příčina jsou špatně nastavené hodiny tohoto serveru. Do aplikace teď nic nechodí, kritické nálezy jdou záložní cestou. Opravte čas a v Moje notifikace pošlete test na telefon, nález se pak zavře.",
     "The service that sends messages to phones answers, but refuses the messages. The most common cause is a wrong clock of this server. Nothing reaches the application now, critical findings go the backup way. Correct the time and send a test to a phone in My notifications, the finding then closes."),
    (r"^Sentinel health \[notify_app_down\]: it cannot be used, the stored keys cannot be read \(SECRET_KEY has changed\)$",
     "Zprávy do telefonů nefungují: uložené klíče nejdou přečíst, protože se změnil SECRET_KEY. Do aplikace teď nic nechodí, kritické nálezy jdou jinou nastavenou cestou. Vraťte původní SECRET_KEY, nebo v nastavení notifikací vložte klíč zdroje znovu a telefony znovu spárujte.",
     "Messages to phones do not work: the stored keys cannot be read, because SECRET_KEY has changed. Nothing reaches the application now, critical findings go another way that is set up. Put the old SECRET_KEY back, or enter the source key again in the settings of notifications and pair the phones again."),
    (r"^Sentinel health \[notify_app_down\]: it cannot be used, the library PyNaCl is missing$",
     "Zprávy do telefonů nefungují: na serveru chybí knihovna PyNaCl. Do aplikace teď nic nechodí, kritické nálezy jdou jinou nastavenou cestou. Přeinstalujte balíček serveru.",
     "Messages to phones do not work: the library PyNaCl is missing on the server. Nothing reaches the application now, critical findings go another way that is set up. Install the package of the server again."),
    (r"^Sentinel health \[notify_app_phones\]: (?P<f>.+)$",
     "Některé telefony vypadají připojeně, ale nic nedostávají: {f}. Nejspíš byla obnovena starší databáze. Každý ať v Moje notifikace zkontroluje svůj telefon, a když tam chybí, znovu ho spáruje. Staré spárování Sentinel po týdnu zruší sám.",
     "Some phones look connected but get nothing: {f}. An older database was probably restored. Everybody should check their phone in My notifications and pair it again when it is missing there. Sentinel ends the old pairing by itself after a week."),
    (r"^Sentinel health \[notify_app_down\]: (?:it )?(?P<f>.+)$",
     "Služba, která posílá zprávy do telefonů, nefunguje ({f}). Do aplikace teď nic nechodí, kritické nálezy jdou záložní cestou. Zkontrolujte službu.",
     "The service that sends messages to phones does not work ({f}). Nothing reaches the application now, critical findings go the backup way. Check the service."),
    (r"^Sentinel health \[duty_config\]: (?P<f>.+)$",
     "Rozpis služeb se nepoužívá, sekce duty v config.yaml je chybná: {f}.",
     "The duty table is not used, the section duty in config.yaml is wrong: {f}."),
    (r"^Sentinel health \[duty_old\]: (?P<f>.+)$",
     "Rozpis služeb se nedaří přečíst: {f}. Platí poslední přečtená kopie, pokud nějaká je, i pro upozornění. Zkontrolujte tabulku, její sdílení a klíč (sekce duty v config.yaml).",
     "The duty table cannot be read: {f}. The last copy is used, when there is one, for notifications as well. Check the table, its sharing and the key (section duty in config.yaml)."),
    (r"^Sentinel health \[duty_people\]: (?P<f>.+)$",
     "V rozpisu služeb něco nesedí. {f}. Dny a řádky opravte v tabulce, zkratky v duty.people v config.yaml; upozornění si každý nastaví sám v Moje notifikace. Podrobnosti vidí superadmin v okně Služby.",
     "Something in the duty table does not fit. {f}. Correct days and rows in the table, abbreviations in duty.people in config.yaml; everybody sets up notifications in My notifications. A superadmin sees the details in the window Duty."),
    (r"^Sentinel health \[ai_gateway_down\]: (?P<f>.+)$",
     "AI brána neodpovídá: {f}. Analýzy a chat nebudou fungovat. Zkontrolujte službu sentinel-ai-gateway a její backendy.",
     "The AI gateway does not answer: {f}. Analyses and chat will not work. Check the sentinel-ai-gateway service and its backends."),
    (r"^Sentinel health \[cert_expiring\]: (?P<f>.+)$",
     "Certifikát webu: {f}. Obnovte ho (sentinel-tls, nebo vlastní CA) a službu restartujte.",
     "The web certificate: {f}. Renew it (sentinel-tls, or your own CA) and restart the service."),
    (r"^Sentinel health \[process_memory\]: (?P<f>.+)$",
     "Proces Sentinelu zabírá hodně paměti: {f}. Sledujte, jestli roste; restart ji uvolní. Pokud roste stále, nahlaste to.",
     "The Sentinel process holds a lot of memory: {f}. Watch whether it keeps growing; a restart frees it. If it grows steadily, report it."),
    (r"^Sentinel health \[process_threads\]: (?P<f>.+)$",
     "Proces Sentinelu má neobvykle mnoho vláken: {f}. Obvykle je to zaseknuté spojení nebo úloha; restart pomůže.",
     "The Sentinel process has an unusual number of threads: {f}. Usually a stuck connection or task; a restart helps."),
    (r"^Sentinel health \[process_cpu\]: (?P<f>.+)$",
     "Proces Sentinelu dlouho zatěžuje procesor: {f}. Podívejte se, co zrovna běží (sken, import, AI fronta); trvá-li to, nahlaste to.",
     "The Sentinel process keeps the processor busy: {f}. Look at what is running (a scan, an import, the AI queue); if it lasts, report it."),
    (r"^Sentinel health \[agents_unsigned\]: (?P<f>.+)$",
     "Stroje hlásí bez podepsání požadavků: {f}. Token putuje v každém požadavku; v konfiguraci agenta nastavte sign_requests na auto (nebo only) a agenta aktualizujte.",
     "Machines report without signing their requests: {f}. The token travels in every request; set sign_requests to auto (or only) in the agent configuration and update the agent."),
    (r"^Sentinel health \[admins_no_2fa\]: (?P<f>.+)$",
     "Správci bez druhého faktoru: {f}. Stačí pak uniknuté heslo. Každý si druhý faktor zapne sám v nabídce svého účtu; nikdo není omezen.",
     "Administrators without a second factor: {f}. A leaked password is then enough. Each of them turns it on in the menu of their account; nobody is restricted."),
    (r"^Sentinel health \[api_keys_old\]: (?P<f>.+)$",
     "Klíče API bez konce platnosti nebo dlouho nepoužité: {f}. Nepotřebné odvolejte ve Správě rolí a novým nastavte konec platnosti.",
     "API keys without an expiry or not used for long: {f}. Revoke those nobody needs in Role management and give new ones an end."),
    (r"^Sentinel health \[api_key_ending\]: (?P<f>.+)$",
     "Klíčům API končí platnost: {f}. Integrace s takovým klíčem přestane bez hlášky fungovat: vytvořte nový klíč a vyměňte ho.",
     "API keys are ending: {f}. An integration with such a key stops silently: make a new key and replace it."),
    (r"^Sentinel health \[accounts_idle\]: (?P<f>.+)$",
     "Místní účty bez přihlášení: {f}. Nepoužívané účty zablokujte ve Správě rolí (Místní účty).",
     "Local accounts nobody signs in to: {f}. Disable the ones not in use in Role management (Local accounts)."),
    (r"^Sentinel health \[phone_keys_unused\]: (?P<f>.+)$",
     "Nepoužívané klíče telefonů: {f}. Sám skončí 90 dní po posledním prodloužení; patří-li ztracenému nebo vyměněnému telefonu, zrušte ho hned v Nastavení → REST API klíče (jména začínají mobile-).",
     "Unused keys of phones: {f}. It ends by itself 90 days after it was last renewed; if it belongs to a lost or replaced phone, revoke it now in Settings → REST API keys (the names begin with mobile-)."),
    (r"^Sentinel health \[runs_as_root\]: (?:\d+ component\(s\) run as root: )?(?P<f>.+)$",
     "Služba Sentinelu běží jako root: {f}. Starší balíček ji tak nechal, když jejímu uživateli nešla dát práva; současný to nikdy neudělá a při aktualizaci to vrátí. Pokud root zůstal, nastavil ho správce (systemctl cat ukáže kde).",
     "A Sentinel service runs as root: {f}. An older package left it so when it could not give its user the rights; a current one never does and an upgrade puts it back. If root stays, the administrator set it (systemctl cat shows where)."),
    (r"^Sentinel health \[restart_loop\]: (?P<f>.+)$",
     "Sentinel se restartuje příliš často: {f}. Podívejte se do journalu (journalctl -u sentinel-commander) na důvod: chyba v configu, watchdog, nedostatek paměti.",
     "Sentinel restarts too often: {f}. Look at the journal (journalctl -u sentinel-commander) for the reason: a config error, the watchdog, out of memory."),
    (r"^Sentinel health \[queue_stuck\]: (?P<f>.+)$",
     "Fronta úloh se zasekla: {f}. Úlohy na pozadí (AI, reakce) se nezpracovávají; zkontrolujte AI backend a log, případně restartujte službu.",
     "The task queue is stuck: {f}. Background tasks (AI, reactions) are not processed; check the AI backend and the log, or restart the service."),
    (r"^Sentinel health \[log_unread\]: (?P<f>.+)$",
     "Po startu se nepodařilo zpracovat, co se nashromáždilo v logu: {f}. Nálezy z těchto řádků mohou chybět; zkontrolujte log aplikace a práva k souboru.",
     "After the start, what had gathered in a log could not be processed: {f}. Findings of those lines may be missing; check the application log and the rights to the file."),
    (r"^Sentinel health \[fim_unreadable\]: (?P<f>.+)$",
     "Sentinel nemůže přečíst soubory, u kterých má hlídat změny: {f}. Jejich změnu neohlásí. Pokud je na tomto stroji agent, hlídá je on: vyřaďte je z fim.paths v config.yaml.",
     "Sentinel cannot read files it should watch for changes: {f}. It will not report a change of them. If this machine has an agent, the agent watches them: take them out of fim.paths in config.yaml."),
    (r"^Sentinel health \[agent_pending\]: (?P<n>\d+) more: (?P<f>.+)$",
     "Na schválení čekají další nové stroje ({n}): {f}. Zaregistrovaly se samy sdíleným tokenem a jejich data se zatím nepřijímají. Pokud je neznáte, smažte je a sdílený token změňte.",
     "More new machines are waiting for approval ({n}): {f}. They registered themselves with the shared token and their data are not accepted yet. If you do not know them, delete them and change the shared token."),
    (r"^Sentinel health \[agent_pending\]: (?:\d+ new machine\(s\) registered themselves and wait for approval: )?(?P<f>.+)$",
     "Nový stroj čeká na schválení: {f}. Stroj se zaregistroval sám sdíleným tokenem a jeho data se zatím nepřijímají. Pokud ho znáte, schvalte ho v seznamu strojů; jinak ho smažte.",
     "A new machine is waiting for approval: {f}. It registered itself with the shared token and its data are not accepted yet. If you know it, approve it in the agents list; otherwise delete it."),
    (r"^Detektory bez novych dat: (?P<s>.+?)\. Jejich vstupni logy",
     "Detektory bez nových dat: {s}. Jejich vstupní logy se nemění — zdroj dat nejspíš přestal zapisovat.",
     "Detectors without new data: {s}. Their input logs are not changing — the data source has probably stopped writing."),
    (r"^Detektor (?P<s>.+?): zpracovani (?P<n>\d+)x po sobe skoncilo chybou \((?P<f>.*)\)\. Jeho log nikdo nevyhodnocuje\.$",
     "Detektor {s} {n}× po sobě skončil chybou ({f}). Jeho log nikdo nevyhodnocuje — opravte detektor nebo jeho nastavení.",
     "The detector {s} failed {n} times in a row ({f}). Nobody evaluates its log: fix the detector or its settings."),
    (r"^Detektor (?P<s>.+?): ok_match nelze pouzit\.",
     "Detektor {s}: ok_match nejde použít (neplatný regex nebo vnořené opakování). Hlídá se jen stáří vstupního souboru — opravte config.yaml.",
     "Detector {s}: the ok_match cannot be used (invalid regex or nested repetition). Only the age of the input file is checked — fix config.yaml."),
    (r"^Zdroj (?P<s>.+?): zadna nova data (?P<h>\d+) h\.",
     "Zdroj {s}: {h} h žádná nová data. Vstupní log se nemění — zdroj dat nejspíš přestal zapisovat.",
     "Source {s}: no new data for {h} h. The input log is not changing — the data source has probably stopped writing."),
    (r"^Zdroj (?P<s>.+?): zadny vstupni soubor (?P<f>.+?)\. Zdroj dat",
     "Zdroj {s}: chybí vstupní soubor {f}. Zdroj dat nic nezapsal — zkontrolujte sběr.",
     "Source {s}: no input file {f}. The data source has written nothing — check the collection."),
    (r"^Zdroj (?P<s>.+?): (?P<h>\d+) h zadny uspesny zaznam\.",
     "Zdroj {s}: {h} h žádný úspěšný záznam. Do logu se zapisuje, ale řádek o úspěchu nepřišel — sběr nejspíš končí chybou.",
     "Source {s}: no successful record for {h} h. The log is being written but the success line did not arrive — the collection probably ends with an error."),
    (r"^Zdroj (?P<s>.+?): zatim zadny uspesny zaznam\.",
     "Zdroj {s}: zatím žádný úspěšný záznam. V logu není řádek o úspěchu — sběr nejspíš končí chybou.",
     "Source {s}: no successful record yet. The log has no success line — the collection probably ends with an error."),
    (r"^host offline: (?P<h>\S+)",
     "Stroj {h} je bez spojení.",
     "Host {h} is offline."),
    (r"Pending security updates: (?P<n>\d+) packages available",
     "Čekající bezpečnostní aktualizace: {n}.",
     "{n} security updates pending."),
    (r"^(?P<p>[A-Z]+) hit :(?P<port>\d+) from (?P<ip>\S+) \((?P<kde>[^)]+)\)",
     "Honeypot: pokus o {p} na port {port} z {ip} ({kde}).",
     "Honeypot: {p} attempt on port {port} from {ip} ({kde})."),
    (r"^banned (?P<ip>\S+) on (?P<j>[\w.-]+)(?: \((?P<z>[^)]+)\))?",
     "Fail2ban zablokoval {ip} ({j}{z_cs}).",
     "Fail2ban banned {ip} ({j}{z_en})."),
    (r"^System anomaly detected: (?:\(\d+x událostí\) Poslední: )?(?P<l>.+)",
     "Chyba v systémovém logu: {l}",
     "System log error: {l}"),
    (r"Telemetry anomálie (?P<d>[↑↓]): (?P<m>\S+) = (?P<v>[\d.]+) \(průměr (?P<a>[\d.]+)",
     "Hodnota {m} je {v}, obvykle kolem {a} ({d}). Jde o neobvyklý průběh, ne o překročení limitu.",
     "Value of {m} is {v}, usually around {a} ({d}). This is an unusual pattern, not a limit being exceeded."),
    (r"^service (?P<n>.+?) \((?P<u>[^)]+)\) is DOWN",
     "Služba {n} neodpovídá ({u}).",
     "Service {n} is not responding ({u})."),
    (r"^\[(?P<ip>\d+) IP / (?P<n>\d+) pokusů\] Top: (?P<t>[^|]+)",
     "Útoky na přihlášení: {n} pokusů z {ip} adres. Nejvíc: {t}",
     "Login attacks: {n} attempts from {ip} addresses. Most: {t}"),
    (r"Pristup na sledovanou cestu\. Odkud: (?P<z>\S+), klient: (?P<k>.+)",
     "Přístup na sledovanou cestu API z {z} (klient {k}).",
     "Access to a watched API path from {z} (client {k})."),
    (r"\[ACTIVE\] (?P<t>\S+) from (?P<z>.+?) \(since (?P<s>[^)]+)\)",
     "Root je přihlášený: {t} z {z} od {s}.",
     "Root is logged in: {t} from {z} since {s}."),
    # agent: user VPNs and tunnels (checks/netconfig.py)
    (r"^User VPN/tunnel present: (?P<vp>.+?)\. Such a path bypasses",
     "Vlastní VPN nebo tunel: {vp_cs}. Taková cesta obchází firewall a skrývá skutečný zdroj spojení.",
     "User VPN or tunnel: {vp}. Such a path bypasses the firewall and hides the real source of connections."),
    (r"^No user VPN or tunnel present\.$",
     "Žádná vlastní VPN ani tunel.",
     "No user VPN or tunnel."),
    # checks of agent 2027.01.004
    (r"^(?P<s>\S+): entry number (?P<n>[\d, ]+) has no \"(?P<f>\w+)\" and is not checked\.$",
     "{s}: položka číslo {n} nemá „{f}“ a nekontroluje se.", "{s}: entry number {n} has no \"{f}\" and is not checked."),
    (r"^(?P<s>\S+): every entry is checked\.$", "{s}: kontrolují se všechny položky.", "{s}: every entry is checked."),
    (r"^Kernel setting that gives root to whoever set it: (?P<f>.+)\.$",
     "Nastavení jádra, které dává roota tomu, kdo ho nastavil: {f}. Ověřte, že ho provedl správce.",
     "Kernel setting that gives root to whoever set it: {f}. Verify that an administrator made it."),
    (r"^Kernel settings are as expected\.$", "Nastavení jádra je v očekávaném stavu.", "Kernel settings are as expected."),
    (r"^Another program listens on a standard port: (?P<c>.+)\.$",
     "Na standardním portu naslouchá jiný program: {c}. Ověřte: ss -tlpn.",
     "Another program listens on a standard port: {c}. Check: ss -tlpn."),
    (r"^Ports 22, 80 and 443 are served by the programs known there\.$",
     "Porty 22, 80 a 443 obsluhují známé programy.", "Ports 22, 80 and 443 are served by the programs known there."),
    (r"^Where the agent reports or whose approvals it obeys changed \(fingerprints, old -> new\): (?P<c>.+)\. Check that ",
     "Změnilo se, kam agent hlásí nebo čí schválení poslouchá (otisky, starý -> nový): {c}. Ověřte, že změnu provedl správce nebo jeho automatizace.",
     "Where the agent reports or whose approvals it obeys changed (old -> new): {c}. Check that you or your automation made the change."),
    (r"^The server address and the approval key are unchanged\.$",
     "Adresa serveru a schvalovací klíč se nezměnily.", "The server address and the approval key are unchanged."),
    (r"^Service '(?P<s>[^']+)' listed in checks\.services does not exist on this machine\.",
     "Služba {s} uvedená v checks.services na stroji neexistuje. Opravte název nebo ji ze seznamu odeberte.",
     "Service {s} listed in checks.services does not exist on this machine. Correct the name or remove it from the list."),
    (r"^Service '(?P<s>[^']+)' is back to normal", "Služba {s} je zase v pořádku.", "Service {s} is back to normal."),
    (r"^ext4 has recorded file system errors \((?P<c>.+)\)\. Check the disk and run fsck\.$",
     "Systém souborů ext4 zaznamenal chyby ({c}). Zkontrolujte disk a spusťte fsck.",
     "ext4 has recorded file system errors ({c}). Check the disk and run fsck."),
    (r"^ext4 records no file system errors\.$", "ext4 nezaznamenává žádné chyby.", "ext4 records no file system errors."),
    (r"^ZFS pool not healthy: (?P<p>.+)\. See zpool status\.$",
     "Pool ZFS není v pořádku: {p}. Podívejte se do zpool status.", "ZFS pool not healthy: {p}. See zpool status."),
    (r"^All ZFS pools are online\.$", "Všechny pooly ZFS jsou online.", "All ZFS pools are online."),
    (r"^btrfs counts device errors: (?P<p>.+)\. See btrfs device stats\.$",
     "btrfs počítá chyby zařízení: {p}. Podívejte se do btrfs device stats.",
     "btrfs counts device errors: {p}. See btrfs device stats."),
    (r"^btrfs counts no device errors\.$", "btrfs nepočítá žádné chyby zařízení.", "btrfs counts no device errors."),
    (r"^Drive '(?P<d>[^']+)': the last self-test failed \((?P<r>.+)\)\. Back up",
     "Disk {d}: poslední self-test selhal ({r}). Zálohujte data a disk vyměňte.",
     "Drive {d}: the last self-test failed ({r}). Back up and replace the drive."),
    (r"^Drive '(?P<d>[^']+)': the last self-test did not fail\.$",
     "Disk {d}: poslední self-test neselhal.", "Drive {d}: the last self-test did not fail."),
    (r"^UPS '(?P<u>[^']+)' on mains power", "UPS {u} je zase na síťovém napájení.", "UPS {u} is on mains power."),
    (r"^Network interface errors are growing on (?P<i>.+?) \((?P<n>\d+) or more in ten minutes",
     "Na síťovém rozhraní {i} přibývají chyby ({n} a více za deset minut). Zkontrolujte kabel, port přepínače a kartu.",
     "Errors are growing on network interface {i} ({n} or more in ten minutes). Check the cable, the switch port and the card."),
    (r"^Network interface errors are no longer growing\.$",
     "Chyby na síťových rozhraních už nepřibývají.", "Network interface errors are no longer growing."),
    (r"^(?:Warning: )?Tasks wait for (?P<n>\w+): pressure is above (?P<l>[\d.]+) % of the time",
     "Procesy čekají na {n}: tlak je nad {l} % času (checks.system.pressure_warn_percent).",
     "Tasks wait for {n}: pressure is above {l} % of the time (checks.system.pressure_warn_percent)."),
    (r"^Pressure on (?P<n>\w+) is back below the limit\.$", "Tlak na {n} je zase pod mezí.", "Pressure on {n} is back below the limit."),
    (r"^Timer '(?P<t>[^']+)' does not exist on this machine\.",
     "Časovač {t} na stroji neexistuje. Zkontrolujte: systemctl list-timers {t}.",
     "Timer {t} does not exist on this machine. Check: systemctl list-timers {t}."),
    (r"^Timer '(?P<t>[^']+)' is not active\.",
     "Časovač {t} není aktivní. Zkontrolujte: systemctl list-timers {t}.",
     "Timer {t} is not active. Check: systemctl list-timers {t}."),
    (r"^Timer '(?P<t>[^']+)' has not run for more than (?P<h>[\d.]+) hours",
     "Časovač {t} neběžel déle než {h} h (max_age_hours). Zkontrolujte: systemctl list-timers {t}.",
     "Timer {t} has not run for more than {h} hours (max_age_hours). Check: systemctl list-timers {t}."),
    (r"^Timer '(?P<t>[^']+)' runs again\.$", "Časovač {t} zase běží.", "Timer {t} runs again."),
    (r"^SSL Certificate target '(?P<c>[^']+)' cannot be checked: (?P<r>.+)\.$",
     "Certifikát {c} nejde zkontrolovat: {r}.", "Certificate {c} cannot be checked: {r}."),
    (r"^Network Firewall (?:Emergency|Pressure)[.!]",
     "Tabulka spojení (conntrack) se plní. Zkontrolujte, odkud spojení přicházejí.",
     "The connection tracking table is filling up. Check where the connections come from."),
    # findings the server raises itself
    (r"^Threshold \[(?P<d>\S+) (?P<t>[^\]]+)\]: (?P<m>\S+) = (?P<v>\S+)$",
     "Překročen práh ({d} {t}): {m} = {v}", "Threshold crossed ({d} {t}): {m} = {v}"),
    (r"^Telemetry threshold \[(?P<d>\S+) (?P<t>[^\]]+)\]: (?P<m>.+) = (?P<v>\S+)$",
     "Překročen práh telemetrie ({d} {t}): {m} = {v}", "Telemetry threshold crossed ({d} {t}): {m} = {v}"),
    (r"^Auto-remediation SELHALO \[(?P<p>[^\]]*)\] (?P<h>\S+): příkaz '(?P<c>.*)' → (?P<o>.*)",
     "Automatická oprava selhala [{p}] {h}: příkaz „{c}“ → {o}", "Automatic remediation failed [{p}] {h}: command '{c}' → {o}"),
    (r"^(?P<n>\d+) package\(s\) available for upgrade on (?P<h>\S+)$",
     "Balíčků k aktualizaci na {h}: {n}", "Packages to upgrade on {h}: {n}"),
    (r"^Sledovaný soubor byl smazán: (?P<p>.+)$", "Sledovaný soubor byl smazán: {p}", "A watched file was deleted: {p}"),
    (r"^Sledovaný soubor se znovu objevil: (?P<p>.+)$", "Sledovaný soubor se znovu objevil: {p}", "A watched file is back: {p}"),
    (r"^Obsah sledovaného souboru se změnil: (?P<p>.+)$",
     "Obsah sledovaného souboru se změnil: {p}", "The content of a watched file has changed: {p}"),
    (r"^(?P<w>Pristup na sledovanou cestu|Pouzit sledovany pristupovy udaj|Pristup ke sledovanemu zaznamu|Spojeni na sledovany odkaz)"
     r"\. Odkud: (?P<s>.+)$",
     "{w_cs}. Odkud: {s}", "{w_en}. From: {s}"),
]

_WATCHED = {"Pristup na sledovanou cestu": ("Přístup na sledovanou cestu", "A watched path was requested"),
            "Pouzit sledovany pristupovy udaj": ("Použit sledovaný přístupový údaj", "A watched credential was used"),
            "Pristup ke sledovanemu zaznamu": ("Přístup ke sledovanému záznamu", "A watched record was accessed"),
            "Spojeni na sledovany odkaz": ("Spojení na sledovaný odkaz", "A watched link was connected to")}

# Fixed English fragments the agent puts inside otherwise translated sentences
# (address notes, AI session report). Czech only — English stays as sent.
_CS_FRAGMENTS = (
    ("New IPv6 default gateway:", "Nová výchozí brána IPv6:"),
    ("New upstream resolver:", "Nový nadřazený DNS server:"),
    (" WITH a connection it opened to ", " A navázal spojení na "),
    (": Not responding", ": neodpovídá"),
    ("Error querying InfluxDB", "chyba dotazu do InfluxDB"),
    (" (no PTR)", " (bez PTR)"),
    (", PTR mismatch)", ", PTR nesedí)"),
    (" (unknown tool)", " (neznámý nástroj)"),
    # the agent's own unit check (checks/selfprotect.py) lists its problems in English
    ("the unit is not the packaged one (", "jednotka není ta z balíčku ("),
    ("RefuseManualStop is off", "RefuseManualStop je vypnuto"),
    ("the watchdog is off", "watchdog je vypnutý"),
    ("drop-in: ", "doplňkový soubor (drop-in): "),
    # the duty table (duty.REASONS, duty_people.problems)
    ("the key file does not exist", "soubor s klíčem neexistuje"),
    ("the key file cannot be read by the service", "soubor s klíčem nemůže služba přečíst"),
    ("the key file is not a key of a Google service account", "soubor s klíčem není klíč servisního účtu Googlu"),
    ("Google does not answer", "Google neodpovídá"),
    ("Google refuses the key", "Google klíč odmítá"),
    ("the service account may not read the table", "servisní účet nesmí tabulku číst"),
    ("the table does not exist", "tabulka neexistuje"),
    ("Google answered with an error", "Google odpověděl chybou"),
    ("Google sent an answer that cannot be read", "Google poslal nečitelnou odpověď"),
    ("the table has no sheet for this month", "v tabulce není list pro tento měsíc"),
    ("no date of its month was recognised in the sheet", "v listu není žádné rozpoznatelné datum jeho měsíce"),
    ("the table has not been read", "tabulka se ještě nepřečetla"),
    ("rows with a name and without a date of the month", "řádky se jménem, ale bez data toho měsíce"),
    ("working days without a name", "pracovní dny bez zapsané služby"),
    ("abbreviations without a login: ", "zkratky bez přihlašovacího jména: "),
    ("logins without an account: ", "přihlašovací jména bez účtu: "),
    ("disabled accounts: ", "vypnuté účty: "),
    ("on duty, but without notifications set up: ", "slouží, ale nemá nastavená upozornění: "),
    ("on duty, but with a role that gets no notifications: ", "slouží, ale jeho role upozornění nedostává: "),
)
# of an advisory, as the package manager says it
SEVERITY_CS = {"Critical": "kritická", "Important": "důležitá", "Moderate": "střední", "Low": "nízká", "Unknown": "neznámá"}
# Words of Sentinel Proxy: what was lost or refused, why its stored requests are not taken
_PROXY_COUNTS = {"old": ("příliš staré", "too old"),
                 "too old for the server (its agent_relay_max_age_hours is less than queue_hours here)":
                 ("příliš staré pro Sentinel (agent_relay_max_age_hours je menší než queue_hours v proxy)",
                  "too old for Sentinel (agent_relay_max_age_hours is less than queue_hours of the proxy)"),
                 "refused": ("odmítnuté Sentinelem", "refused by Sentinel"),
                 "damaged": ("poškozené", "damaged"), "unsigned": ("bez podpisu", "unsigned"), "rate": ("příliš časté", "too frequent"),
                 "size": ("příliš velké", "too big"), "slow": ("příliš pomalé", "too slow"), "malformed": ("chybně sestavené", "malformed"),
                 "connections": ("příliš mnoho spojení", "too many connections"), "queue full": ("plná fronta", "queue full"),
                 "memory": ("nedostatek paměti", "out of memory")}
_PROXY_WHY = {"refused unknown": ("proxy není uvedená v agent_relays nebo není schválená", "the proxy is not in agent_relays or is not approved"),
              "refused bad": ("klíč proxy nesouhlasí", "the key of the proxy does not match"),
              "refused skew": ("hodiny proxy a serveru se rozcházejí", "the clocks of the proxy and the server differ"),
              "it does not know them": ("tato verze Sentinelu proxy nezná", "this version of Sentinel does not know the proxy"),
              "bad answer": ("nesrozumitelná odpověď", "an answer that makes no sense")}
CHECKS_CS = {"job log": "logu úloh", "infiniband": "InfiniBand"}          # overwatch
_COUNTERS_CS = {"Reallocated sectors": "Realokovaných sektorů", "Pending sectors": "Čekajících sektorů",
                 "Media integrity errors": "Chyb média", "Correctable memory (ecc) errors": "Opravitelných chyb paměti (ECC)"}


_CS_PATTERNS = (
    (r"(\d+) values cannot be read, first ", r"nepřečtené hodnoty: \1, první "),
    (r"(?<!\S)(\S+) has not been written since (\d{4}-\d\d-\d\d)", r"do \1 se od \2 nezapisuje"),
    (r"(: )cannot read (/\S+)", r"\1nejde přečíst \2"),
    (r"^(Změnil[ao] se [^.]*\. )added: ", r"\1přidáno: "),
    (r"^(Změnil[ao] se [^.]*\. (?:.* \| )?)removed: ", r"\1odebráno: "),
)


def czech_fragments(text: str) -> str:
    for frag, cs in _CS_FRAGMENTS:
        text = text.replace(frag, cs)
    for pattern, cs in _CS_PATTERNS:
        text = re.sub(pattern, cs, text)
    return text


def _count(n, one, few, many) -> str:
    n = int(n)
    return "%d %s" % (n, one if n == 1 else few if 1 < n < 5 else many)


_BACKUP_CS = {"the file has changed since it was made": "soubor se od vytvoření změnil", "the file is cut off": "soubor je useknutý",
              "the header is damaged": "hlavička je poškozená", "this is not a file of age": "není to soubor ve formátu age"}
# What selfcheck.py says about Sentinel itself, in Czech: {check: ((pattern of the whole detail, text or function), ...)}.
# Names, addresses and texts of errors stay as they came. tests/test_selfcheck_czech.py finds a text that is missing here.
_SELF_CS = {
    "config_not_loaded": ((r"(\S+) is not accessible for this account: (.*)", r"účet služby nemá přístup k \1: \2"),
                          (r"(\S+) cannot be read: (.*)", r"\1 nejde přečíst: \2")),
    "disk_low": ((r"([\d.]+) GB free \((\d+ %)\) on the disk of the databases", r"volných \1 GB (\2)"),),
    "wal_large": ((r"the write-ahead log is (\d+) MB \(it is not being checkpointed\)", r"\1 MB, změny se nepřenášejí do databáze"),),
    "backup_old": ((r"scheduled backups are on, but there is no backup yet", "plánované zálohy jsou zapnuté, ale zatím žádná nevznikla"),
                   (r"the newest backup is (\d+) h old \(every (\d+) h is set\)", r"nejnovější je stará \1 h (nastaveno je každých \2 h)")),
    "backup_unverified": ((r"the newest backup (\S+) does not verify: (.*)", lambda m: "%s: %s" % (m[1], re.sub(
        r"\((missing|checksum differs)\)(?=, |$)", lambda x: {"missing": "(chybí)"}.get(x[1], "(nesouhlasí kontrolní součet)"),
        {"unknown error": "neznámá chyba", "not a Sentinel backup": "není to záloha Sentinelu", **_BACKUP_CS}.get(m[2], m[2])))),),
    "backup_failed": ((r"backup\.public_key holds the private key: make a new pair and take the private one off this server",
                       "v backup.public_key je soukromý klíč: vyrobte novou dvojici a soukromý klíč z tohoto serveru odstraňte"),
                      (r"backup\.public_key is not a public key of age \(age1\.\.\.\)", "backup.public_key není veřejný klíč age (age1...)"),
                      (r"the last one ended with an error: (.*)", r"poslední pokus skončil chybou: \1")),
    "backup_plain": ((r"no key is set, the archives can be read by whoever gets them", "není nastavený klíč, archiv přečte každý, kdo se k němu dostane"),),
    "audit_chain": ((r"(.*) \(record #(\d+|None)\)", lambda m: {
        "the link to the previous record is broken (a record was removed or inserted)": "nenavazuje na předchozí záznam (nějaký záznam byl odebrán nebo vložen)",
        "the record was changed": "záznam byl změněn",
        "the log is shorter than at an earlier checkpoint (records were cut off the end)": "je kratší než při dřívějším kontrolním bodu (chybí záznamy na konci)",
        "broken": "důvod není známý"}.get(m[1], m[1]) + ("" if m[2] == "None" else " (záznam č. %s)" % m[2])),),
    "vuln_data_old": ((r"the vulnerability data have never been downloaded", "ještě nikdy se nestáhla"),
                      (r"the vulnerability data are (\d+) h old \(refresh every (\d+) h\)", r"stará \1 h (obnovují se každých \2 h)"),
                      (r"the Ubuntu vulnerability data are not current: (\d+) h old", r"data pro Ubuntu jsou stará \1 h"),
                      (r"the Ubuntu vulnerability data are not current: (.*)", r"data pro Ubuntu se nepodařilo obnovit: \1")),
    "vuln_no_data": ((r"(\d+) machine\(s\): (.*)", lambda m: "%s: %s" % (_count(m[1], "stroj", "stroje", "strojů"), m[2])),),
    "webhooks_failing": ((r"the last (\d+) outgoing webhook deliveries all failed", r"nepodařilo se žádné z posledních \1 odeslání"),),
    "notify_given_up": ((r"(\d+) notification\(s\) in the last 24 h were not delivered and are not tried again",
                         lambda m: "za posledních 24 h nedoručeno " + _count(m[1], "upozornění", "upozornění", "upozornění") + ", další pokus nebude"),),
    "notify_app_down": ((r"has an address that leads to an internal network", "její adresa vede do vnitřní sítě"),
                        (r"has an unknown name", "jméno v její adrese není známé"),
                        (r"does not finish its answer in (\d+) s", r"nedokončí odpověď do \1 s"),
                        (r"answers (HTTP \d+)", r"odpovídá \1"),
                        (r"refuses requests, there are too many of them \((HTTP 429)\)", r"odmítá požadavky, je jich příliš mnoho (\1)"),
                        (r"sends something else than the service would", "posílá něco jiného, než má")),
    "notify_app_phones": ((r"(\d+) phone\(s\) paired with this Sentinel are missing in its database",
                           lambda m: "v databázi Sentinelu chybí " + _count(m[1], "telefon", "telefony", "telefonů")),),
    "ai_gateway_down": ((r"(\S+) does not answer \((\w+)\)", r"\1 (\2)"),),
    "cert_expiring": ((r"the certificate file (.*) cannot be read \(missing, or no permission for the service user\)",
                       r"soubor \1 nejde přečíst (chybí, nebo k němu účet služby nemá přístup)"),
                      (r"the web certificate expired \((.*)\)", r"platnost skončila (\1)"),
                      (r"the web certificate expires in (\d+) days \((.*)\)", lambda m: "platnost skončí za %s (%s)" % (
                          "méně než den" if m[1] == "0" else _count(m[1], "den", "dny", "dní"), m[2]))),
    "process_memory": ((r"the process holds (\d+) MB of memory", r"\1 MB"),),
    "process_threads": ((r"the process runs (\d+) threads", r"\1"),),
    "process_cpu": ((r"the process used (\d+ %) of one core since the last check", r"od poslední kontroly \1 jednoho jádra"),),
    "restart_loop": ((r"(\d+) starts in the last 24 hours", lambda m: _count(m[1], "start", "starty", "startů") + " za posledních 24 hodin"),),
    "log_unread": ((r"(\d+) log\(s\): (.*)", lambda m: "%s: %s" % (_count(m[1], "soubor", "soubory", "souborů"), m[2])),),
    "queue_stuck": ((r"(\d+) task\(s\) have waited or run for more than (\d+) minutes", lambda m: "%s déle než %s min" % (
        _count(m[1], "úloha čeká nebo běží", "úlohy čekají nebo běží", "úloh čeká nebo běží"), m[2])),),
    "fim_unreadable": ((r"(\d+) watched file\(s\): (.*)", lambda m: "%s: %s" % (_count(m[1], "soubor", "soubory", "souborů"), m[2])),),
    "agents_unsigned": ((r"(\d+) machine\(s\) report without signing their requests: (.*)",
                         lambda m: "%s: %s" % (_count(m[1], "stroj", "stroje", "strojů"), m[2])),),
    "admins_no_2fa": ((r"(\d+) administrator account\(s\) sign in with a password only",
                       lambda m: _count(m[1], "účet", "účty", "účtů") + (" se přihlašuje" if m[1] == "1" or int(m[1]) > 4 else " se přihlašují") + " jen heslem"),
                      (r"security\.require_admin_2fa_after is not a date \(YYYY-MM-DD\): a second factor is not required",
                       lambda m: "security.require_admin_2fa_after není datum (RRRR-MM-DD): druhý faktor se nevyžaduje")),
    "api_keys_old": ((r"API keys without an expiry: (.*?)(; not used for (\d+) days: (.*))?",
                      lambda m: "bez konce platnosti: " + m[1] + ("; %s dní nepoužité: %s" % (m[3], m[4]) if m[2] else "")),
                     (r"API keys not used for (\d+) days: (.*)", r"\1 dní nepoužité: \2")),
    "api_key_ending": ((r"(\d+) API key\(s\) end or ended within (\d+) days: (.*)",
                        lambda m: "%s do %s dní (nebo před nimi): %s" % (_count(m[1], "klíč", "klíče", "klíčů"), m[2], m[3])),),
    "accounts_idle": ((r"(\d+) local account\(s\) without a sign-in for (\d+) days: (.*)",
                       lambda m: "%s bez přihlášení %s dní: %s" % (_count(m[1], "účet", "účty", "účtů"), m[2], m[3])),),
    "phone_keys_unused": ((r"(\d+) key\(s\) of phones have not been used for 30 days",
                           lambda m: _count(m[1], "klíč", "klíče", "klíčů") + " bez použití déle než 30 dní"),),
    # the reasons and headings of the duty table are in _CS_FRAGMENTS
    "duty_old": ((r"(.*) \(too slow\)(, \d+ h)?", r"\1 (trvá to příliš dlouho)\2"), (r"(.*) \(too long\)(, \d+ h)?", r"\1 (je příliš dlouhá)\2")),
    "duty_config": (                                              # each of the errors of duty_config.parse
        (r"it must hold options, not one value", "musí obsahovat volby, ne jednu hodnotu"),
        (r"unknown option (.*)", r"neznámá volba \1"),
        (r"url must be the address of a Google table as copied from the browser (\(.*\))", r"url musí být adresa tabulky Google zkopírovaná z prohlížeče \1"),
        (r"key_file must be the full path of the key file", "key_file musí být celá cesta k souboru s klíčem"),
        (r"people: put abbreviations and logins that look like yes, no, on or off in quotes",
         "people: zkratky a přihlašovací jména, která vypadají jako yes, no, on nebo off, dejte do uvozovek"),
        (r"people must be a list of lines `abbreviation: login`", "people musí být seznam řádků `zkratka: přihlašovací jméno`"),
        (r"people: the abbreviation (.*) is there twice", r"people: zkratka \1 je tam dvakrát"),
        (r"sheet must contain the year and the month, for example (.*)", r"sheet musí obsahovat rok a měsíc, například \1"),
        (r"range must look like (\S+) and have at most (\d+) rows", r"range musí vypadat jako \1 a mít nejvýš \2 řádků"),
        (r"columns: use date, l1 and l2 with a letter of a column", "columns: použijte date, l1 a l2 s písmenem sloupce"),
        (r"columns: (\S+) is outside the range", r"columns: \1 je mimo rozsah v range"),
        (r"columns must name the column with the date and at least one of l1, l2", "columns musí uvést sloupec s datem a aspoň jeden z l1, l2"),
        (r"date_formats must hold the day and the month, for example (.*)", r"date_formats musí obsahovat den a měsíc, například \1"),
        (r"hours must look like (.*)", r"hours musí vypadat jako \1"),
        (r"days must be a list of (.*)", r"days musí být seznam z \1"),
        (r"notify must be l1 or l2 with low, medium, high or critical", "notify musí být l1 nebo l2 s low, medium, high nebo critical")),
}


def _self_check_cs(check: str, detail: str) -> str:
    def one(part):
        for pattern, cs in _SELF_CS.get(check, ()):
            m = re.fullmatch(pattern, part, re.S)
            if m:
                return cs(m) if callable(cs) else m.expand(cs)
        return part
    if check == "duty_config":
        parts = detail.split("; ")
        out = "; ".join(map(one, parts))
        if len(detail) >= 500 and one(parts[-1]) == parts[-1]:                # cut by selfcheck in the middle of an error
            out = "; ".join([*map(one, parts[:-1]), "…"])
    else:
        out = one(detail)
    return re.sub(r"(\d)\.(\d)(?= GB)", r"\1,\2", out)


def _auth_ban(params):
    """Czech text of the agent's ban finding (code auth_ban); the agent's own message is the English one."""
    out = []
    for b in list(params.get("bans") or [])[:10]:
        def at(t):
            return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(t)))
        seconds = b.get("bantime")
        if seconds is None:
            length = "na neznámou dobu"
        elif seconds < 0:
            length = "natrvalo"
        else:
            length = "na %d min (do %s)" % (max(1, int(seconds) // 60), at(float(b["at"]) + int(seconds)))
        state = {True: "zákaz stále platí", False: "zákaz už skončil"}.get(b.get("active"), "nynější stav neznámý")
        parts = ["%s: zablokováno %s %s, %s" % (b.get("who") or b.get("ip"), at(b["at"]), length, state)]
        if b.get("attempts"):
            parts.append("neúspěšných přihlášení: %d" % int(b["attempts"]))
        names = ["%s (%d)" % (n, int(c)) for n, c in b.get("accounts") or []]
        if b.get("other"):
            names.append("dalších jmen: %d" % int(b["other"]))
        if names:
            parts.append("účty: " + ", ".join(names))
        keys = ["%s (%s)" % (fp, "neověřeno" if acc == "?" else "oprávněn pro účet %s" % acc if acc
                             else "zde není oprávněn") for fp, acc in b.get("keys") or []]
        if keys:
            parts.append("klíče: " + ", ".join(keys))
        out.append("; ".join(parts))
    total = int(params.get("total") or len(out))
    if total > len(out):
        out.append("a dalších %d" % (total - len(out)))
    return ("Zablokováno po opakovaných neúspěšných přihlášeních (adres: %d, zákaz stále platí: %d). %s. "
            "Případ musí zkontrolovat a uzavřít člověk." % (total, int(params.get("active") or 0), " | ".join(out)))


_NO_LOGIN = ": SSH login not found in the log"      # the agent's words after "user (address, terminal)"


def session_text(s, lang: str) -> str:
    """A session of `logged_in` as the agent says it, in the language of the reader."""
    s = str(s)
    if lang == "cs" and s.endswith(_NO_LOGIN):
        return s[:-len(_NO_LOGIN)] + ": přihlášení přes SSH v záznamech nenalezeno"
    return s


def key_label(login) -> str:
    """'name' of a login: the comment of its key, which anybody with the key file chose. One short printable line."""
    name = login.get("name")
    if not isinstance(name, str):
        return ""
    text = "".join(c if c.isprintable() and c not in '|"' else " " for c in name[:240])
    return " ".join(text.split())[:60]


def _files(files, lang):
    cs = lang == "cs"
    parts = []
    for z in files or []:
        d = []
        if z.get("details", 1) is None:
            d.append("předchozí obsah neznámý" if cs else "previous content unknown")
        for k, (cs_label, len_) in (("added", ("přidáno", "added")), ("removed", ("odebráno", "removed")),
                                ("changed", ("změněno", "changed"))):
            if z.get(k):
                d.append("%s: %s" % (cs_label if cs else len_, ", ".join(str(x) for x in z[k][:5])))
        if z.get("order"):
            d.append("změnilo se jen pořadí řádků" if cs else "only the order of the lines changed")
        for x in z.get("logins") or []:
            if isinstance(x, dict):
                name = key_label(x)
                d.append(("přihlášení přes SSH v %s: %s z %s (%s%s%s)" if cs else "SSH login at %s: %s from %s (%s%s%s)")
                         % (local_time(x.get("at"), lang), x.get("user"), x.get("from"), x.get("method"),
                            " " + str(x["key"]) if x.get("key") else "",
                            (' s popisem "%s"' if cs else ' "%s"') % name if name else ""))
        if z.get("ansible"):
            d.append("%s: %s" % ("moduly Ansible v journalu" if cs else "Ansible modules in the journal",
                                 ", ".join(str(x) for x in z["ansible"])))
        if z.get("ansible_marker"):
            d.append('soubor má komentář "Ansible managed"' if cs else 'carries an "Ansible managed" comment')
        when = z.get("mtime")
        who = ", ".join(session_text(x, lang) for x in z.get("logged_in") or [])
        info = "; ".join(d) or ("obsah změněn" if cs else "content changed")
        if when:
            info += ("; změna %s" if cs else "; changed %s") % local_time(when, lang)
        if who:
            info += ("; přihlášen: %s" if cs else "; logged in: %s") % who
        parts.append("%s (%s)" % (z.get("path"), info))
    intro = "Změna hlídaných souborů: " if cs else "Watched files changed: "
    ending = " Ověřte, že ji udělal správce." if cs else " Verify an administrator made it."
    if files and all(isinstance(z, dict) and z.get("order") for z in files):
        ending = ""
    return intro + " | ".join(parts) + "." + ending


# ── Unusual metric values (telemetry_anomaly) ────────────────────────────────
_GENERIC_CATEGORIES = {"", "hardware", "cluster", "network", "system", "general"}


def metric_info(category: str, metric: str):
    """(host, (name_cs, name_en), unit) for a telemetry metric."""
    host = "" if str(category or "").lower() in _GENERIC_CATEGORIES else str(category)
    m = str(metric or "")
    for pref in ("temp:", "temp."):
        if m.startswith(pref):
            return host or m[len(pref):], ("teplota", "temperature"), "°C"
    if m == "temp_cpu":
        return host, ("teplota CPU", "CPU temperature"), "°C"
    if m.startswith("disk_used_pct:"):
        path = m.split(":", 1)[1]
        return host, ("zaplnění disku " + path, "disk usage " + path), "%"
    for pref, cs, en, j in (("smart_realloc:", "přemapované sektory", "reallocated sectors", ""),
                            ("smart_pending:", "čekající sektory", "pending sectors", ""),
                            ("smart_media_errors:", "chyby média", "media errors", ""),
                            ("smart_wear_used_pct:", "opotřebení SSD", "SSD wear", "%"),
                            ("edac_ce:", "opravené chyby paměti", "corrected memory errors", "")):
        if m.startswith(pref):
            what = m[len(pref):]
            return host, ("%s %s" % (cs, what), "%s %s" % (en, what)), j
    if m == "ai_sessions":
        return host, ("počet AI sezení", "number of AI sessions"), ""
    if m.startswith("rt_tickets_"):
        kind = {"new": ("nových", "new"), "open": ("otevřených", "open"), "total": ("všech", "all")}.get(m[11:], (m[11:], m[11:]))
        return host, ("počet %s tiketů RT" % kind[0], "number of %s RT tickets" % kind[1]), ""
    lower = m.lower()
    unit = ("°C" if lower.startswith("teplota") or "temp" in lower or "ambient" in lower
                else "%" if lower.startswith("vlhkost") else "")
    return host, (m, m), unit


def _number(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    return str(int(round(v))) if abs(v - round(v)) < 0.05 or abs(v) >= 100 else ("%.1f" % v)


def _anomaly(p, lang):
    host, detector_name, unit = metric_info(p.get("category"), p.get("metric"))
    en = lang == "en"
    name = detector_name[1 if en else 0]
    name = name[:1].upper() + name[1:]
    u = (" " + unit) if unit else ""
    v, a = _number(p.get("value")), _number(p.get("mean"))
    if not en:
        v, a = v.replace(".", ","), a.replace(".", ",")
    v, a = v + u, a + u
    upward = p.get("direction") != "↓"
    where = ((" on " if en else " na ") + host) if host else ""
    if en:
        return ("%s%s is %s, usually around %s — much %s than normal. This is an unusual pattern, "
                "not a limit being exceeded." % (name, where, v, a, "higher" if upward else "lower"))
    return ("%s%s je %s, obvykle kolem %s — výrazně %s než běžně. Jde o neobvyklý průběh, "
            "ne o překročení limitu." % (name, where, v, a, "víc" if upward else "méně"))


_UNIT_LEVELS = (("critical", "kritické", "critical"), ("high", "vysoké", "high"),
                    ("medium", "střední", "medium"), ("low", "nízké", "low"))


def _units(units, lang):
    """Failed systemd units by severity (agent 2026.12.031+)."""
    en = lang == "en"
    parts, first = [], None
    for k, cs, en_label in _UNIT_LEVELS:
        if units.get(k):
            first = first or units[k][0]
            parts.append("%s: %s" % (en_label if en else cs, ", ".join(units[k])))
    if en:
        return "Failed systemd units — %s. Find the cause: systemctl status %s" % ("; ".join(parts), first)
    return "Selhané jednotky systemd — %s. Příčinu ukáže: systemctl status %s" % ("; ".join(parts), first)


_CT_READS = "A decoy file was read in "
# Applied outside the command lines only: those are whatever the reader typed.
_CT_CS = (
    (r"(^|\. In )container (\d+)( \([^()]*\))? on (?=\d{4}-)",
     lambda m: "%skontejneru %s%s dne " % (". V " if m[1] else "v ", m[2], m[3] or "")),
    (r"unknown program, command ", "neznámý program, příkaz "),
    (r", command ", ", příkaz "),
    (r" \(login (\d+)\)", r" (přihlášen jako \1)"),
    (r"; and other readers", "; a další čtenáři"),
    (r"\. Also in containers ", ". Také v kontejnerech "),
)


def _container_reads(msg):
    """A Proxmox host's report of who read the decoys of its containers, in Czech."""
    body, found, _ = msg[len(_CT_READS):].rpartition(". From the audit log of this Proxmox host")
    if not found:
        return msg
    parts = re.split(r"(?<=, command `)(.*?)(?=`, uid=)", body)
    for i, part in enumerate(parts):
        if i % 2:
            parts[i] = "neznámý" if part == "unknown" else part
            continue
        for pattern, cs in _CT_CS:
            part = re.sub(pattern, cs, part)
        parts[i] = part
    return ("Návnadový soubor byl přečten %s. Z audit logu tohoto Proxmox hostitele; zjistěte, kdo tam byl, kontejner "
            "totéž čtení hlásí i sám." % "".join(parts))


def _detector_description(plugin, message, lang):
    """A detector from another package may supply its own texts: method describe(message, lang)."""
    if not plugin:
        return None
    try:
        from . import plugin_manager
        for _, inst in plugin_manager.active_plugins:
            if getattr(inst, "name", None) != plugin:
                continue
            # describe() is the current name; popis() is kept for older detector packages.
            fn = getattr(inst, "describe", None) or getattr(inst, "popis", None)
            if callable(fn):
                return fn(message, lang) or None
    except Exception:
        return None
    return None


_ANOM_RE = re.compile(r"anomálie (?P<d>[↑↓]): \S+ = (?P<v>[\d.]+) \(průměr (?P<a>[\d.]+)")


def machines_behind(p: dict, lang: str) -> str:
    """The sentence of a silent proxy about the machines that report through it."""
    try:
        n, names = int(p.get("behind") or 0), ", ".join(str(x) for x in p.get("names") or [])
    except (TypeError, ValueError):
        return ""
    if not n:
        return ""
    more = n - len(p.get("names") or [])
    if lang == "en":
        names += f" and {more} more" if more > 0 else ""
        return (f" It is a proxy: machines that report through it: {n} ({names}). Nothing is known about them until it works again; "
                f"one that stays silent after that gets its own finding.")
    names += f" a další: {more}" if more > 0 else ""
    return (f" Je to proxy, počet strojů, které se hlásí přes ni: {n} ({names}). Dokud nepojede, neví se o nich nic; "
            f"stroj, který bude mlčet i potom, dostane vlastní nález.")


def late_criticals(p: dict, lang: str) -> str:
    """Critical findings delivered by a proxy after an outage that the machine has not repeated (late_reports.py)."""
    en, items = lang == "en", [i for i in p.get("items") or [] if isinstance(i, dict)]
    lines = [("The machine %s has not repeated critical findings from an outage (%s). They arrived late, through "
              "the proxy %s. The machine may have been taken over in the meantime: examine it, not only its present state in Sentinel."
              if en else
              "Stroj %s hlásil během výpadku kritické nálezy a od té doby je nezopakoval (%s). Dorazily až dodatečně přes proxy %s. "
              "Stroj mohl být mezitím napaden: prověřte přímo jej, ne jen jeho současný stav v Sentinelu.")
             % (p.get("host"), p.get("count"), p.get("proxy") or "?")]
    for i in items:
        said = str(i.get("message") or "")
        said = ": " + _text(said, lang, None, None, i.get("plugin"), None)[:400].replace("\n", " ") if said else ""
        lines.append("• %s, %s%s" % (local_time(i.get("at"), lang), detector_name(i.get("plugin"), lang), said))
    try:
        more = int(p.get("count") or 0) - len(items)
    except (TypeError, ValueError):
        more = 0
    if more > 0:
        lines.append(("• %d more, see the security history" if en else "• další: %d, viz bezpečnostní historie") % more)
    return "\n".join(lines)


_UTC_TIME = re.compile(r"(?:(\d{4}-\d\d-\d\d)[ T])?(\d\d:\d\d)(?::\d\d)?(?: ?UTC)?")


def _local(text):
    m = _UTC_TIME.fullmatch(str(text).strip())
    try:
        day = m[1] or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return datetime.strptime(day + m[2], "%Y-%m-%d%H:%M").replace(tzinfo=timezone.utc).astimezone()
    except (TypeError, ValueError):
        return None


def local_time(text, lang: str) -> str:
    """A time in UTC ("2026-12-28 15:50 UTC", "15:50 UTC") as people read it: by the clock of this server, without the date
    when it is today. What is not such a time stays as it is."""
    t, now = _local(text), datetime.now().astimezone()
    if t is None:
        return str(text)
    clock = t.strftime("%H:%M")
    if t.date() == now.date() or not re.match(r"\d{4}-", str(text).strip()):
        return clock
    day = ("%d %s" % (t.day, _MONTHS[t.month - 1]) if lang == "en" else "%d. %d." % (t.day, t.month))
    return "%s%s %s" % (day, "" if t.year == now.year else " %d" % t.year, clock)


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _lasted(a: str, b: str, lang: str) -> str:
    """"2 minuty (16:50 až 16:52)": how long something lasted comes first."""
    start, end, en = _local(a), _local(b), lang == "en"
    if not start or not end:
        return "%s – %s" % (a, b)
    last = end.strftime("%H:%M") if start.date() == end.date() else local_time(b, lang)
    n = int((end - start).total_seconds() // 60)
    if n < 1:
        length = "less than a minute" if en else "méně než minutu"
    else:
        n, unit = (n, 0) if n < 120 else (n // 60, 1) if n < 2880 else (n // 1440, 2)
        length = ("%d %s%s" % (n, ("minute", "hour", "day")[unit], "s" * (n > 1)) if en else
                  _count(n, *(("minutu", "minuty", "minut"), ("hodinu", "hodiny", "hodin"), ("den", "dny", "dní"))[unit]))
    return ("%s (%s to %s)" if en else "%s (%s až %s)") % (length, local_time(a, lang), last)


def _agent_offline(p: dict, lang: str) -> str:
    return _silent(p, lang) + machines_behind(p, lang)


def _silent(p: dict, lang: str) -> str:
    h, when, reason = p.get("host"), local_time(p.get("since") or "?", lang), p.get("reason") or "SIGTERM"
    if p.get("stopped"):
        if lang == "en":
            return (f"The agent on {h} was stopped ({reason}) and has not reported since {when}. "
                    f"If this was not planned, check who stopped the sentinel-agent service.")
        return (f"Agent na {h} byl zastaven ({reason}) a od {when} se nehlásí. "
                f"Pokud to nebyl plánovaný zásah, ověřte, kdo službu sentinel-agent zastavil.")
    if lang == "en":
        return (f"The agent on {h} has not reported since {when} — the machine is off, "
                f"unreachable over the network, or the agent ended without saying goodbye.")
    return (f"Agent na {h} se od {when} nehlásí — stroj je vypnutý, nedostupný po síti, "
            f"nebo agent skončil bez rozloučení.")


def unknown_root_login(p: dict, lang: str) -> str:
    """A login of root from an address or with a key Sentinel has not seen (root_logins.py)."""
    en, hosts = lang == "en", ", ".join(str(h) for h in p.get("hosts") or [])
    if p.get("more"):
        return (f"Further unknown logins of root over SSH on {hosts}; all of them are in the root audit." if en else
                f"Další neznámá přihlášení roota přes SSH na {hosts}; všechna jsou v Root auditu.")
    owner = p.get("key_owner") or ""
    if p.get("key_fp"):
        how = f"key {p['key_fp']}" if en else f"klíč {p['key_fp']}"
        how += f" ({owner})" if owner else " (not in any authorized_keys the agent reads)" if en else " (není v žádném authorized_keys, který agent čte)"
    else:
        how = f"method {p.get('auth')}, no key" if en else f"způsob {p.get('auth')}, bez klíče"
    if en:
        return (f"Unknown login of root over SSH from {p.get('ip')} on {hosts}: {how}. Sentinel has not seen this address with "
                f"this key before. If it is all right, ignore the finding or add the pair to deployment_logins; closed, it comes back with the next login.")
    return (f"Neznámé přihlášení roota přes SSH z {p.get('ip')} na {hosts}: {how}. Tuto adresu s tímto klíčem Sentinel dosud "
            f"neviděl. Je-li v pořádku, dejte nález ignorovat nebo dvojici doplňte do deployment_logins; zavřený se s dalším přihlášením vrátí.")


def aegis_sensor(p: dict, lang: str) -> str:
    h, en = p.get("host"), lang == "en"
    if p.get("kind") == "silent":
        since = local_time(p.get("since"), lang)
        return (f"The network sensor {h} has not reported since {since}: attacks on the network are not seen."
                if en else f"Síťová sonda {h} se od {since} nehlásí: útoky v síti nikdo nevidí.")
    if p.get("kind") == "suricata":
        return (f"Suricata on the sensor {h} does not run (state: {p.get('state')}): attacks on the network are not seen."
                if en else f"Suricata na sondě {h} neběží (stav: {p.get('state')}): útoky v síti nikdo nevidí.")
    err = p.get("error")
    if err:
        why = {"missing": ("the log of events is missing", "log událostí chybí"),
               "unreadable": ("the sensor may not read the log of events", "sonda nesmí číst log událostí")}.get(err, (err, err))[0 if en else 1]
    else:
        why = f"no event for {p.get('minutes')} min" if en else f"{p.get('minutes')} min žádná událost"
    return (f"The sensor {h} sees no traffic: {why}. Check Suricata, its log and the disk." if en
            else f"Sonda {h} nevidí provoz: {why}. Zkontrolujte Suricatu, její log a disk.")


def _root_host(key):
    parts = (key or "").split("|")
    if len(parts) == 3 and parts[2] == "agent_security_root_monitor":
        return parts[1]
    return None


def _root_people(key) -> dict:
    host = _root_host(key)
    if not host:
        return {}
    try:
        from . import root_audit
        return root_audit.session_people(host)
    except Exception:
        return {}


def _root_who(part: str, people: dict, lang: str) -> str:
    """Who is behind the terminal of one root session (from the root audit)."""
    m = re.search(r"\[ACTIVE\] (\S+)", part)
    p = people.get(m.group(1)) if m else None
    if not p:
        return ""
    en = str(lang).lower().startswith("en")
    kind, label = p.get("kind"), p.get("label") or ""
    if kind == "key":
        return (" Key: %s." if en else " Klíč: %s.") % label
    if kind == "vpn":
        return (" VPN user: %s." if en else " Uživatel VPN: %s.") % label
    if kind == "unknown_key":
        return " Unknown key." if en else " Neznámý klíč."
    if kind == "password":
        return " Password login." if en else " Přihlášení heslem."
    return ""


def text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
         key: str = None) -> str:
    """Readable sentence in language `lang` (cs/en); an unknown message is returned unchanged.
    After IP addresses, appends what is known about them (DNS name, VPN user, type)."""
    try:
        result = _text(message, lang, code, params, plugin, key)
    except Exception:        # params come from agents: a malformed one must not take the whole list down
        result = message or ""
    result = str(result)
    if not str(lang).lower().startswith("en"):
        result = czech_fragments(result)
    try:
        from . import address_info
        return address_info.enrich(result, lang)
    except Exception:
        return result


_THRESHOLD = re.compile(r" (?:Sensor (?P<s>.+?), t|T)hreshold (?P<v>[\d.]+) (?P<u>%|C) \((?P<k>checks\.[\w.\-]+)\)\.$")


def _text(message: str, lang: str = "cs", code: str = None, params: dict = None, plugin: str = None,
          key: str = None) -> str:
    lang = "en" if str(lang).lower().startswith("en") else "cs"
    # Older unusual-value records have no params — the metric is in the key
    # TELEMETRY_ANOMALY|<category>|<metric>, the values are in the message.
    if not params and str(key or "").startswith("TELEMETRY_ANOMALY|"):
        m = _ANOM_RE.search(message or "")
        parts = str(key).split("|", 2)
        if m and len(parts) == 3:
            code, params = "telemetry_anomaly", {"category": parts[1], "metric": parts[2],
                                                  "value": m["v"], "mean": m["a"], "direction": m["d"]}
    custom = _detector_description(plugin, message or "", lang)
    if custom:
        return custom
    if code == "telemetry_anomaly" and params and params.get("metric"):
        return _anomaly(params, lang)
    if code in ("prediction", "seccenter") and params and params.get("text_cs"):
        return str(params.get("text_en" if lang == "en" else "text_cs") or params["text_cs"])
    if code == "failed_units" and params and isinstance(params.get("units"), dict):
        return _units(params["units"], lang)
    if code == "auth_ban" and params and params.get("bans") and lang == "cs":
        try:
            return _auth_ban(params)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            return message or ""
    if code == "file_changed" and params and params.get("files"):
        out = _files(params["files"], lang)
        if params.get("dropped"):
            out += ("\n%s further changes are not listed here (too many)." if lang != "cs" else
                    "\nDalších změn, které zde nejsou vypsány (je jich příliš mnoho): %s.") % params["dropped"]
        return out
    if code == "ssh_host_key" and params and params.get("host") and lang == "cs":
        return ("Kontrola aktualizací přes SSH na %s neběží: klíč stroje neodpovídá záznamu v known_hosts, počet "
                "dostupných aktualizací proto není známý. Pokud se klíč změnil ze známého důvodu: ssh-keygen -R %s -f %s"
                % (params["host"], params["host"], params.get("file", "")))
    if code == "aegis_sensor" and params and params.get("host"):
        return aegis_sensor(params, lang)
    if code == "root_login_unknown" and params and params.get("hosts"):
        return unknown_root_login(params, lang)
    if code == "proxy_late_critical" and params and params.get("host"):
        return late_criticals(params, lang)
    if code == "agent_offline" and params and params.get("host"):
        return _agent_offline(params, lang)
    if code == "targets" and params and params.get("parts"):       # one finding about several things of a machine
        return "\n".join(_text(str(z.get("message") or ""), lang, z.get("code"), z.get("params"), plugin, key) for z in params["parts"])
    msg = message or ""
    limit = _THRESHOLD.search(msg)
    if limit:                                   # agent 2027.01.004 names the crossed limit after the sentence
        base = msg[:limit.start()]
        said = _text(base, lang, code, params, plugin, key)
        if said == base and lang == "cs":
            return msg
        sensor = ((" Čidlo %s." if lang == "cs" else " Sensor %s.") % limit["s"]) if limit["s"] else ""
        return "%s%s %s %s %s (%s)." % (said, sensor, "Mez" if lang == "cs" else "Threshold", limit["v"], limit["u"], limit["k"])
    if msg.startswith(_CT_READS):
        return _container_reads(msg) if lang == "cs" else msg
    if "[ACTIVE]" in msg and (" | " in msg or _root_host(key)):
        people = _root_people(key)
        return " ".join(text(part.strip(), lang) + _root_who(part, people, lang) for part in msg.split(" | "))
    for pattern, cs, en in _CATALOG:
        m = re.search(pattern, msg)
        if not m:
            continue
        g = {k: (v or "") for k, v in m.groupdict().items()}
        if "{ab_cs}" in cs:
            g["ab_cs"], g["ab_en"] = (_lasted(g["a"], g["b"], x) for x in ("cs", "en"))
        for k, v in g.items():
            if v.endswith(" UTC"):
                g[k] = local_time(v, lang)
        if lang == "cs" and g.get("f") and msg.startswith("Sentinel health ["):
            g["f"] = _self_check_cs(msg[17:].partition("]")[0], g["f"])
        g["k_cs"] = (", klíč %s" % g["k"]) if g.get("k") else ""
        g["k_en"] = (", key %s" % g["k"]) if g.get("k") else ""
        g["a_cs"] = (", cílový účet %s" % g["a"]) if g.get("a") else ""
        g["a_en"] = (", target account %s" % g["a"]) if g.get("a") else ""
        g["c_cs"] = CHECKS_CS.get(g.get("c", ""), g.get("c", ""))
        if "{s_sev}" in cs:
            for k in "st":
                g[k + "_sev"] = re.sub(r"\b(?:%s)\b" % "|".join(SEVERITY_CS), lambda x: SEVERITY_CS[x[0]], g[k])
        g["w_cs"] = _COUNTERS_CS.get(g.get("w", ""), g.get("w", ""))
        if "{w_en}" in en:                               # watched paths and credentials (api_guard)
            g["w_cs"], g["w_en"] = _WATCHED.get(g["w"], (g["w"], g["w"]))
        g["p_cs"] = "žádné" if g.get("p") == "none" else g.get("p", "")
        g["u1"] = re.split(r"[,\s]+", g["u"].strip())[0] if g.get("u") else ""
        for i, lng in enumerate(("cs", "en")):
            g["pr_" + lng] = ", ".join(re.sub(r"^(\d+) (.+)$", lambda x: "%s %s" % (_PROXY_COUNTS.get(x[2], (x[2],) * 2)[i], x[1]), part)
                                         for part in g.get("pr", "").split(", "))
            why = g.get("pw", "")
            stuck = re.fullmatch(r"no verdict, status (\d+)", why)
            g["pw_" + lng] = _PROXY_WHY.get(why, ("bez rozhodnutí, stav %s" % stuck[1] if stuck else why,
                                                  "no verdict, status %s" % stuck[1] if stuck else why))[i]
        g["d_cs"] = " Soubor na disku je novější: restartujte sentinel-proxy." if g.get("d") else ""
        g["l_en"] = {"proxy": "the proxy", "server": "Sentinel"}.get(g.get("l", ""), g.get("l", ""))
        g["l_cs"] = {"warning": "varovný", "critical": "kritický", "proxy": "proxy", "server": "Sentinelu"}.get(g.get("l", ""), g.get("l", ""))
        g["f_cs"] = (g.get("f", "").replace("reallocated sectors", "přemapovaných sektorů")
                     .replace("pending sectors", "čekajících sektorů").replace("uncorrectable sectors", "neopravitelných sektorů")
                     .replace("media errors", "chyb média").replace("(was ", "(dříve "))
        g["pl_x"] = re.sub(r"[\[\]']", "", g.get("pl", "")).replace("tcp:", "tcp/").replace("udp:", "udp/")
        _o = g.get("o", "").replace("tcp:", "tcp/").replace("udp:", "udp/")
        g["o_cs"] = (" Drží je: %s." % _o.replace("unknown process", "neznámý proces")
                     .replace("(user ", "(uživatel ").replace("packaged service", "služba z balíčku").replace("shortly after boot", "krátce po startu stroje")) if _o else ""
        g["o_en"] = (" Held by: %s." % _o) if _o else ""
        g["p_en"] = "none" if g.get("p") == "none" else g.get("p", "")
        g["vp_cs"] = (g.get("vp", "").replace("(process, user=", "(proces, uživatel ")
                      .replace(", from ", ", z ").replace(" tunnel", " tunel"))
        g["z_cs"] = (", " + g["z"]) if g.get("z") and "{z_cs}" in cs else g.get("z_cs", "")
        g["z_en"] = (", " + g["z"]) if g.get("z") and "{z_en}" in en else g.get("z_en", "")
        g["ai_cs"] = (g.get("ai", "").replace(" (started by ", " (spustil ").replace(" from ", " z ")
                      .replace("unknown", "neznámo"))
        try:
            out = (cs if lang == "cs" else en).format(**g)
        except (KeyError, IndexError):
            return msg
        if lang == "cs":
            # decimal comma for percent, degrees and volts ("85,5 %")
            out = re.sub(r"(\d)\.(\d+)(?=\s?(?:%|°C|V\b))", r"\1,\2", out)
        return out
    return msg


# ── Human-readable detector names ───────────────────────────────────────────
# Agent checks and Sentinel's own/public detectors. Detectors from other
# packages carry their name themselves (attribute display_name = {"cs": .., "en": ..}),
# so internal detector names do not have to be written here.
DETECTOR_NAMES = {
    "agent_pool_monitor": ("Pooly ZFS", "ZFS pools"),
    "agent_filesystem_errors": ("Chyby systému souborů", "File system errors"),
    "agent_network_interface_monitor": ("Chyby síťových rozhraní", "Network interface errors"),
    "agent_network_port_owner": ("Programy na portech 22, 80 a 443", "Programs on ports 22, 80 and 443"),
    "agent_pressure_monitor": ("Čekání na procesor, paměť a disk", "CPU, memory and I/O pressure"),
    "agent_timer_monitor": ("Časovače systemd", "Systemd timers"),
    "agent_security_kernel_settings": ("Nastavení jádra", "Kernel settings"),
    "agent_config_entries": ("Nastavení agenta", "Agent configuration"),
    "manual": ("Ruční nález", "Manual finding"),
    "agent_offline": ("Agent se nehlásí", "Agent not reporting"),
    "aegis_sensor": ("Síťová sonda nevidí provoz", "Network sensor sees nothing"),
    "agent_kernel_io_monitor": ("Čekání na disk (I/O)", "Disk I/O wait"),
    "agent_security_root_monitor": ("Přihlášení roota", "Root login"),
    "root_login": ("Neznámé přihlášení roota", "Unknown root login"),
    "agent_security_suspicious_activity": ("Podezřelá aktivita", "Suspicious activity"),
    "agent_security_file_change": ("Změna SSH klíčů nebo systémových souborů", "Changed SSH keys, cron or system files"),
    "agent_security_network_suid": ("SUID soubory na síťových discích", "SUID files on network file systems"),
    "agent_package_repository": ("Repozitáře balíčků", "Package repositories"),
    "agent_backup_repos": ("Záloha restic/borg/rsnapshot", "Backup of restic/borg/rsnapshot"),
    "agent_containers": ("Oprávnění kontejnerů", "Container privileges"),
    "agent_service_restarts": ("Opakované restarty služeb", "Repeated service restarts"),
    "agent_systemd_global_monitor": ("Selhané jednotky systemd", "Failed systemd units"),
    "agent_network_port_security": ("Nové síťové porty", "New network ports"),
    "agent_process_zombie_monitor": ("Zombie procesy", "Zombie processes"),
    "agent_security_vulnerability_scan": ("Bezpečnostní aktualizace", "Security updates"),
    "agent_memory_monitor": ("Paměť", "Memory"),
    "agent_security_auth_failures": ("Neúspěšná přihlášení", "Failed logins"),
    "agent_security_auth_ban": ("Zablokované zdroje útoku", "Blocked attack sources"),
    "agent_security_auth_ban_failed": ("Selhalo zablokování zdroje", "Source ban failed"),
    "agent_storage_capacity_monitor": ("Zaplnění disku", "Disk usage"),
    "agent_network_dns_monitor": ("DNS", "DNS"),
    "agent_kernel_oom_monitor": ("Nedostatek paměti (OOM)", "Out of memory (OOM)"),
    "agent_security_user_ssh_keys": ("SSH klíče uživatelů", "User SSH keys"),
    "agent_security_firewall_fail2ban": ("Fail2ban", "Fail2ban"),
    "agent_mounts_monitor": ("Připojené svazky", "Mounts"),
    "agent_system_time_sync": ("Synchronizace času", "Time sync"),
    "agent_security_reboot_required": ("Potřeba restartu", "Reboot needed"),
    "agent_security_priv_groups": ("Privilegované skupiny", "Privileged groups"),
    "agent_kernel_taint_monitor": ("Stav jádra (taint)", "Kernel taint"),
    "agent_ai_response": ("Reakce na AI nástroje", "AI tool response"),
    "agent_ai_session_monitor": ("AI sezení", "AI sessions"),
    "agent_services_monitor": ("Služby", "Services"),
    "agent_temperature_monitor": ("Teplota", "Temperature"),
    "agent_core_updater": ("Aktualizace agenta", "Agent updates"),
    "agent_ssd_wearout_monitor": ("Opotřebení a sektory disku", "Disk wear and sectors"),
    "agent_filesystem_readonly_monitor": ("Souborový systém jen pro čtení", "Read-only filesystem"),
    "agent_disk_health_monitor": ("Zdraví disku (SMART)", "Disk health (SMART)"),
    "agent_raid_monitor": ("RAID", "RAID"),
    "agent_backup_pbs": ("Zálohy PBS", "PBS backups"),
    "agent_backup_pbs_access": ("Kontrola záloh PBS nemá přístup", "PBS backup check has no access"),
    "agent_ssl_cert_monitor": ("Certifikáty", "Certificates"),
    "agent_security_needrestart": ("Služby se starými knihovnami", "Services using old libraries"),
    "agent_security_unattended_upgrades": ("Automatické aktualizace", "Automatic updates"),
    "agent_security_kernel_cve": ("Zranitelnosti jádra", "Kernel vulnerabilities"),
    "agent_security_package_integrity": ("Integrita balíčků", "Package integrity"),
    "agent_security_outbound_monitor": ("Podezřelá odchozí spojení", "Suspicious outbound connections"),
    "agent_netfilter_monitor": ("Tabulka spojení firewallu", "Firewall connection table"),
    "agent_network_reachability": ("Dostupnost cílů", "Reachability"),
    "agent_network_http_monitor": ("Kontrola HTTP", "HTTP check"),
    "agent_network_ip_monitor": ("Změna IP adresy", "IP address change"),
    "agent_network_bandwidth_monitor": ("Datový tok", "Bandwidth"),
    "agent_fan_monitor": ("Ventilátory", "Fans"),
    "agent_ups_monitor": ("UPS", "UPS"),
    "agent_network_mdns_monitor": ("Konflikt jména v síti (mDNS)", "mDNS name conflict"),
    "agent_rpi_power_monitor": ("Napájení Raspberry Pi", "Raspberry Pi power"),
    "agent_user_load": ("Zátěž od uživatelů", "User load"),
    "agent_netconfig_firewall": ("Změna firewallu", "Firewall change"),
    "agent_netconfig_routes": ("Změna směrování", "Routing change"),
    "agent_netconfig_vpn": ("Vlastní VPN / tunel", "User VPN / tunnel"),
    "agent_netconfig_dns": ("Změna DNS", "DNS change"),
    "aegis_ids": ("Útok v síti", "Attack on the network"),
    "overwatch_nodes": ("Uzly mimo provoz", "Nodes out of service"),
    "hw_trend": ("Předpověď hardwaru", "Hardware forecast"),
    "seccenter": ("Security Center", "Security Center"),
    "sensor_trend": ("Předpověď senzorů", "Sensor forecast"),
    "agent_cycle_monitor": ("Doba cyklu agenta", "Agent cycle time"),
    "system_detector": ("Chyby v systémovém logu", "System log errors"),
    "services_detector": ("Služby", "Services"),
    "telemetry_anomaly": ("Neobvyklá hodnota metriky", "Unusual metric value"),
    "service_monitor": ("Dostupnost služeb", "Service availability"),
    "sentinel_self_check": ("Kontrola Sentinelu", "Sentinel self-check"),
    "agent_self_integrity": ("Integrita agenta", "Agent integrity"),
    "agent_self_config": ("Konfigurace agenta", "Agent configuration"),
    "agent_self_config_copies": ("Kopie konfigurace agenta", "Agent configuration copies"),
    "agent_package_rights": ("Práva služeb Sentinelu", "Rights of the Sentinel services"),
    "agent_self_unit": ("Jednotka agenta", "Agent unit"),
    "agent_self_restart": ("Restarty agenta", "Agent restarts"),
    "agent_reaction_pending": ("Reakce čeká na schválení", "Reaction waiting for approval"),
    "agent_response_approved": ("Schválená reakce agenta", "Approved agent reaction"),
    "agent_approval_key": ("Klíč pro ověření schválení", "Approval verification key"),
    "agent_self_admin": ("Ochrana správce před blokací", "Administrator protected from bans"),
    "agent_clock": ("Hodiny stroje", "Machine clock"),
    "agent_transport_security": ("Nechráněné spojení agenta", "Unprotected connection of the agent"),
    "agent_state_file": ("Stavový soubor agenta", "State file of the agent"),
    "agent_server_route": ("Cesta agenta k Sentinelu", "Agent's route to Sentinel"),
    "proxy_late_critical": ("Kritické nálezy z doby výpadku", "Critical findings from an outage"),
    "proxy_queue": ("Fronta v proxy", "Queue in the proxy"),
    "proxy_loss": ("Ztracená hlášení v proxy", "Reports lost in the proxy"),
    "proxy_server": ("Spojení proxy se Sentinelem", "Connection of the proxy to Sentinel"),
    "proxy_certificate": ("Certifikát pro proxy", "Certificate for the proxy"),
    "proxy_refused": ("Požadavky odmítnuté v proxy", "Requests refused by the proxy"),
    "ssh_host_key": ("SSH klíč stroje", "SSH host key"),
    "agent_upgrade": ("Aktualizace agenta", "Agent update"),
    "sentinel_alert_backup": ("Záloha dat Alertu", "Alert data backup"),
    "sentinel_alert_decoy": ("Použitý návnadový klíč", "Decoy key used"),
    "sentinel_alert_maze": ("Útočník v návnadové hře", "Attacker in the decoy game"),
    "agent_decoy_read": ("Přečtený návnadový soubor", "Decoy file read"),
    "agent_decoy_watch": ("Sledování návnady nejde nastavit", "Decoy file watch cannot be set up"),
    "sentinel_alert_geoip_db": ("Databáze GeoLite2 v Alertu", "GeoLite2 databases in Alert"),
    "agent_audit_writing": ("Zápis audit logu", "Audit log writing"),
    "agent_event_loss": ("Ztracené události agenta", "Lost agent events"),
    "agent_check_breaker": ("Pozastavené kontroly agenta", "Paused agent checks"),
    "agent_audit_log": ("Záznam reakcí agenta", "Agent reaction record"),
    "agent_self_tamper": ("Zásah proti agentovi", "Tampering with the agent"),
    "agent_log_integrity": ("Integrita logů", "Log integrity"),
    "sentinel_api_watch": ("Dohled nad API", "API watch"),
    "port_security": ("Skenování portů", "Port scans"),
    "port_detector": ("Síťové porty", "Network ports"),
    "fail2ban_honeypot": ("Honeypot", "Honeypot"),
    "fail2ban": ("Fail2ban", "Fail2ban"),
    "audit_detector": ("Audit systému", "System audit"),
    "ha_detector": ("Home Assistant", "Home Assistant"),
    "temperature_detector": ("Teplota", "Temperature"),
    "capacity_detector": ("Kapacita", "Capacity"),
    "availability_detector": ("Dostupnost", "Availability"),
    "detector_security": ("Bezpečnostní log", "Security log"),
}


# What a changed watched file is, for the title of a notification; anything else is a system file.
_CHANGE_KINDS = (
    (re.compile(r"/\.ssh/[^/]*$"), ("SSH klíče", "SSH keys")),
    (re.compile(r"^/etc/(passwd|shadow|group|gshadow)-?$"), ("účty a skupiny", "accounts and groups")),
    (re.compile(r"^/etc/sudoers(\.d/|$)"), ("sudo", "sudo")),
    (re.compile(r"^/(etc/cron[^/]*|var/spool/cron)(/|$)"), ("cron", "cron")),
    (re.compile(r""), ("systémové soubory", "system files")),
)


def file_change_name(files, lang: str = "cs") -> str:
    """Says which kinds of watched files changed; the name of the detector when the report names no file."""
    paths = [str(z["path"]) for z in files if isinstance(z, dict) and z.get("path")] if isinstance(files, list) else []
    if not paths:
        return detector_name("agent_security_file_change", lang)
    en = str(lang).lower().startswith("en")
    found = {next(i for i, (pat, _names) in enumerate(_CHANGE_KINDS) if pat.search(p)) for p in paths}
    return ("Changed: " if en else "Změna: ") + ", ".join(_CHANGE_KINDS[i][1][en] for i in sorted(found))


def detector_name(plugin: str, lang: str = "cs") -> str:
    """Human-readable detector name: detector display_name -> DETECTOR_NAMES -> readable ID."""
    p = str(plugin or "")
    i = 1 if str(lang).lower().startswith("en") else 0
    try:
        from . import plugin_manager
        for _, inst in plugin_manager.active_plugins:
            if getattr(inst, "name", None) == p and isinstance(getattr(inst, "display_name", None), dict):
                dn = inst.display_name
                return dn.get("en" if i else "cs") or dn.get("cs") or p
    except Exception:
        pass
    if p in DETECTOR_NAMES:
        return DETECTOR_NAMES[p][i]
    name = p
    for pref in ("agent_", "detector_"):
        if name.startswith(pref):
            name = name[len(pref):]
    name = name.replace("_", " ").strip()
    return (name[:1].upper() + name[1:]) if name else p
