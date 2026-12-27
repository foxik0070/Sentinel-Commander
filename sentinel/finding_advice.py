"""Why a finding matters and what to do about it, for the finding detail in the UI.

Keyed by detector, written for the frequent ones. A detector without an entry gets no advice (the detail then looks
as before): an invented generic sentence would only take up space. The texts describe the kind of finding, never the
particular machine, so they promise nothing Sentinel has not measured.
"""

# detector: ((why cs, steps cs), (why en, steps en))
_ADVICE = {
    "agent_storage_capacity_monitor": (
        ("Když místo dojde, služby přestanou zapisovat: databáze se zastaví, logy a zálohy se nedokončí.",
         ["Zjistit, co místo zabírá: du -xhd1 na daném svazku.", "Smazat, co se dá znovu vytvořit: staré logy, mezipaměť balíčků, nepoužívané obrazy kontejnerů.",
          "Zkrátit dobu uchování dat. Když to nestačí, svazek zvětšit."]),
        ("When the space runs out, services stop writing: databases halt, logs and backups are left unfinished.",
         ["Find what takes the space: du -xhd1 on that file system.", "Delete what can be created again: old logs, the package cache, unused container images.",
          "Shorten the retention. If that is not enough, extend the volume."])),
    "agent_offline": (
        ("Dokud se agent nehlásí, Sentinel o stroji nic neví: nové útoky ani poruchy na něm neuvidí.",
         ["Ověřit, že stroj běží a je v síti.", "Na stroji: systemctl status sentinel-agent.", "Když je stroj vypnutý záměrně, vypnout u něj hlídání výpadku ve Správě agentů."]),
        ("While the agent is silent, Sentinel knows nothing about the machine: it will not see new attacks or failures there.",
         ["Check that the machine is running and on the network.", "On the machine: systemctl status sentinel-agent.", "If it is off on purpose, turn off its outage watch in Agent management."])),
    "agent_systemd_global_monitor": (
        ("Služba, která selhala, neběží, a sama se většinou už nespustí.",
         ["Zjistit příčinu: systemctl status a journalctl -u <služba>.", "Opravit příčinu a službu spustit.", "Nepotřebnou službu zakázat, ať se nehlásí znovu."]),
        ("A failed service is not running and usually will not start again by itself.",
         ["Find the cause: systemctl status and journalctl -u <service>.", "Fix the cause and start the service.", "Disable a service you do not need, so that it is not reported again."])),
    "agent_services_monitor": (
        ("Hlídaná služba neběží, takže to, co na ní závisí, nefunguje.",
         ["Zjistit příčinu: systemctl status a journalctl -u <služba>.", "Službu spustit a ověřit, že zůstala běžet."]),
        ("A watched service is not running, so whatever depends on it does not work.",
         ["Find the cause: systemctl status and journalctl -u <service>.", "Start the service and check that it stays up."])),
    "agent_service_restarts": (
        ("Služba stále padá a znovu startuje. Navenek může vypadat v pořádku, ale mezi pády neodpovídá.",
         ["Najít poslední chybu před pádem: journalctl -u <služba>.", "Zkontrolovat paměť, konfiguraci a závislosti služby."]),
        ("The service keeps crashing and starting. It may look fine from outside, but it does not answer between the crashes.",
         ["Find the last error before a crash: journalctl -u <service>.", "Check the memory, configuration and dependencies of the service."])),
    "agent_security_vulnerability_scan": (
        ("Na stroji čekají aktualizace. Chyby, které opravují ty bezpečnostní, jsou veřejně popsané.",
         ["Podívat se do Zranitelností, které z nich se už zneužívají, a začít jimi.", "Nainstalovat aktualizace.", "Po aktualizaci jádra nebo základních knihoven stroj restartovat."]),
        ("Updates are waiting on the machine. The flaws that the security ones fix are publicly described.",
         ["See in Vulnerabilities which of them are already exploited, and start there.", "Install the updates.", "Reboot after a kernel or core library update."])),
    "agent_security_kernel_cve": (
        ("Chyba v jádře může místnímu uživateli dát práva roota.",
         ["Nainstalovat opravené jádro.", "Restartovat stroj: do restartu běží staré jádro."]),
        ("A kernel flaw can give a local user root rights.",
         ["Install the fixed kernel.", "Reboot the machine: the old kernel runs until then."])),
    "agent_security_reboot_required": (
        ("Oprava je nainstalovaná, ale do restartu běží dál stará verze.",
         ["Naplánovat restart v klidné době.", "Po restartu ověřit, že služby běží."]),
        ("The fix is installed, but the old version keeps running until a reboot.",
         ["Plan a reboot for a quiet time.", "Check the services after the reboot."])),
    "agent_security_needrestart": (
        ("Služby používají starou verzi knihoven, i když je opravená verze už nainstalovaná.",
         ["Restartovat vypsané služby.", "Když je jich hodně nebo mezi nimi je systemd či dbus, je jistější restart stroje."]),
        ("Services still use the old version of libraries although the fixed one is installed.",
         ["Restart the listed services.", "If there are many, or systemd or dbus is among them, rebooting is safer."])),
    "agent_security_unattended_upgrades": (
        ("Bez automatických aktualizací zůstávají bezpečnostní opravy ležet, dokud je někdo nenainstaluje ručně.",
         ["Zjistit, proč aktualizace neběží: log unattended-upgrades nebo dnf-automatic.", "Zapnout je, nebo stroj zařadit do pravidelné správy."]),
        ("Without automatic updates, security fixes wait until somebody installs them by hand.",
         ["Find out why the updates do not run: the log of unattended-upgrades or dnf-automatic.", "Turn them on, or include the machine in regular maintenance."])),
    "agent_package_repository": (
        ("Z nefunkčního repozitáře nepřijdou aktualizace, ani bezpečnostní.",
         ["Spustit apt update nebo dnf makecache a přečíst chybu.", "Opravit adresu nebo klíč repozitáře, nepotřebný repozitář odebrat."]),
        ("A broken repository delivers no updates, not even security ones.",
         ["Run apt update or dnf makecache and read the error.", "Fix the address or key of the repository; remove one you do not need."])),
    "agent_security_auth_failures": (
        ("Mnoho neúspěšných přihlášení obvykle znamená hádání hesel, někdy jen zapomenuté heslo v nějakém skriptu.",
         ["Podívat se, odkud pokusy jdou a na jaké účty.", "Cizí adresu zablokovat. U vlastní adresy opravit heslo nebo klíč.", "Pokud to jde, vypnout přihlášení heslem."]),
        ("Many failed logins usually mean password guessing, sometimes just a forgotten password in a script.",
         ["See where the attempts come from and which accounts they target.", "Block a foreign address. For your own, fix the password or key.", "Turn off password login if you can."])),
    "agent_security_auth_ban": (
        ("Agent zdroj útoku zablokoval. Dokud blokace trvá, další pokusy z této adresy neprojdou.",
         ["Zkontrolovat, že adresa nepatří někomu od vás.", "Omylem zablokovanou adresu uvolnit a přidat mezi povolené."]),
        ("The agent has blocked the source of the attack. While the ban lasts, further attempts from that address do not get through.",
         ["Check that the address does not belong to one of your people.", "Release an address blocked by mistake and add it to the allowed ones."])),
    "agent_security_auth_ban_failed": (
        ("Útok byl rozpoznán, ale blokace se nepovedla. Útočník může pokračovat.",
         ["Zablokovat adresu na firewallu nebo routeru ručně.", "V logu agenta najít, proč blokace selhala."]),
        ("The attack was recognised, but the ban failed. The attacker can go on.",
         ["Block the address on the firewall or router by hand.", "Find in the agent log why the ban failed."])),
    "agent_security_suspicious_activity": (
        ("Na stroji běží nebo proběhlo něco, co se podobá útoku. Může jít i o běžnou práci správce.",
         ["Zjistit, kdo příkaz spustil a proč.", "Pokud ho nikdo nezná, odpojit stroj od sítě a zachovat ho pro rozbor. Nerestartovat."]),
        ("Something resembling an attack runs or ran on the machine. It may also be ordinary administrator work.",
         ["Find out who ran the command and why.", "If nobody knows it, disconnect the machine from the network and keep it for analysis. Do not reboot."])),
    "agent_security_file_change": (
        ("Přes SSH klíče, cron a systémové soubory si útočník zajišťuje návrat. Stejně ale vypadá i běžná změna správce.",
         ["Ověřit, kdo a proč soubor změnil.", "Neznámou změnu vrátit, klíč odebrat a projít přihlášení z té doby."]),
        ("SSH keys, cron and system files are how an attacker secures a way back. An ordinary administrator change looks the same.",
         ["Check who changed the file and why.", "Revert an unknown change, remove the key and go through the logins from that time."])),
    "agent_security_user_ssh_keys": (
        ("Kdo má klíč v authorized_keys, přihlásí se bez hesla, i když se heslo účtu změní.",
         ["Ověřit, komu klíč patří.", "Neznámý klíč odebrat a projít přihlášení tohoto účtu."]),
        ("Whoever has a key in authorized_keys logs in without a password, even after the password changes.",
         ["Check whose key it is.", "Remove an unknown key and go through the logins of the account."])),
    "agent_security_root_monitor": (
        ("Root může na stroji vše, včetně smazání stop. Každé takové přihlášení má mít známý důvod.",
         ["Ověřit, že jde o vašeho správce.", "Neznámé přihlášení ukončit, změnit klíče a hesla a stroj prověřit."]),
        ("Root can do anything on the machine, including erasing traces. Every such login should have a known reason.",
         ["Check that it is one of your administrators.", "End an unknown login, change keys and passwords and examine the machine."])),
    "agent_security_priv_groups": (
        ("Členství v privilegované skupině, například sudo nebo docker, dává účtu prakticky práva roota.",
         ["Ověřit, že účet ta práva má mít.", "Jinak ho ze skupiny odebrat."]),
        ("Membership in a privileged group, such as sudo or docker, practically gives the account root rights.",
         ["Check that the account is meant to have them.", "Otherwise remove it from the group."])),
    "agent_security_outbound_monitor": (
        ("Neobvyklé odchozí spojení může být ovládání napadeného stroje nebo odesílání dat.",
         ["Zjistit, který proces spojení drží a komu patří.", "Prověřit cílovou adresu.", "Neznámý proces zastavit až po zapsání jeho cesty, uživatele a rodiče."]),
        ("An unusual outbound connection may be remote control of a compromised machine or data being sent out.",
         ["Find which process holds the connection and whose it is.", "Check the target address.", "Stop an unknown process only after noting its path, user and parent."])),
    "agent_security_package_integrity": (
        ("Soubor z balíčku se liší od toho, co balíček nainstaloval. Může to být ruční úprava i podvržený program.",
         ["Ověřit, jestli změnu udělal někdo z vás.", "Jinak balíček přeinstalovat z důvěryhodného zdroje a stroj prověřit."]),
        ("A packaged file differs from what the package installed. It may be a manual edit or a planted program.",
         ["Check whether one of you made the change.", "Otherwise reinstall the package from a trusted source and examine the machine."])),
    "agent_network_port_security": (
        ("Každý otevřený port je další cesta ke stroji.",
         ["Zjistit, která služba port otevřela.", "Potřebnou službu omezit firewallem na ty, kdo ji mají používat. Nepotřebnou vypnout."]),
        ("Every open port is another way to the machine.",
         ["Find which service opened the port.", "Limit a needed service by the firewall to those who should use it. Turn off one you do not need."])),
    "agent_memory_monitor": (
        ("Když paměť dojde, jádro ukončí některý proces a výběr nemusí padnout na viníka.",
         ["Najít největší spotřebu: ps aux --sort=-rss.", "Omezit nebo restartovat proces, kterému spotřeba roste.", "Když je spotřeba oprávněná, paměť přidat."]),
        ("When memory runs out, the kernel kills a process, and not necessarily the one to blame.",
         ["Find the largest consumer: ps aux --sort=-rss.", "Limit or restart a process that keeps growing.", "If the use is legitimate, add memory."])),
    "agent_kernel_oom_monitor": (
        ("Paměť došla a jádro ukončilo proces. Jeho služba od té doby nemusí běžet.",
         ["Ověřit, že ukončená služba zase běží.", "Zjistit, co paměť spotřebovalo.", "Nastavit službě limit, nebo přidat paměť."]),
        ("Memory ran out and the kernel killed a process. Its service may not be running since.",
         ["Check that the killed service is running again.", "Find what used up the memory.", "Set a limit for the service, or add memory."])),
    "agent_kernel_io_monitor": (
        ("Procesy dlouho čekají na disk, stroj se zdá pomalý nebo zamrzlý.",
         ["Najít, kdo disk zatěžuje: iotop nebo pidstat -d.", "Zkontrolovat zdraví disku a síťové úložiště.", "Zálohy a údržbu posunout do klidné doby."]),
        ("Processes wait for the disk for a long time; the machine seems slow or frozen.",
         ["Find what loads the disk: iotop or pidstat -d.", "Check the disk health and network storage.", "Move backups and maintenance to a quiet time."])),
    "agent_disk_health_monitor": (
        ("Disk sám hlásí, že selhává. Může přestat fungovat kdykoli.",
         ["Hned ověřit, že existuje čerstvá záloha.", "Objednat a vyměnit disk."]),
        ("The disk itself reports that it is failing. It may stop working at any time.",
         ["Make sure right now that a fresh backup exists.", "Order and replace the disk."])),
    "agent_ssd_wearout_monitor": (
        ("Vadné sektory znamenají, že disk selhává; vysoké opotřebení, že se blíží konec jeho životnosti.",
         ["Ověřit čerstvou zálohu.", "Vadné sektory: disk vyměnit co nejdřív.", "Jen opotřebení: naplánovat výměnu a sledovat, jak rychle roste."]),
        ("Bad sectors mean the disk is failing; high wear means it is nearing the end of its life.",
         ["Make sure there is a fresh backup.", "Bad sectors: replace the disk as soon as possible.", "Wear only: plan the replacement and watch how fast it grows."])),
    "agent_raid_monitor": (
        ("Pole běží bez rezervy nebo se obnovuje: výpadek dalšího disku teď může znamenat ztrátu dat.",
         ["Podívat se na stav pole: cat /proc/mdstat nebo zpool status.", "Když se pole právě obnovuje, počkat na konec a žádný disk nevytahovat.", "Ověřit zálohu.", "Vypadlý disk vyměnit a počkat na dokončení obnovy."]),
        ("The array has no redundancy left or is being rebuilt: another failed disk may now mean data loss.",
         ["Look at the state of the array: cat /proc/mdstat or zpool status.", "If it is being rebuilt, wait until it ends and pull out no disk.", "Check the backup.", "Replace the disk that dropped out and wait until the array is rebuilt."])),
    "agent_filesystem_readonly_monitor": (
        ("Jádro přepnulo svazek jen pro čtení, obvykle kvůli chybě disku. Služby nemohou zapisovat.",
         ["Najít příčinu: dmesg.", "Zkontrolovat zdraví disku a zálohu.", "Odpojený svazek opravit: fsck, u XFS xfs_repair."]),
        ("The kernel switched the file system to read-only, usually because of a disk error. Services cannot write.",
         ["Find the cause: dmesg.", "Check the disk health and the backup.", "Repair the file system once it is unmounted: fsck, on XFS xfs_repair."])),
    "agent_mounts_monitor": (
        ("Svazek, který má být připojený, chybí nebo neodpovídá. Služby pak zapisují jinam nebo čekají.",
         ["Ověřit, že úložiště a síť k němu jsou dostupné.", "Svazek neodpovídá: nejdřív opravit úložiště nebo síť, příkazy nad ním by se zasekly.", "Svazek chybí: připojit ho (mount -a) a zkontrolovat, jestli se mezitím nezapisovalo do prázdného adresáře."]),
        ("A file system that should be mounted is missing or does not answer. Services then write elsewhere or wait.",
         ["Check that the storage and the network to it are reachable.", "It does not answer: repair the storage or the network first, commands on it would hang.", "It is missing: mount it (mount -a) and check whether anything was written into the empty directory in the meantime."])),
    "agent_ssl_cert_monitor": (
        ("Po vypršení certifikátu odmítnou prohlížeče a klienti spojení.",
         ["Certifikát obnovit.", "Znovu načíst službu, která ho používá.", "Zjistit, proč neproběhla automatická obnova."]),
        ("Once the certificate expires, browsers and clients refuse to connect.",
         ["Renew the certificate.", "Reload the service that uses it.", "Find out why the automatic renewal did not run."])),
    "agent_backup_pbs": (
        ("Bez čerstvé zálohy se po poruše nebo útoku vrátíte jen ke starému stavu, nebo vůbec.",
         ["Přečíst chybu poslední úlohy na zálohovacím serveru.", "Opravit příčinu a zálohu spustit ručně.", "Občas vyzkoušet obnovu."]),
        ("Without a fresh backup, a failure or an attack takes you back to an old state, or nowhere.",
         ["Read the error of the last job on the backup server.", "Fix the cause and run the backup by hand.", "Try a restore from time to time."])),
    "agent_backup_repos": (
        ("Bez čerstvé zálohy se po poruše nebo útoku vrátíte jen ke starému stavu, nebo vůbec.",
         ["Přečíst log poslední zálohy.", "Opravit příčinu a zálohu spustit ručně.", "Občas vyzkoušet obnovu."]),
        ("Without a fresh backup, a failure or an attack takes you back to an old state, or nowhere.",
         ["Read the log of the last backup.", "Fix the cause and run the backup by hand.", "Try a restore from time to time."])),
    "agent_temperature_monitor": (
        ("Při vysoké teplotě se stroj zpomalí nebo vypne a součásti rychleji stárnou.",
         ["Zkontrolovat ventilátory, prach a teplotu v místnosti.", "Zjistit, jestli teplotu nezpůsobila neobvyklá zátěž."]),
        ("At high temperature the machine slows down or shuts off, and its parts age faster.",
         ["Check the fans, dust and room temperature.", "Find out whether an unusual load caused it."])),
    "agent_system_time_sync": (
        ("S posunutým časem selhává přihlašování i ověřování certifikátů a záznamy událostí na sebe nenavazují.",
         ["Zkontrolovat službu chrony nebo systemd-timesyncd.", "Ověřit, že jsou časové servery dostupné."]),
        ("With a shifted clock, logins and certificate checks fail and event records do not line up.",
         ["Check the chrony or systemd-timesyncd service.", "Make sure the time servers are reachable."])),
    "agent_network_dns_monitor": (
        ("Bez překladu jmen nefungují aktualizace, pošta ani většina služeb.",
         ["Ověřit nastavené servery: /etc/resolv.conf nebo resolvectl.", "Vyzkoušet překlad proti každému z nich zvlášť."]),
        ("Without name resolution, updates, mail and most services do not work.",
         ["Check the configured servers: /etc/resolv.conf or resolvectl.", "Try to resolve a name against each of them separately."])),
    "agent_decoy_read": (
        ("Návnadový soubor nemá k ničemu sloužit, takže ho nikdo nemá důvod číst. Výjimkou jsou zálohy a antivirus.",
         ["Zjistit, který proces a uživatel ho četl.", "Zálohu nebo antivirus zařadit mezi výjimky.", "Jinak považovat účet za napadený a stroj prověřit."]),
        ("A decoy file serves no purpose, so nobody has a reason to read it. Backups and antivirus are the exception.",
         ["Find which process and user read it.", "Add a backup or antivirus to the exceptions.", "Otherwise treat the account as compromised and examine the machine."])),
    "aegis_sensor": (
        ("Dokud sonda nevidí provoz, útoky v síti nikdo nerozpozná.",
         ["Zkontrolovat službu Suricata na sondě a místo na jejím disku.", "Ověřit zapojení síťových rozhraní."]),
        ("While the sensor sees no traffic, nobody recognises attacks on the network.",
         ["Check the Suricata service on the sensor and its free disk space.", "Check that the network interfaces are connected."])),
    "telemetry_anomaly": (
        ("Hodnota se odchýlila od toho, co je u tohoto stroje obvyklé. Sama o sobě nemusí znamenat závadu.",
         ["Porovnat čas s tím, co se na stroji dělo: aktualizace, záloha, nová úloha.", "Když odchylka trvá bez vysvětlení, hledat příčinu v procesech."]),
        ("The value departed from what is usual for this machine. By itself it need not mean a fault.",
         ["Compare the time with what was going on: an update, a backup, a new job.", "If it lasts without an explanation, look for the cause among the processes."])),
}


def advice(plugin: str, lang: str = "cs"):
    """{"why": sentence, "steps": [..]} for a detector, or None when there is no text for it."""
    entry = _ADVICE.get(str(plugin or ""))
    if not entry:
        return None
    why, steps = entry[1 if str(lang).lower().startswith("en") else 0]
    return {"why": why, "steps": list(steps)}
