"""What a rule of the network sensor means, in one short sentence for a person. Only the well-known families of the
Emerging Threats rules: a rule that is not recognised keeps its own text."""
import re

from .aegis_block import BLACKLIST_PREFIXES

# (rule, Czech, English), the first match wins; a rule says what the traffic looks like, not that an attack succeeded
_FAMILIES = [(re.compile(r, re.I), cs, en) for r, cs, en in (
    ("|".join(re.escape(p) for p in BLACKLIST_PREFIXES), "Adresa ze seznamu známých útočníků", "Address from a list of known attackers"),
    (r"ET TOR ", "Spojení se sítí Tor", "Connection with the Tor network"),
    (r"ET SCAN .*\bSSH\b", "Zkouší se dostat na SSH", "Tries to reach SSH"),
    (r"ET SCAN .*\b(RDP|MS Terminal Server|VNC)\b", "Zkouší vzdálenou plochu", "Tries remote desktop"),
    (r"ET SCAN .*\b(MySQL|MSSQL|PostgreSQL|Oracle SQL|Redis|MongoDB)\b", "Hledá přístupnou databázi", "Looks for an open database"),
    (r"ET SCAN .*\b(SIP|SipVicious|sipsak|sundayddr)\b", "Hledá telefonní ústřednu", "Looks for a phone exchange"),
    (r"ET SCAN .*(Nikto|sqlmap|DirBuster|Gobuster|WPScan|ZmEu|Nessus|OpenVAS|Acunetix|Nuclei|w3af|Web App)",
     "Hledá díry ve webu", "Looks for holes in a web site"),
    (r"ET SCAN ", "Zjišťuje, co v síti běží", "Finds out what runs in the network"),
    (r"ET (WEB_SERVER|WEB_SPECIFIC_APPS) ", "Zkouší útok na web", "Tries an attack on a web site"),
    (r"ET (EXPLOIT|EXPLOIT_KIT) ", "Zkouší zneužít chybu v zařízení nebo programu", "Tries to exploit a flaw in a device or program"),
    (r"ET PHISHING ", "Provoz jako u podvodné stránky", "Traffic like that of a phishing page"),
    (r"ET (COINMINER|.*\b(CoinMiner|Cryptocurrency Miner)\b)", "Provoz jako při těžbě kryptoměn", "Traffic like cryptocurrency mining"),
    (r"ET (MALWARE|TROJAN|MOBILE_MALWARE|WORM) ", "Provoz jako u škodlivého programu", "Traffic like that of malware"),
    (r"ET ATTACK_RESPONSE ", "Odpověď, jaká bývá po úspěšném útoku", "An answer usual after a successful attack"),
    (r"ET DOS ", "Provoz jako při zahlcení služby", "Traffic like a denial of service"),
    (r"ET P2P ", "Sdílení souborů (P2P)", "File sharing (P2P)"),
)]


def human(signature, lang="cs") -> str:
    s = str(signature or "")
    return next((en if lang == "en" else cs for r, cs, en in _FAMILIES if r.match(s)), s)
