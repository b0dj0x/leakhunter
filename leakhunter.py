#!/usr/bin/env python3
"""
LeakHunter — Threat Actor Intelligence & Breach Monitoring
"""

import sys, os, json, time, argparse, re, hashlib
from datetime import datetime, timezone
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
except ImportError:
    sys.exit("[!] pip install requests")
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.tree import Tree
    from rich import box
except ImportError:
    sys.exit("[!] pip install rich")

console = Console()
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ASCII = [
    "████████ ███████ ███████ ███    ███ ██    ██  ██████  ███████",
    "   ██    ██      ██      ████  ████ ██    ██ ██    ██ ██     ",
    "   ██    █████   █████   ██ ████ ██ ██    ██ ██    ██ █████  ",
    "   ██    ██      ██      ██  ██  ██  ██  ██  ██    ██ ██     ",
    "   ██    ███████ ███████ ██      ██   ████    ██████  ███████",
    " ██      ██           ██ ██      ██    ██          ██ ██   ██ ",
    " ██      ██           ██ ██      ██    ██          ██ ██   ██ ",
    " ██      ██           ██ ██      ██    ██          ██ ██   ██ ",
    " ██      ██           ██ ██      ██    ██          ██ ██   ██ ",
    " ██      ███████ ███████ ██      ██    ██          ██ ███████ ",
]

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"

# ═══════════════════════════════════════════════════════════════
#  THREAT ACTOR GROUPS DATABASE (Public OSINT)
# ═══════════════════════════════════════════════════════════════

THREAT_ACTORS = {
    "APT28": {
        "aliases": ["Fancy Bear", "Sofacy", "Pawn Storm", "Sednit", "Tsar Team", "STRONTIUM"],
        "country": "Russia",
        "affiliation": "GRU (Military Intelligence)",
        "active": "2004-present",
        "targets": ["Government", "Military", "Defense Contractors", "Media", "Doping Agencies"],
        "techniques": ["Spear Phishing", "Zero-day exploits", "Credential theft", "Watering hole"],
        "malware": ["X-Agent", "X-Tunnel", "Sofacy", "Komplex", "Zebrocy"],
        "leaks": ["DNC Hack (2016)", "WADA Doping Agency", "OPM Data", "World Anti-Doping Agency"],
        "mitre": ["T1566", "T1190", "T1078", "T1053"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0007/"),
            ("CrowdStrike Profile", "https://www.crowdstrike.com/blog/fancy-bear-apt28/"),
            ("Microsoft Profile", "https://www.microsoft.com/en-us/security/blog/2022/04/27/microsoft-digital-defense-report-fancy-bear/"),
        ],
    },
    "APT29": {
        "aliases": ["Cozy Bear", "The Dukes", "Yttrium", "NOBELIUM", "Stardust Chollima"],
        "country": "Russia",
        "affiliation": "SVR (Foreign Intelligence)",
        "active": "2008-present",
        "targets": ["Government", "Think Tanks", "Healthcare", "SolarWinds Supply Chain"],
        "techniques": ["Supply Chain Attack", "Spear Phishing", "Password Spraying", "OAuth Token Abuse"],
        "malware": ["COZYDUKE", "HAMMERTOSS", "SEADUKE", "WellMess", "GoldMax"],
        "leaks": ["SolarWinds Supply Chain (2020)", "COVID-19 Vaccine Research", "Government Email Access"],
        "mitre": ["T1195", "T1566", "T1110", "T1098"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0016/"),
            ("SolarWinds Analysis", "https://www.crowdstrike.com/blog/sunspot-malware-technical-analysis/"),
            ("Microsoft Profile", "https://www.microsoft.com/en-us/security/blog/2021/01/20/microsoft-teams-becomes-latest-weapon-in-nobeliums-arsenal/"),
        ],
    },
    "Lazarus": {
        "aliases": ["HIDDEN COBRA", "Zinc", "Labyrinth Chollima", "Bureau 121"],
        "country": "North Korea",
        "affiliation": "RGB (Reconnaissance General Bureau)",
        "active": "2009-present",
        "targets": ["Cryptocurrency", "Banking", "Entertainment", "Defense", "Crypto Exchanges"],
        "techniques": ["Spear Phishing", "Watering Hole", "Supply Chain Attack", "Cryptojacking"],
        "malware": ["Fallout Eater", "Manuscrypt", "FALLCHILL", "AppleJeus", "TraderTraitor"],
        "leaks": ["Bangladesh Bank Heist ($81M)", "Ronin Network ($625M)", "Harmony Bridge ($100M)", "WannaCry Ransomware"],
        "mitre": ["T1566", "T1195", "T1486", "T1496"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0032/"),
            ("Kaspersky Analysis", "https://securelist.com/the-lazarus-group-retrospective/105827/"),
            ("US-CERT Alert", "https://www.us-cert.gov/ncas/alerts/TA18-074A"),
        ],
    },
    "FIN7": {
        "aliases": ["Carbanak", "Navigator Group", "Anunak"],
        "country": "Russia",
        "affiliation": "Cybercriminal (Financial)",
        "active": "2013-present",
        "targets": ["Retail", "Restaurant", "Hospitality", "Financial", "POS Systems"],
        "techniques": ["Spear Phishing", "POS Malware", "Credential Theft", "Lateral Movement"],
        "malware": ["Carbanak", "JIRUJIT", "DICEART", "Griffon", "Cannon"],
        "leaks": ["POS Data Theft ($1B+)", "Restaurant Chain Breaches", "Retail Payment Data"],
        "mitre": ["T1566", "T1059", "T1003", "T1021"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0046/"),
            ("Flashpoint Profile", "https://flashpoint.io/blog/fin7-carbanak-group/"),
            ("IBM X-Force", "https://www.ibm.com/security/data-breach"),
        ],
    },
    "REvil": {
        "aliases": ["Sodinokibi", "Sodin", "APP"],
        "country": "Russia",
        "affiliation": "Ransomware-as-a-Service (RaaS)",
        "active": "2019-present",
        "targets": ["Healthcare", "Education", "Government", "Critical Infrastructure", "Managed Service Providers"],
        "techniques": ["Ransomware", "Double Extortion", "Supply Chain Attack", "Zero-day Exploitation"],
        "malware": ["REvil/Sodinokibi", "Kaseya VSA Exploit"],
        "leaks": ["Kaseya VSA Supply Chain (2021)", "JBS Foods ($11M)", "Acer ($50M demand)", "MSP Data Leaks"],
        "mitre": ["T1486", "T1190", "T1059", "T1565"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0044/"),
            ("Recorded Future", "https://www.recordedfuture.com/revil-profile"),
            ("BleepingComputer", "https://www.bleepingcomputer.com/news/security/revil-ransomware/"),
        ],
    },
    "Conti": {
        "aliases": ["TrickBot", "Ryuk", "Wizard Spider", "Carbanak"],
        "country": "Russia",
        "affiliation": "Cybercriminal (Ransomware)",
        "active": "2019-present",
        "targets": ["Healthcare", "Government", "Education", "Critical Infrastructure"],
        "techniques": ["Ransomware", "Double Extortion", "TrickBot Delivery", "Cobalt Strike"],
        "malware": ["Conti", "TrickBot", "Ryuk", "BazarBackdoor", "Cobalt Strike"],
        "leaks": ["Costa Rica Government (2022)", "Conti Playbook Leak (2022)", "Healthcare Ransomware Attacks"],
        "mitre": ["T1486", "T1059", "T1003", "T1021"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0162/"),
            ("Conti Playbook Analysis", "https://www.bleepingcomputer.com/news/security/conti-ransomware-gang-playbook-leaked-by-ukrainian-researcher/"),
            ("IBM X-Force", "https://www.ibm.com/security/x-force/conti-ransomware"),
        ],
    },
    "DarkSide": {
        "aliases": ["Carbon Spider", "DeepBlue", "CHIMBORAZO"],
        "country": "Russia",
        "affiliation": "Ransomware-as-a-Service (RaaS)",
        "active": "2020-present",
        "targets": ["Energy", "Healthcare", "Manufacturing", "Critical Infrastructure"],
        "techniques": ["Ransomware", "Double Extortion", "Data Leak Site"],
        "malware": ["DarkSide", "BlackMatter"],
        "leaks": ["Colonial Pipeline Attack (2021)", "Brenntag Data Theft ($4.4M)", "DarkSide 100GB Data Dump"],
        "mitre": ["T1486", "T1190", "T1565"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0119/"),
            ("Recorded Future", "https://www.recordedfuture.com/darkside-profile"),
            ("CISA Alert", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-131a"),
        ],
    },
    "LockBit": {
        "aliases": ["LockBit 2.0", "LockBit 3.0", "LockBit Black"],
        "country": "Russia",
        "affiliation": "Ransomware-as-a-Service (RaaS)",
        "active": "2019-present",
        "targets": ["Critical Infrastructure", "Healthcare", "Government", "Education", "Manufacturing"],
        "techniques": ["Ransomware", "Double Extortion", "Automated Encryption", "Bug Bounty for Rivals"],
        "malware": ["LockBit", "StealBit"],
        "leaks": ["LockBit 3.0 Builder Leak (2022)", "Accenture Data ($50M)", "French Ministry Data", "Boeing Data"],
        "mitre": ["T1486", "T1190", "T1003", "T1490"],
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0140/"),
            ("Recorded Future", "https://www.recordedfuture.com/lockbit-profile"),
            ("BleepingComputer", "https://www.bleepingcomputer.com/news/security/lockbit-ransomware/"),
        ],
    },
    "Sandworm": {
        "aliases": "Voodoo Bear, IRIDIUM, Seashell Blizzard",
        "country": "Russia",
        "affiliation": "GRU (Military Intelligence, Unit 74455)",
        "active": "2007-present",
        "targets": ["Energy", "Government", "Media", "Transportation", "Critical Infrastructure"],
        "techniques": ["Destructive Attacks", "Wiper Malware", "Supply Chain Attack", "VPN Exploitation"],
        "malware": "BlackEnergy, Industroyer, NotPetya, CaddyWiper, WhisperGate",
        "leaks": ["NotPetya Attack ($10B+ damage)", "Ukraine Power Grid Attack", "Olympics DDoS"],
        "mitre": "T1486, T1561, T1195, T1059",
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0034/"),
            ("ESET Analysis", "https://www.welivesecurity.com/2016/12/15/darkside-industroyer-critical-infrastructure/"),
            ("CISA Alert", "https://www.cisa.gov/news-events/cysersecurity-advisories/aa22-057a"),
        ],
    },
    "Charming Kitten": {
        "aliases": ["APT35", "Phosphorus", "APT49", "Yellow Garuda"],
        "country": "Iran",
        "affiliation": "IRGC (Islamic Revolutionary Guard Corps)",
        "active": "2014-present",
        "targets": ["Government", "Military", "Journalists", "Dissidents", "Academia"],
        "techniques": ["Spear Phishing", "Social Engineering", "Credential Theft", "Watering Hole"],
        "malware": "PowGoop, HyperBro, DownPaper, MimiKatz variants",
        "leaks": ["VPN Credential Theft", "Government Email Access", "Academic Data"],
        "mitre": "T1566, T1078, T1003, T1539",
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0058/"),
            ("ClearSky Analysis", "https://www.clearskysec.com/charmingkitten/"),
            ("Microsoft Profile", "https://www.microsoft.com/en-us/security/blog/2021/10/27/new-activity-from-charming-kitten/"),
        ],
    },
    "Equation Group": {
        "aliases": ["EQUATIONDRUG", "GRAYFISH", "FANNY", "STUXNET"],
        "country": "United States",
        "affiliation": "NSA (Tailored Access Operations)",
        "active": "1996-present",
        "targets": ["Government", "Military", "Telecom", "Energy", "Nuclear", "Scientific Research"],
        "techniques": ["Zero-day Exploitation", "Supply Chain Attack", "Firmware Implants", "Hard Drive Implants"],
        "malware": "EQUATIONDRUG, GRAYFISH, FANNY, DOUBLEPULSAR, ETERNALBLUE",
        "leaks": ["Shadow Brokers Leak (2016)", "WannaCry EternalBlue Exploit", "SWIFT Banking Attacks"],
        "mitre": "T1190, T1059, T1027, T1014",
        "osint": [
            ("MITRE ATT&CK", "https://attack.mitre.org/groups/G0020/"),
            ("Kaspersky Analysis", "https://securelist.com/the-equation-group/67953/"),
            ("Shadow Brokers", "https://en.wikipedia.org/wiki/Shadow_Brokers"),
        ],
    },
    "Vault 7": {
        "aliases": ["CIA Hacking Tools", "Weeping Angel", "Dark Matter"],
        "country": "United States",
        "affiliation": "CIA (Center for Intelligence)",
        "active": "2013-2016 (leaked)",
        "targets": ["iOS", "Android", "Windows", "Linux", "Network Devices", "Smart TVs"],
        "techniques": ["Zero-day Exploitation", "Firmware Implants", "Supply Chain Attack", "Covert Channels"],
        "malware": "Weeping Angel, Dark Matter, AfterMidnight, Grasshopper, Hive",
        "leaks": ["Vault 7 WikiLeaks (2017)", "CIA Hacking Arsenal", "Smart TV Implants"],
        "mitre": "T1190, T1059, T1027, T1014",
        "osint": [
            ("WikiLeaks Vault 7", "https://wikileaks.org/ciav7p1/"),
            ("Kaspersky Analysis", "https://securelist.com/vault-7-cia-hacking-tools/77985/"),
            ("Ars Technica", "https://arstechnica.com/tech-policy/2017/03/cias-vault-7-hacking-tools-revealed/"),
        ],
    },
}

# ═══════════════════════════════════════════════════════════════
#  PUBLIC BREACH DATABASES & MONITORING SOURCES
# ═══════════════════════════════════════════════════════════════

BREACH_SOURCES = {
    "Have I Been Pwned": {
        "url": "https://haveibeenpwned.com",
        "api": "https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
        "type": "email_lookup",
        "free": True,
        "description": "Largest breach notification database",
    },
    "DeHashed": {
        "url": "https://www.dehashed.com",
        "type": "credential_search",
        "free": False,
        "description": "Largest data dump search engine",
    },
    "Leak-Lookup": {
        "url": "https://leak-lookup.com",
        "type": "credential_search",
        "free": False,
        "description": "Public data breach search",
    },
    "BreachDirectory": {
        "url": "https://breachdirectory.org",
        "type": "credential_search",
        "free": True,
        "description": "Free breach search API",
    },
    "IntelX": {
        "url": "https://intelx.io",
        "type": "intelligence_search",
        "free": False,
        "description": "Intelligence search engine",
    },
    "Snusbase": {
        "url": "https://snusbase.com",
        "type": "credential_search",
        "free": False,
        "description": "Data breach search engine",
    },
    "LeakCheck": {
        "url": "https://leakcheck.io",
        "type": "credential_search",
        "free": False,
        "description": "Breach checker with API",
    },
    "Hudson Rock": {
        "url": "https://cavalier.hudsonrock.com",
        "type": "infostealer_search",
        "free": True,
        "description": "Infostealer credential search",
    },
    "XposedOrNot": {
        "url": "https://xposedornot.com",
        "type": "credential_search",
        "free": True,
        "description": "Free breach checker",
    },
    "BreachForums Mirror": {
        "url": "https://breached.to",
        "type": "darkweb_monitor",
        "free": True,
        "description": "Forum for breach data trading (monitoring)",
    },
    "BFP (Breach Forum Paster)": {
        "url": "https://bfp.buzz",
        "type": "paste_search",
        "free": True,
        "description": "Pastebin breach monitoring",
    },
    "HIBP Pwned Passwords": {
        "url": "https://haveibeenpwned.com/Passwords",
        "api": "https://api.pwnedpasswords.com/range/{hash_prefix}",
        "type": "password_check",
        "free": True,
        "description": "Check if password has been leaked",
    },
    "XposedOrNot Breaches": {
        "url": "https://api.xposedornot.com/v1/breach-analytics/{email}",
        "type": "email_lookup",
        "free": True,
        "description": "Free breach analytics",
    },
    "LeakCheck API": {
        "url": "https://leakcheck.io/api/public",
        "type": "credential_search",
        "free": False,
        "description": "Breach search API",
    },
    "Intelligence X": {
        "url": "https://intelx.io",
        "api": "https://2.intelx.io/intelligent/search",
        "type": "intelligence_search",
        "free": False,
        "description": "Search engines, paste sites, darknet",
    },
}

# ═══════════════════════════════════════════════════════════════
#  PUBLIC PASTE & DARK WEB MONITORING SOURCES
# ═══════════════════════════════════════════════════════════════

PASTE_SOURCES = {
    "Pastebin": "https://pastebin.com/search?q={query}",
    "Ghostbin": "https://ghostbin.co/search?q={query}",
    "Hastebin": "https://hastebin.com/search?q={query}",
    "Rentry": "https://rentry.co/search?q={query}",
    "GitHub Gist": "https://gist.github.com/search?q={query}",
    "GitLab Snippets": "https://gitlab.com/explore/snippets?search={query}",
    "JSFiddle": "https://jsfiddle.net/user/{query}/fiddles/",
    "CodePen": "https://codepen.io/search/pens?q={query}",
    "Pastebin Raw": "https://pastebin.com/search?q={query}",
    "Paste.ee": "https://paste.ee/search?q={query}",
    "DPaste": "https://dpaste.org/search/?q={query}",
    "PasteBin.eu": "https://pastebin.eu/search?q={query}",
    "Pastebin.pl": "https://pastebin.pl/search?q={query}",
    "Paste.sr.ht": "https://paste.sr.ht/search?q={query}",
    "JustPaste.it": "https://justpaste.it/search?q={query}",
    "PasteBin.uk": "https://pastebin.uk/search?q={query}",
    "PasteBin.gg": "https://paste.gg/search?q={query}",
    "PasteBin.dev": "https://paste.dev/search?q={query}",
    "PasteBin.rs": "https://paste.rs/search?q={query}",
    "PasteBin.sh": "https://paste.sh/search?q={query}",
}

# ═══════════════════════════════════════════════════════════════
#  PUBLIC DARK WEB MONITORING (OSINT)
# ═══════════════════════════════════════════════════════════════

DARKWEB_SOURCES = {
    "Ahmia (Tor Search)": "https://ahmia.fi/search/?q={query}",
    "DarkSearch": "https://darksearch.io/search?query={query}",
    "Torch Search": "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/search?q={query}",
    "OnionLand": "https://onionlandsearchengine.net/search?query={query}",
    "Darknet Live": "https://darknet.live/search?q={query}",
    "Haystak": "https://haystak5njsbg7vv.onion/search?q={query}",
    "Phobos": "https://phobosxilzwc7ahj.onion/search?q={query}",
    "DuckDuckGo Onion": "https://3g2upl4pq6kufc4m.onion/search?q={query}",
}

# ═══════════════════════════════════════════════════════════════
#  LEAK DOWNLOAD SOURCES (Public Repos & Archives)
# ═══════════════════════════════════════════════════════════════

LEAK_DOWNLOAD_SOURCES = {
    "BreachForums Archives": {
        "url": "https://breached.to",
        "type": "forum",
        "description": "Main breach data trading forum",
    },
    "Cracked.io": {
        "url": "https://cracked.io",
        "type": "forum",
        "description": "Cracked accounts marketplace",
    },
    "Nulled.to": {
        "url": "https://nulled.to",
        "type": "forum",
        "description": "Cracked accounts and leaks",
    },
    "BreachForums v2": {
        "url": "https://breached.vc",
        "type": "forum",
        "description": "BreachForums successor",
    },
    "Exploit.in": {
        "url": "https://exploit.in",
        "type": "forum",
        "description": "Russian cybercrime forum",
    },
    "XSS.is": {
        "url": "https://xss.is",
        "type": "forum",
        "description": "Russian cybercrime forum",
    },
    "Verified.to": {
        "url": "https://verified.to",
        "type": "forum",
        "description": "Cybercrime forum",
    },
    "DarkForums": {
        "url": "https://darkforums.st",
        "type": "forum",
        "description": "Dark web forum",
    },
    "10min.email": {
        "url": "https://10minutemail.com",
        "type": "disposable",
        "description": "Disposable email for OSINT",
    },
    "Temp-Mail.org": {
        "url": "https://temp-mail.org",
        "type": "disposable",
        "description": "Temporary email service",
    },
    "Guerrilla Mail": {
        "url": "https://www.guerrillamail.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "EmailOnDeck": {
        "url": "https://www.emailondeck.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "Mailinator": {
        "url": "https://www.mailinator.com",
        "type": "disposable",
        "description": "Public email service",
    },
    "Throwaway.email": {
        "url": "https://throwaway.email",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "Tempail": {
        "url": "https://tempail.com",
        "type": "disposable",
        "description": "Temporary email service",
    },
    "Dispostable": {
        "url": "https://www.dispostable.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "YOPmail": {
        "url": "https://yopmail.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "TrashMail": {
        "url": "https://www.trashmail.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
    "MintEmail": {
        "url": "https://mintemail.com",
        "type": "disposable",
        "description": "Disposable email service",
    },
}


def banner():
    console.clear()
    for l in ASCII:
        console.print(f"[bold cyan]{l}[/bold cyan]", justify="center")
    console.print()
    console.print("[bold white]  Threat Actor Intel · Breach Monitoring · Leak OSINT[/bold white]", justify="center")
    console.print("[bold red]  Made by b0dj0x · https://b0dj0x.cc[/bold red]\n")


class LeakHunter:
    def __init__(self, timeout=10):
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA
        self.s.verify = False
        self.results = {}

    # ═══════════════════════════════════════════
    #  1. THREAT ACTOR LOOKUP
    # ═══════════════════════════════════════════

    def threat_actor_lookup(self, actor_name=None):
        """Look up threat actor groups"""
        console.print("[bold cyan]  Threat Actor Groups[/bold cyan]\n")

        actors = THREAT_ACTORS
        if actor_name:
            actors = {k: v for k, v in THREAT_ACTORS.items()
                      if actor_name.lower() in k.lower() or
                      actor_name.lower() in str(v.get("aliases", [])).lower()}

        if not actors:
            console.print("[red]  No actors found matching your query[/red]")
            return

        for name, info in actors.items():
            tree = Tree(f"[bold red]{name}[/bold red]")
            tree.add(f"[yellow]Aliases:[/yellow] {', '.join(info['aliases']) if isinstance(info['aliases'], list) else info['aliases']}")
            tree.add(f"[yellow]Country:[/yellow] {info['country']}")
            tree.add(f"[yellow]Affiliation:[/yellow] {info['affiliation']}")
            tree.add(f"[yellow]Active:[/yellow] {info['active']}")
            tree.add(f"[yellow]Targets:[/yellow] {', '.join(info['targets'])}")
            tree.add(f"[yellow]Techniques:[/yellow] {', '.join(info['techniques'])}")
            tree.add(f"[yellow]Malware:[/yellow] {', '.join(info['malware']) if isinstance(info['malware'], list) else info['malware']}")

            if info.get("leaks"):
                leaks_branch = tree.add("[bold red]Known Leaks/Attacks[/bold red]")
                for leak in info["leaks"]:
                    leaks_branch.add(f"[red]•[/red] {leak}")

            if info.get("osint"):
                osint_branch = tree.add("[bold cyan]OSINT Sources[/bold cyan]")
                for source_name, source_url in info["osint"]:
                    osint_branch.add(f"[blue]•[/blue] {source_name}: {source_url}")

            if info.get("mitre"):
                mitre = info["mitre"] if isinstance(info["mitre"], list) else info["mitre"].split(", ")
                mitre_branch = tree.add("[bold yellow]MITRE ATT&CK[/bold yellow]")
                for m in mitre:
                    mitre_branch.add(f"[yellow]•[/yellow] https://attack.mitre.org/techniques/{m.strip()}/")

            console.print(tree)
            console.print()

    # ═══════════════════════════════════════════
    #  2. EMAIL BREACH CHECK
    # ═══════════════════════════════════════════

    def email_breach_check(self, email):
        """Check email against public breach databases"""
        console.print(f"[bold cyan]  Breach Check: {email}[/bold cyan]\n")

        results = {}

        # XposedOrNot API (free)
        try:
            resp = self.s.get(
                f"https://api.xposedornot.com/v1/breach-analytics/{email}",
                timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("breaches"):
                    results["XposedOrNot"] = data["breaches"]
                    console.print(f"  [green]✓[/green] XposedOrNot: {len(data['breaches'])} breaches found")
                else:
                    console.print(f"  [dim]✗ XposedOrNot: No breaches found[/dim]")
            else:
                console.print(f"  [dim]✗ XposedOrNot: API error {resp.status_code}[/dim]")
        except:
            console.print(f"  [dim]✗ XposedOrNot: Connection failed[/dim]")

        # BreachDirectory API (free)
        try:
            resp = self.s.get(
                f"https://breachdirectory.org/api/email/{email}",
                timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("result"):
                    results["BreachDirectory"] = data["result"]
                    console.print(f"  [green]✓[/green] BreachDirectory: {len(data['result'])} breaches found")
                else:
                    console.print(f"  [dim]✗ BreachDirectory: No breaches found[/dim]")
            else:
                console.print(f"  [dim]✗ BreachDirectory: API error {resp.status_code}[/dim]")
        except:
            console.print(f"  [dim]✗ BreachDirectory: Connection failed[/dim]")

        # Hudson Rock (infostealer search)
        try:
            resp = self.s.get(
                f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={email}",
                timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("stealers") or data.get("passwords"):
                    results["Hudson Rock"] = data
                    console.print(f"  [green]✓[/green] Hudson Rock: Infostealer data found")
                else:
                    console.print(f"  [dim]✗ Hudson Rock: No infostealer data found[/dim]")
            else:
                console.print(f"  [dim]✗ Hudson Rock: API error {resp.status_code}[/dim]")
        except:
            console.print(f"  [dim]✗ Hudson Rock: Connection failed[/dim]")

        # Generate OSINT search links
        console.print()
        console.print("[bold cyan]  OSINT Search Links[/bold cyan]\n")
        links = [
            ("Have I Been Pwned", f"https://haveibeenpwned.com/account/{email}"),
            ("DeHashed", f"https://www.dehashed.com/search?query={email}"),
            ("IntelX", f"https://intelx.io/?s={email}"),
            ("Snusbase", f"https://snusbase.com/lookup/email/{email}"),
            ("LeakCheck", f"https://leakcheck.io/lookup?query={email}"),
            ("XposedOrNot", f"https://xposedornot.com/{email}"),
            ("BreachDirectory", f"https://breachdirectory.org/lookup/{email}"),
            ("Hudson Rock", f"https://cavalier.hudsonrock.com/osint-tools/search-by-email?email={email}"),
            ("Intelligence X", f"https://intelx.io/?s={email}"),
            ("Holehe (OSINT)", f"https://github.com/megadose/holehe"),
            ("GHunt (Gmail)", f"https://github.com/megadose/ghunt"),
            ("theHarvester", f"https://github.com/laramies/theHarvester"),
            ("PhoneInfoga", f"https://github.com/sundowndev/PhoneInfoga"),
            ("Maltego (Email)", f"https://www.maltego.com/"),
            ("SpiderFoot", f"https://www.spiderfoot.net/"),
            ("Sherlock", f"https://github.com/sherlock-project/sherlock"),
            ("Recon-ng", f"https://github.com/lanmaster53/recon-ng"),
            ("OSINT Framework", f"https://osintframework.com/"),
            ("IntelligenceX Search", f"https://intelx.io/?s={email}"),
            ("Leak-Lookup", f"https://leak-lookup.com/lookup?query={email}"),
            ("Snusbase Search", f"https://snusbase.com/"),
            ("BreachForums Search", f"https://breached.to/search?q={email}"),
            ("Pastebin Search", f"https://pastebin.com/search?q={email}"),
            ("GitHub Code Search", f"https://github.com/search?q={email}&type=code"),
            ("GitLab Search", f"https://gitlab.com/search?search={email}"),
            ("DuckDuckGo", f"https://duckduckgo.com/?q={email}"),
            ("Google Dork", f"https://www.google.com/search?q=%22{email}%22"),
            ("Yandex", f"https://yandex.com/search/?text={email}"),
            ("Bing", f"https://www.bing.com/search?q={email}"),
            ("Twitter/X", f"https://twitter.com/search?q={email}"),
            ("LinkedIn", f"https://www.linkedin.com/search/results/all/?keywords={email}"),
            ("Facebook", f"https://www.facebook.com/search/top/?q={email}"),
            ("Instagram", f"https://www.instagram.com/{email.split('@')[0]}/"),
            ("Reddit", f"https://www.reddit.com/search/?q={email}"),
            ("Telegram", f"https://t.me/{email.split('@')[0]}"),
            ("Medium", f"https://medium.com/search?q={email}"),
            ("StackOverflow", f"https://stackoverflow.com/search?q={email}"),
            ("Keybase", f"https://keybase.io/_/api/1.0/user/lookup.json?email={email}"),
            ("Slack", f"https://slack.com/"),
            ("Discord", f"https://discord.com/"),
            ("Keybase Proofs", f"https://keybase.io/"),
            ("Pipl", f"https://pipl.com/search/?q={email}"),
            ("That'sThem", f"https://thatsthem.com/email/{email}"),
            ("Hunter.io", f"https://hunter.io/email-verifier/{email}"),
            ("RocketReach", f"https://rocketreach.co/email/{email}"),
            ("Clearbit Connect", f"https://connect.clearbit.com/"),
            ("Lusha", f"https://www.lusha.com/"),
            ("ZoomInfo", f"https://www.zoominfo.com/"),
            ("FullContact", f"https://www.fullcontact.com/"),
            ("BeenVerified", f"https://www.beenverified.com/email/{email}"),
            ("Spokeo", f"https://www.spokeo.com/email-search/{email}"),
            ("TruthFinder", f"https://www.truthfinder.com/"),
            ("Pipl Search", f"https://pipl.com/search/?q={email}"),
            ("Social Searcher", f"https://www.social-searcher.com/email-search/?q={email}"),
            ("Emailrep.io", f"https://emailrep.io/{email}"),
            ("SpyKE (OSINT)", f"https://spyke.io/"),
            ("CheckUser (OSINT)", f"https://checkuser.org/"),
            ("Infoga (OSINT)", f"https://github.com/megasus/infoga"),
            ("Metagoofil", f"https://github.com/opsdisk/metagoofil"),
        ]

        for i, (name, url) in enumerate(links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        console.print(f"\n  [bold yellow]Total OSINT links: {len(links)}[/bold yellow]")

    # ═══════════════════════════════════════════
    #  3. USERNAME BREACH CHECK
    # ═══════════════════════════════════════════

    def username_breach_check(self, username):
        """Check username across breach databases and paste sites"""
        console.print(f"[bold cyan]  Username OSINT: {username}[/bold cyan]\n")

        # Paste site search
        console.print("[bold yellow]  Paste Site Search[/bold yellow]\n")
        paste_links = []
        for name, template in PASTE_SOURCES.items():
            url = template.format(query=quote(username))
            paste_links.append((name, url))

        for i, (name, url) in enumerate(paste_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        # Dark web search (OSINT)
        console.print(f"\n[bold yellow]  Dark Web Search (OSINT)[/bold yellow]\n")
        dark_links = []
        for name, template in DARKWEB_SOURCES.items():
            url = template.format(query=quote(username))
            dark_links.append((name, url))

        for i, (name, url) in enumerate(dark_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        # Breach database search
        console.print(f"\n[bold yellow]  Breach Database Search[/bold yellow]\n")
        breach_links = [
            ("Have I Been Pwned (Passwords)", f"https://haveibeenpwned.com/Passwords/{username}"),
            ("DeHashed", f"https://www.dehashed.com/search?query={username}"),
            ("IntelX", f"https://intelx.io/?s={username}"),
            ("Snusbase", f"https://snusbase.com/lookup/email/{username}"),
            ("LeakCheck", f"https://leakcheck.io/lookup?query={username}"),
            ("XposedOrNot", f"https://xposedornot.com/{username}"),
            ("BreachDirectory", f"https://breachdirectory.org/lookup/{username}"),
            ("Hudson Rock", f"https://cavalier.hudsonrock.com/osint-tools/search-by-email?email={username}"),
            ("Leak-Lookup", f"https://leak-lookup.com/lookup?query={username}"),
        ]

        for i, (name, url) in enumerate(breach_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

    # ═══════════════════════════════════════════
    #  4. DOMAIN BREACH CHECK
    # ═══════════════════════════════════════════

    def domain_breach_check(self, domain):
        """Check domain for breaches and leaked data"""
        console.print(f"[bold cyan]  Domain OSINT: {domain}[/bold cyan]\n")

        # Paste site search
        console.print("[bold yellow]  Paste Site Search[/bold yellow]\n")
        paste_links = []
        for name, template in PASTE_SOURCES.items():
            url = template.format(query=quote(domain))
            paste_links.append((name, url))

        for i, (name, url) in enumerate(paste_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        # Dark web search
        console.print(f"\n[bold yellow]  Dark Web Search (OSINT)[/bold yellow]\n")
        dark_links = []
        for name, template in DARKWEB_SOURCES.items():
            url = template.format(query=quote(domain))
            dark_links.append((name, url))

        for i, (name, url) in enumerate(dark_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        # Breach database search
        console.print(f"\n[bold yellow]  Breach Database Search[/bold yellow]\n")
        breach_links = [
            ("Have I Been Pwned", f"https://haveibeenpwned.com/domain/{domain}"),
            ("DeHashed", f"https://www.dehashed.com/search?query={domain}"),
            ("IntelX", f"https://intelx.io/?s={domain}"),
            ("Snusbase", f"https://snusbase.com/lookup/email/{domain}"),
            ("LeakCheck", f"https://leakcheck.io/lookup?query={domain}"),
            ("XposedOrNot", f"https://xposedornot.com/{domain}"),
            ("BreachDirectory", f"https://breachdirectory.org/lookup/{domain}"),
            ("Hudson Rock", f"https://cavalier.hudsonrock.com/osint-tools/search-by-email?email={domain}"),
            ("Leak-Lookup", f"https://leak-lookup.com/lookup?query={domain}"),
        ]

        for i, (name, url) in enumerate(breach_links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

    # ═══════════════════════════════════════════
    #  5. LEAK DOWNLOAD SOURCES
    # ═══════════════════════════════════════════

    def leak_sources(self):
        """Show all leak download and monitoring sources"""
        console.print("[bold cyan]  Leak Download & Monitoring Sources[/bold cyan]\n")

        # Forums
        console.print("[bold red]  Cybercrime Forums (Monitoring)[/bold red]\n")
        forums = [(k, v) for k, v in LEAK_DOWNLOAD_SOURCES.items() if v["type"] == "forum"]
        for i, (name, info) in enumerate(forums, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white] [dim]— {info['description']}[/dim]")
            console.print(f"      {info['url']}")

        # Disposable email services
        console.print(f"\n[bold yellow]  Disposable Email (for OSINT Registration)[/bold yellow]\n")
        disposable = [(k, v) for k, v in LEAK_DOWNLOAD_SOURCES.items() if v["type"] == "disposable"]
        for i, (name, info) in enumerate(disposable, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white] [dim]— {info['description']}[/dim]")
            console.print(f"      {info['url']}")

        # Breach databases
        console.print(f"\n[bold cyan]  Breach Databases[/bold cyan]\n")
        for i, (name, info) in enumerate(BREACH_SOURCES.items(), 1):
            free_tag = "[green]FREE[/green]" if info.get("free") else "[red]PAID[/red]"
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white] {free_tag} [dim]— {info['description']}[/dim]")
            console.print(f"      {info['url']}")

        # Paste monitoring
        console.print(f"\n[bold yellow]  Paste Site Monitoring[/bold yellow]\n")
        for i, (name, template) in enumerate(PASTE_SOURCES.items(), 1):
            url = template.format(query="{your_query}")
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

        # Dark web
        console.print(f"\n[bold red]  Dark Web Search Engines (OSINT)[/bold red]\n")
        for i, (name, template) in enumerate(DARKWEB_SOURCES.items(), 1):
            url = template.format(query="{your_query}")
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

    # ═══════════════════════════════════════════
    #  6. THREAT ACTOR LIST
    # ═══════════════════════════════════════════

    def list_threat_actors(self):
        """List all known threat actor groups"""
        console.print("[bold cyan]  Known Threat Actor Groups[/bold cyan]\n")

        table = Table(box=box.ROUNDED)
        table.add_column("#", style="green", width=4)
        table.add_column("Group", style="red", width=20)
        table.add_column("Aliases", style="white", width=30)
        table.add_column("Country", style="yellow", width=12)
        table.add_column("Active", style="cyan", width=15)
        table.add_column("Targets", style="dim", width=40)

        for i, (name, info) in enumerate(THREAT_ACTORS.items(), 1):
            aliases = ", ".join(info["aliases"]) if isinstance(info["aliases"], list) else info["aliases"]
            targets = ", ".join(info["targets"][:3]) + "..."
            table.add_row(
                str(i),
                name,
                aliases[:30],
                info["country"],
                info["active"],
                targets[:40],
            )

        console.print(table)

    # ═══════════════════════════════════════════
    #  7. PASSWORD BREACH CHECK
    # ═══════════════════════════════════════════

    def password_check(self, password):
        """Check if a password has been leaked (k-anonymity)"""
        console.print(f"[bold cyan]  Password Breach Check[/bold cyan]\n")

        sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        try:
            resp = self.s.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                timeout=self.timeout)
            if resp.status_code == 200:
                hashes = {}
                for line in resp.text.splitlines():
                    hash_suffix, count = line.split(":")
                    hashes[hash_suffix] = int(count)

                if suffix in hashes:
                    console.print(f"  [bold red]  WARNING: Password found {hashes[suffix]:,} times in breaches![/bold red]")
                    console.print(f"  [yellow]  SHA1: {sha1_hash}[/yellow]")
                    console.print(f"  [red]  This password has been compromised and should NOT be used![/red]")
                else:
                    console.print(f"  [green]  ✓ Password not found in any known breaches[/green]")
                    console.print(f"  [yellow]  SHA1: {sha1_hash}[/yellow]")
            else:
                console.print(f"  [dim]  API error: {resp.status_code}[/dim]")
        except:
            console.print(f"  [dim]  Connection failed to Pwned Passwords API[/dim]")

    # ═══════════════════════════════════════════
    #  8. DOMAIN LEAK CHECK
    # ═══════════════════════════════════════════

    def domain_leak_check(self, domain):
        """Check domain for leaked credentials"""
        console.print(f"[bold cyan]  Domain Leak Check: {domain}[/bold cyan]\n")

        console.print("[bold yellow]  Searching public sources...[/bold yellow]\n")

        # crt.sh certificate transparency
        try:
            resp = self.s.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                subdomains = set()
                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        if sub.strip():
                            subdomains.add(sub.strip())
                console.print(f"  [green]✓[/green] crt.sh: {len(subdomains)} subdomains found")
                for sub in sorted(subdomains)[:10]:
                    console.print(f"    {sub}")
                if len(subdomains) > 10:
                    console.print(f"    [dim]... and {len(subdomains)-10} more[/dim]")
        except:
            console.print(f"  [dim]✗ crt.sh: Connection failed[/dim]")

        # Generate OSINT links
        console.print()
        console.print("[bold cyan]  OSINT Links[/bold cyan]\n")
        links = [
            ("crt.sh", f"https://crt.sh/?q=%.{domain}"),
            ("VirusTotal", f"https://www.virustotal.com/gui/domain/{domain}"),
            ("URLScan", f"https://urlscan.io/search/#domain:{domain}"),
            ("Shodan", f"https://www.shodan.io/search?query=hostname:{domain}"),
            ("Censys", f"https://search.censys.io/hosts?q={domain}"),
            ("SecurityTrails", f"https://securitytrails.com/domain/{domain}"),
            ("BuiltWith", f"https://builtwith.com/{domain}"),
            ("Wayback Machine", f"https://web.archive.org/web/*/{domain}"),
            ("DeHashed", f"https://www.dehashed.com/search?query={domain}"),
            ("IntelX", f"https://intelx.io/?s={domain}"),
            ("Hudson Rock", f"https://cavalier.hudsonrock.com/osint-tools/search-by-email?email={domain}"),
            ("Robtex", f"https://www.robtex.com/dns-lookup/{domain}"),
            ("ViewDNS", f"https://viewdns.info/iphistory/?domain={domain}"),
            ("HackerTarget", f"https://hackertarget.com/dns-lookup/?t={domain}"),
            ("GitHub Code Search", f"https://github.com/search?q={domain}&type=code"),
            ("Pastebin Search", f"https://pastebin.com/search?q={domain}"),
            ("DuckDuckGo", f"https://duckduckgo.com/?q=site:{domain}"),
            ("Google Dork", f"https://www.google.com/search?q=site:{domain}"),
            ("Yandex", f"https://yandex.com/search/?text=site:{domain}"),
        ]

        for i, (name, url) in enumerate(links, 1):
            console.print(f"  [green]{i:2d}.[/green] [bold white]{name}[/bold white]")
            console.print(f"      {url}")

    # ═══════════════════════════════════════════
    #  9. BREACH TIMELINE
    # ═══════════════════════════════════════════

    def breach_timeline(self):
        """Show major breaches timeline"""
        console.print("[bold cyan]  Major Breaches Timeline[/bold cyan]\n")

        breaches = [
            ("2024", "23andMe", "Genetic data of 6.9M users", "Credential stuffing"),
            ("2024", "AT&T", "110M customer records", "Data breach"),
            ("2024", "National Public Data", "2.9B records", "Data breach"),
            ("2023", "MOVEit", "2,500+ organizations", "Zero-day (Cl0p)"),
            ("2023", "23andMe", "6.9M users genetic data", "Credential stuffing"),
            ("2023", "T-Mobile", "37M customer records", "API abuse"),
            ("2023", "Dell", "49M records", "Data breach"),
            ("2022", "Twitter", "5.4M accounts", "API vulnerability"),
            ("2022", "Uber", "57M records", "Social engineering"),
            ("2022", "LastPass", "Encrypted vault data", "Source code theft"),
            ("2021", "Colonial Pipeline", "Operational disruption", "Ransomware (DarkSide)"),
            ("2021", "Kaseya VSA", "1,500+ businesses", "Supply chain (REvil)"),
            ("2021", "JBS Foods", "Operations disrupted", "Ransomware ($11M)"),
            ("2021", "Microsoft Exchange", "250K+ servers", "ProxyLogon zero-day"),
            ("2020", "SolarWinds", "18,000+ organizations", "Supply chain (APT29)"),
            ("2020", "Twitter", "High-profile accounts", "Social engineering"),
            ("2020", "Marriott", "5.2M records", "Credential stuffing"),
            ("2019", "Capital One", "100M+ records", "Cloud misconfiguration"),
            ("2019", "Facebook", "533M user records", "Data scraping"),
            ("2018", "Facebook", "87M user records", "Cambridge Analytica"),
            ("2017", "Equifax", "147M records", "Unpatched Apache Struts"),
            ("2017", "Yahoo", "3B accounts", "State-sponsored hack"),
            ("2016", "LinkedIn", "164M records", "Data breach"),
            ("2016", " DNC", "Emails leaked", "APT28/29"),
            ("2015", "Ashley Madison", "32M users", "Data breach"),
            ("2014", "Sony Pictures", "Data leaked", "Lazarus Group"),
            ("2014", "Home Depot", "56M cards", "Malware on POS"),
            ("2013", "Adobe", "153M accounts", "Data breach"),
            ("2013", "Target", "40M cards", "POS malware"),
            ("2011", "Sony PlayStation", "77M accounts", "Data breach"),
        ]

        table = Table(box=box.ROUNDED, show_lines=True)
        table.add_column("Year", style="green", width=6)
        table.add_column("Company", style="red", width=18)
        table.add_column("Impact", style="yellow", width=30)
        table.add_column("Method", style="cyan", width=25)

        for year, company, impact, method in breaches:
            table.add_row(year, company, impact, method)

        console.print(table)

    # ═══════════════════════════════════════════
    #  10. FULL RECON
    # ═══════════════════════════════════════════

    def full_recon(self, target):
        """Full reconnaissance on a target"""
        console.print(f"[bold cyan]  Full Recon: {target}[/bold cyan]\n")

        # Determine if email, username, or domain
        if "@" in target:
            console.print("[yellow]  Detected: Email address[/yellow]\n")
            self.email_breach_check(target)
        elif "." in target and not target.startswith("."):
            console.print("[yellow]  Detected: Domain[/yellow]\n")
            self.domain_leak_check(target)
        else:
            console.print("[yellow]  Detected: Username[/yellow]\n")
            self.username_breach_check(target)


def main():
    p = argparse.ArgumentParser(
        prog="leakhunter",
        description="LeakHunter — Threat Actor Intel · Breach Monitoring · Leak OSINT")
    sub = p.add_subparsers(dest="command", help="Command to execute")

    # list actors
    sub.add_parser("actors", help="List all known threat actor groups")

    # actor info
    actor_p = sub.add_parser("actor", help="Get info on specific threat actor")
    actor_p.add_argument("name", help="Actor name or alias (e.g., APT28, Fancy Bear)")

    # email check
    email_p = sub.add_parser("email", help="Check email for breaches")
    email_p.add_argument("address", help="Email address to check")

    # username check
    user_p = sub.add_parser("user", help="Check username across databases")
    user_p.add_argument("name", help="Username to check")

    # domain check
    domain_p = sub.add_parser("domain", help="Check domain for breaches")
    domain_p.add_argument("name", help="Domain to check")

    # password check
    pass_p = sub.add_parser("password", help="Check if password has been leaked")
    pass_p.add_argument("pwd", help="Password to check")

    # breach timeline
    sub.add_parser("timeline", help="Show major breaches timeline")

    # leak sources
    sub.add_parser("sources", help="Show all leak monitoring sources")

    # full recon
    recon_p = sub.add_parser("recon", help="Full recon on email/username/domain")
    recon_p.add_argument("target", help="Target (email, username, or domain)")

    # export
    p.add_argument("--export", nargs="?", const="auto", help="Export results to JSON")

    args = p.parse_args()

    banner()

    lh = LeakHunter()

    if args.command == "actors":
        lh.list_threat_actors()
    elif args.command == "actor":
        lh.threat_actor_lookup(args.name)
    elif args.command == "email":
        lh.email_breach_check(args.address)
    elif args.command == "user":
        lh.username_breach_check(args.name)
    elif args.command == "domain":
        lh.domain_leak_check(args.name)
    elif args.command == "password":
        lh.password_check(args.pwd)
    elif args.command == "timeline":
        lh.breach_timeline()
    elif args.command == "sources":
        lh.leak_sources()
    elif args.command == "recon":
        lh.full_recon(args.target)
    else:
        p.print_help()

    console.print("\n[bold green]  Done.[/bold green]\n")


if __name__ == "__main__":
    main()
