"""Built-in hypothesis library — pre-defined attack patterns.

Each entry maps a known attack technique to:
- MITRE ATT&CK technique ID + tactic
- Observable types the pipeline should focus on
- Keywords that guide Phase 1 collection filtering and NLP classification

Call ensure_builtins(session) on startup to seed the database.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.hunt_hypothesis import HuntHypothesis

logger = logging.getLogger(__name__)

BUILTIN_HYPOTHESES: list[dict] = [
    {
        "attack_name": "FTP Brute Force",
        "description": (
            "Attacker repeatedly tries username/password combinations against an FTP service. "
            "Indicators: high rate of failed auth attempts from a single IP, often followed by "
            "a successful login and file transfer."
        ),
        "attack_category": "brute_force",
        "mitre_technique_id": "T1110.003",
        "mitre_tactic": "Credential Access",
        "observable_types": ["ip", "domain"],
        "search_keywords": ["ftp", "failed login", "authentication failure", "21/tcp", "vsftpd", "brute force", "530 login"],
        "severity_hint": "high",
    },
    {
        "attack_name": "LSASS Credential Dump",
        "description": (
            "Attacker accesses the LSASS process memory to extract plaintext credentials and hashes. "
            "Common tools: Mimikatz, ProcDump, WCE. Often a precursor to lateral movement or privilege escalation."
        ),
        "attack_category": "credential_access",
        "mitre_technique_id": "T1003.001",
        "mitre_tactic": "Credential Access",
        "observable_types": ["hash", "filename"],
        "search_keywords": ["lsass", "mimikatz", "procdump", "sekurlsa", "wce", "credential dump", "lsass.exe"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "PowerShell Encoded Command Execution",
        "description": (
            "Attacker uses PowerShell with encoded commands (-EncodedCommand flag) to evade "
            "signature-based detection. Common in fileless malware, loaders, and post-exploitation frameworks."
        ),
        "attack_category": "execution",
        "mitre_technique_id": "T1059.001",
        "mitre_tactic": "Execution",
        "observable_types": ["hash", "filename"],
        "search_keywords": ["powershell", "-encodedcommand", "-enc ", "iex", "invoke-expression", "downloadstring", "bypass"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Spearphishing with Malicious Attachment",
        "description": (
            "Targeted phishing email carrying a malicious document (Office macro, PDF exploit, LNK). "
            "The attachment drops a payload or triggers a download when opened."
        ),
        "attack_category": "initial_access",
        "mitre_technique_id": "T1566.001",
        "mitre_tactic": "Initial Access",
        "observable_types": ["email", "hash", "url", "domain"],
        "search_keywords": ["phishing", "spearphishing", "malicious attachment", "macro", "invoice", "lnk", "dropper"],
        "severity_hint": "high",
    },
    {
        "attack_name": "SMB Lateral Movement",
        "description": (
            "Attacker uses SMB protocol to move laterally between hosts, often with stolen credentials "
            "or pass-the-hash. Tools: PsExec, WMIExec, CrackMapExec."
        ),
        "attack_category": "lateral_movement",
        "mitre_technique_id": "T1021.002",
        "mitre_tactic": "Lateral Movement",
        "observable_types": ["ip", "hash"],
        "search_keywords": ["smb", "psexec", "wmiexec", "crackmapexec", "445/tcp", "ipc$", "admin$", "lateral"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Ransomware Deployment",
        "description": (
            "Ransomware encrypts files and drops a ransom note. Preceded by reconnaissance, "
            "credential theft, and often mass deployment via domain admin. "
            "Common families: LockBit, BlackCat, Cl0p, REvil."
        ),
        "attack_category": "impact",
        "mitre_technique_id": "T1486",
        "mitre_tactic": "Impact",
        "observable_types": ["hash", "filename", "domain", "ip"],
        "search_keywords": ["ransomware", "encrypt", "ransom note", "lockbit", "blackcat", "cl0p", "revil", ".locked", "readme.txt"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "C2 Beacon over HTTP/S",
        "description": (
            "Compromised host communicates periodically with a command-and-control server "
            "over HTTP or HTTPS. Indicators: regular beaconing interval, unusual user-agents, "
            "encrypted blobs in POST bodies."
        ),
        "attack_category": "c2",
        "mitre_technique_id": "T1071.001",
        "mitre_tactic": "Command and Control",
        "observable_types": ["ip", "domain", "url"],
        "search_keywords": ["beacon", "c2", "command and control", "cobalt strike", "metasploit", "sliver", "havoc", "beaconing"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "DNS Tunneling",
        "description": (
            "Attacker encodes data inside DNS queries to exfiltrate data or communicate with C2 "
            "while bypassing network controls. Indicators: unusually long DNS names, high query rate "
            "to a single domain, TXT record abuse."
        ),
        "attack_category": "c2",
        "mitre_technique_id": "T1071.004",
        "mitre_tactic": "Command and Control",
        "observable_types": ["domain", "ip"],
        "search_keywords": ["dns tunneling", "dns exfil", "iodine", "dnscat", "txt record", "long dns", "dns c2"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Data Exfiltration over Network",
        "description": (
            "Large volumes of sensitive data transferred out of the environment to an external host. "
            "Indicators: abnormal outbound data volume, connections to unusual IPs/countries, "
            "use of cloud storage or encrypted channels."
        ),
        "attack_category": "exfiltration",
        "mitre_technique_id": "T1041",
        "mitre_tactic": "Exfiltration",
        "observable_types": ["ip", "domain", "url"],
        "search_keywords": ["exfiltration", "data theft", "large upload", "megabytes outbound", "rclone", "megatools", "ftp upload"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Scheduled Task Persistence",
        "description": (
            "Attacker creates a scheduled task (Windows Task Scheduler or cron) to maintain "
            "persistence across reboots. Common in RATs, backdoors, and post-exploitation frameworks."
        ),
        "attack_category": "persistence",
        "mitre_technique_id": "T1053.005",
        "mitre_tactic": "Persistence",
        "observable_types": ["filename", "hash"],
        "search_keywords": ["scheduled task", "schtasks", "task scheduler", "at.exe", "cron", "crontab", "persistence"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Registry Run Key Persistence",
        "description": (
            "Malware writes to Windows Registry Run keys to execute on every logon. "
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run is the most common target."
        ),
        "attack_category": "persistence",
        "mitre_technique_id": "T1547.001",
        "mitre_tactic": "Persistence",
        "observable_types": ["filename", "hash"],
        "search_keywords": ["registry run", "hkcu run", "hklm run", "currentversion\\run", "autorun", "startup persistence"],
        "severity_hint": "medium",
    },
    {
        "attack_name": "Web Shell Deployment",
        "description": (
            "Attacker uploads a web shell (PHP, ASPX, JSP) to a compromised web server to maintain "
            "remote code execution. Indicators: unusual file creation in web directories, "
            "POST requests to static file paths."
        ),
        "attack_category": "persistence",
        "mitre_technique_id": "T1505.003",
        "mitre_tactic": "Persistence",
        "observable_types": ["url", "hash", "filename"],
        "search_keywords": ["webshell", "web shell", "china chopper", "php shell", "aspx shell", "cmd.php", "eval(base64"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Pass-the-Hash",
        "description": (
            "Attacker uses a stolen NTLM hash to authenticate without knowing the plaintext password. "
            "Enables lateral movement without cracking credentials. "
            "Tools: Mimikatz, Impacket, CrackMapExec."
        ),
        "attack_category": "lateral_movement",
        "mitre_technique_id": "T1550.002",
        "mitre_tactic": "Lateral Movement",
        "observable_types": ["hash", "ip"],
        "search_keywords": ["pass the hash", "pth", "ntlm hash", "impacket", "overpass", "mimikatz pth", "wmiexec"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Kerberoasting",
        "description": (
            "Attacker requests Kerberos service tickets for service accounts and cracks them offline "
            "to obtain plaintext passwords. Targets service accounts with weak passwords. "
            "Tools: Rubeus, Impacket GetUserSPNs."
        ),
        "attack_category": "credential_access",
        "mitre_technique_id": "T1558.003",
        "mitre_tactic": "Credential Access",
        "observable_types": ["ip", "hash"],
        "search_keywords": ["kerberoasting", "kerberos", "spn", "rubeus", "getuserspns", "tgs ticket", "rc4-hmac"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Living off the Land (LOLBins)",
        "description": (
            "Attacker abuses legitimate Windows binaries (certutil, mshta, regsvr32, wscript) "
            "to execute malicious code, bypassing application whitelisting and AV. "
            "No malware binary is dropped — everything runs via trusted system tools."
        ),
        "attack_category": "defense_evasion",
        "mitre_technique_id": "T1218",
        "mitre_tactic": "Defense Evasion",
        "observable_types": ["filename", "hash"],
        "search_keywords": ["lolbin", "certutil", "mshta", "regsvr32", "wscript", "cscript", "msiexec", "rundll32", "living off the land"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Active Directory Reconnaissance",
        "description": (
            "Attacker enumerates Active Directory to map users, groups, OUs, GPOs, and trust relationships. "
            "Precursor to privilege escalation and lateral movement. "
            "Tools: BloodHound, SharpHound, ldapdomaindump, PowerView."
        ),
        "attack_category": "discovery",
        "mitre_technique_id": "T1018",
        "mitre_tactic": "Discovery",
        "observable_types": ["ip", "domain"],
        "search_keywords": ["bloodhound", "sharphound", "powerview", "ldap enum", "ad recon", "domain trust", "get-aduser", "net group"],
        "severity_hint": "medium",
    },
    {
        "attack_name": "Exploit Public-Facing Application (CVE)",
        "description": (
            "Attacker exploits a known CVE in a public-facing service (web app, VPN, firewall, Exchange). "
            "Indicators: exploitation signatures in logs, unexpected process spawning from web processes, "
            "IOCs matching known CVE PoC tools."
        ),
        "attack_category": "initial_access",
        "mitre_technique_id": "T1190",
        "mitre_tactic": "Initial Access",
        "observable_types": ["ip", "url", "cve"],
        "search_keywords": ["exploit", "cve-", "rce", "remote code execution", "proof of concept", "vulnerable", "patch"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Defense Evasion via Log Clearing",
        "description": (
            "Attacker clears Windows Event Logs or deletes log files to remove evidence of intrusion. "
            "wevtutil cl is the most common method. Often happens at the end of an incident."
        ),
        "attack_category": "defense_evasion",
        "mitre_technique_id": "T1070.001",
        "mitre_tactic": "Defense Evasion",
        "observable_types": ["filename", "hash"],
        "search_keywords": ["wevtutil", "clear log", "event log cleared", "del /f", "rm -rf log", "auditpol", "log tampering"],
        "severity_hint": "high",
    },
    {
        "attack_name": "Supply Chain Compromise",
        "description": (
            "Attacker compromises a software vendor or build pipeline to inject malicious code into "
            "legitimate software updates. High-impact: affects all customers of the compromised vendor. "
            "Examples: SolarWinds SUNBURST, 3CX, XZ Utils."
        ),
        "attack_category": "initial_access",
        "mitre_technique_id": "T1195.002",
        "mitre_tactic": "Initial Access",
        "observable_types": ["hash", "domain", "url"],
        "search_keywords": ["supply chain", "solarwinds", "sunburst", "3cx", "xz utils", "backdoored update", "trojanized", "software supply chain"],
        "severity_hint": "critical",
    },
    {
        "attack_name": "Account Creation for Persistence",
        "description": (
            "Attacker creates a new local or domain user account to maintain persistent access. "
            "Often done after initial compromise to survive credential resets. "
            "Indicators: net user /add, New-LocalUser, unexpected new accounts in AD."
        ),
        "attack_category": "persistence",
        "mitre_technique_id": "T1136.001",
        "mitre_tactic": "Persistence",
        "observable_types": ["ip", "domain"],
        "search_keywords": ["net user add", "new-localuser", "useradd", "account created", "new account", "backdoor user", "admin account"],
        "severity_hint": "high",
    },
]


async def ensure_builtins(session: AsyncSession) -> int:
    """Seed the database with built-in hypotheses. Idempotent — skips existing names."""
    existing = set(
        row[0]
        for row in (await session.execute(select(HuntHypothesis.attack_name).where(HuntHypothesis.is_builtin.is_(True)))).all()
    )
    created = 0
    for entry in BUILTIN_HYPOTHESES:
        if entry["attack_name"] in existing:
            continue
        session.add(HuntHypothesis(
            id=uuid.uuid4(),
            is_builtin=True,
            created_by=None,
            **entry,
        ))
        created += 1
    if created:
        await session.commit()
        logger.info("Seeded %d built-in hunt hypotheses", created)
    return created
