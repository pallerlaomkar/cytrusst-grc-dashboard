"""Real-time Threat Intelligence Module
=====================================
Queries live external APIs for current threat data instead of using
pre-bundled static data:

  - NVD API 2.0  → real CVE/vulnerability data
  - MITRE ATT&CK → technique mappings (via website data + AI knowledge)
  - AI API       → contextual threat analysis using live context
"""

import json
import urllib.request
import urllib.parse
import urllib.error

# Strict whitelist of valid ISO 27001:2022 Annex A control IDs
_VALID_ISO27001_CONTROLS = set()
for _i in range(1, 38): _VALID_ISO27001_CONTROLS.add(f"A.5.{_i}")
for _i in range(1, 9): _VALID_ISO27001_CONTROLS.add(f"A.6.{_i}")
for _i in range(1, 15): _VALID_ISO27001_CONTROLS.add(f"A.7.{_i}")
for _i in range(1, 35): _VALID_ISO27001_CONTROLS.add(f"A.8.{_i}")

# ─── MITRE ATT&CK v14 TECHNIQUE DATABASE ─────────────────────────────────
# Common techniques used in threat analysis (ID, Name, Tactic)
# Source: MITRE ATT&CK v14 (https://attack.mitre.org/)
# Includes common name variations that AI models may generate
_MITRE_TECHNIQUES = {
    # Initial Access
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1133": ("External Remote Services", "initial-access"),
    "T1189": ("Drive-by Compromise", "initial-access"),
    "T1195": ("Supply Chain Compromise", "initial-access"),
    "T1199": ("Trusted Relationship", "initial-access"),
    "T1078": ("Valid Accounts", "initial-access"),
    "T1566": ("Phishing", "initial-access"),
    "T1566.001": ("Spearphishing Attachment", "initial-access"),
    "T1566.002": ("Spearphishing Link", "initial-access"),
    "T1566.003": ("Spearphishing via Service", "initial-access"),
    # Execution
    "T1059": ("Command and Scripting Interpreter", "execution"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1059.004": ("Unix Shell", "execution"),
    "T1059.005": ("Visual Basic", "execution"),
    "T1059.006": ("Python", "execution"),
    "T1059.007": ("JavaScript", "execution"),
    "T1203": ("Exploitation for Client Execution", "execution"),
    "T1204": ("User Execution", "execution"),
    "T1053": ("Scheduled Task/Job", "execution"),
    "T1047": ("Windows Management Instrumentation", "execution"),
    # Persistence
    "T1136": ("Create Account", "persistence"),
    "T1098": ("Account Manipulation", "persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "persistence"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence"),
    "T1547.009": ("Shortcut Modification", "persistence"),
    "T1197": ("BITS Jobs", "persistence"),
    # Privilege Escalation
    "T1068": ("Exploitation for Privilege Escalation", "privilege-escalation"),
    "T1055": ("Process Injection", "privilege-escalation"),
    "T1548": ("Abuse Elevation Control Mechanism", "privilege-escalation"),
    # Defense Evasion
    "T1027": ("Obfuscated Files or Information", "defense-evasion"),
    "T1070": ("Indicator Removal on Host", "defense-evasion"),
    "T1036": ("Masquerading", "defense-evasion"),
    "T1562": ("Impair Defenses", "defense-evasion"),
    "T1070.001": ("Clear Windows Event Logs", "defense-evasion"),
    # Credential Access
    "T1110": ("Brute Force", "credential-access"),
    "T1003": ("OS Credential Dumping", "credential-access"),
    "T1552": ("Unsecured Credentials", "credential-access"),
    "T1555": ("Credentials from Password Stores", "credential-access"),
    # Discovery
    "T1046": ("Network Service Discovery", "discovery"),
    "T1087": ("Account Discovery", "discovery"),
    "T1082": ("System Information Discovery", "discovery"),
    "T1069": ("Permission Groups Discovery", "discovery"),
    "T1057": ("Process Discovery", "discovery"),
    "T1083": ("File and Directory Discovery", "discovery"),
    "T1049": ("System Network Connections Discovery", "discovery"),
    # Lateral Movement
    "T1021": ("Remote Services", "lateral-movement"),
    "T1570": ("Lateral Tool Transfer", "lateral-movement"),
    "T1550": ("Use Alternate Authentication Material", "lateral-movement"),
    # Collection
    "T1005": ("Data from Local System", "collection"),
    "T1039": ("Data from Network Shared Drive", "collection"),
    "T1114": ("Email Collection", "collection"),
    "T1056": ("Input Capture", "collection"),
    # Exfiltration
    "T1041": ("Exfiltration Over C2 Channel", "exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "exfiltration"),
    "T1020": ("Automated Exfiltration", "exfiltration"),
    # Impact
    "T1486": ("Data Encrypted for Impact", "impact"),
    "T1489": ("Service Stop", "impact"),
    "T1490": ("Inhibit System Recovery", "impact"),
    "T1498": ("Network Denial of Service", "impact"),
    "T1499": ("Endpoint Denial of Service", "impact"),
    "T1485": ("Data Destruction", "impact"),
    # Command and Control
    "T1071": ("Application Layer Protocol", "command-and-control"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1572": ("Protocol Tunneling", "command-and-control"),
    "T1573": ("Encrypted Channel", "command-and-control"),
}

# Name variations mapping - AI may use these alternative names
_MITRE_NAME_ALIASES = {
    "exfiltration over c2 channel": "Exfiltration Over C2 Channel",
    "exfiltration over command and control channel": "Exfiltration Over C2 Channel",
    "exfiltration over c&c channel": "Exfiltration Over C2 Channel",
    "command and scripting interpreter": "Command and Scripting Interpreter",
    "process injection": "Process Injection",
    "unsecured credentials": "Unsecured Credentials",
    "brute force": "Brute Force",
    "valid accounts": "Valid Accounts",
    "phishing": "Phishing",
    "supply chain compromise": "Supply Chain Compromise",
    "exploit public-facing application": "Exploit Public-Facing Application",
    "network denial of service": "Network Denial of Service",
    "data encrypted for impact": "Data Encrypted for Impact",
    "data from local system": "Data from Local System",
    "remote services": "Remote Services",
    "os credential dumping": "OS Credential Dumping",
    "permission groups discovery": "Permission Groups Discovery",
    "process discovery": "Process Discovery",
    "file and directory discovery": "File and Directory Discovery",
    "web-based attacks": "Web Application Attacks",
    "denial of service": "DDoS",
    "insider threats": "Insider Threat",
    "insider threat": "Insider Threat",
    "phishing and social engineering": "Phishing",
    "social engineering": "Social Engineering",
    "malware": "Malware",
    "ransomware": "Ransomware",
    "cloud vulnerability": "Cloud Vulnerability",
    "supply chain attack": "Supply Chain Attack",
    "advanced persistent threats": "Advanced Persistent Threats",
    "apt": "Advanced Persistent Threats",
    "zero-day exploit": "Zero-day Exploit",
    "iot attacks": "IoT Attacks",
    "ai-powered threats": "AI-powered Threats",
    "cryptojacking": "Cryptojacking",
    "data protection": "Data Breach",
    "cybersecurity": "Malware",
    "threats to data": "Data Breach",
    "availability and resilience": "DDoS",
}

# ─── ENISA THREAT LANDSCAPE 2024 CATEGORIES ──────────────────────────────
# Source: ENISA Threat Landscape 2024 (https://www.enisa.europa.eu/)
ENISA_2024_CATEGORIES = [
    "Malware",
    "Phishing",
    "DDoS",
    "Data Breach",
    "Insider Threat",
    "Supply Chain Attack",
    "Ransomware",
    "Zero-day Exploit",
    "Social Engineering",
    "Cloud Vulnerability",
    "AI-powered Threats",
    "IoT Attacks",
    "Cryptojacking",
    "Advanced Persistent Threats",
    "Web Application Attacks",
]


def _clamp(val, lo=1, hi=5):
    """Clamp a value to [lo, hi] and convert to int."""
    try:
        return max(lo, min(hi, int(round(float(val)))))
    except (TypeError, ValueError):
        return lo


def _validate_mitre(techniques):
    """Validate and clean MITRE ATT&CK technique entries against v14 database."""
    valid = []
    for t in techniques:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("id", "")).strip().upper()
        name = str(t.get("name", "")).strip()
        tactic = str(t.get("tactic", "")).strip().lower()
        
        # Check if technique ID exists in our database
        if tid in _MITRE_TECHNIQUES:
            correct_name, correct_tactic = _MITRE_TECHNIQUES[tid]
            # Check if AI name matches (exact or via alias)
            name_lower = name.lower()
            if name_lower == correct_name.lower():
                final_name = correct_name
            elif name_lower in _MITRE_NAME_ALIASES:
                final_name = _MITRE_NAME_ALIASES[name_lower]
            else:
                final_name = correct_name  # Use correct name from database
            valid.append({
                "id": tid,
                "name": final_name,
                "tactic": correct_tactic,
            })
        elif tid.startswith("T") and len(tid) >= 5:
            # Unknown but valid format - try to find by name
            name_lower = name.lower()
            found = False
            for mid, (mname, mtactic) in _MITRE_TECHNIQUES.items():
                if mname.lower() == name_lower or name_lower in _MITRE_NAME_ALIASES:
                    valid.append({
                        "id": mid,
                        "name": _MITRE_NAME_ALIASES.get(name_lower, mname),
                        "tactic": mtactic,
                    })
                    found = True
                    break
            if not found:
                valid.append({"id": tid, "name": name[:100], "tactic": tactic})
    return valid[:6]


def _validate_controls(controls):
    """Validate ISO 27001:2022 Annex A control IDs against strict whitelist."""
    valid = []
    for c in controls:
        cid = str(c).strip()
        if cid in _VALID_ISO27001_CONTROLS:
            valid.append(cid)
    return valid[:8]


def _validate_enisa_category(category):
    """Validate ENISA 2024 threat category against known categories."""
    category = str(category).strip()
    category_lower = category.lower()
    
    # Check for exact match
    for valid_cat in ENISA_2024_CATEGORIES:
        if valid_cat.lower() == category_lower:
            return valid_cat
    
    # Check for partial match
    for valid_cat in ENISA_2024_CATEGORIES:
        if category_lower in valid_cat.lower() or valid_cat.lower() in category_lower:
            return valid_cat
    
    # Check aliases
    if category_lower in _MITRE_NAME_ALIASES:
        alias = _MITRE_NAME_ALIASES[category_lower]
        for valid_cat in ENISA_2024_CATEGORIES:
            if valid_cat.lower() == alias.lower():
                return valid_cat
    
    return category[:100]


def _validate_threats(threats):
    """Validate and sanitize AI-returned threat entries."""
    validated = []
    for t in threats:
        if not isinstance(t, dict):
            continue
        name = str(t.get("threat_name", t.get("threat", "Unknown"))).strip()
        if not name:
            continue
        validated.append({
            "threat_name": name,
            "threat_vector": str(t.get("threat_vector", ""))[:500],
            "enisa_category": _validate_enisa_category(t.get("enisa_category", "")),
            "likelihood": _clamp(t.get("likelihood", 3)),
            "impact": _clamp(t.get("impact", 3)),
            "mitre_techniques": _validate_mitre(t.get("mitre_techniques", [])),
            "exploitable_weaknesses": [str(w)[:200] for w in t.get("exploitable_weaknesses", [])][:5],
            "recommended_controls": _validate_controls(t.get("recommended_controls", [])),
        })
    return validated[:5]


# ─── NVD API 2.0 ─────────────────────────────────────────────────────────
def fetch_nvd_cves(keyword, max_results=8):
    """Fetch real CVEs from the NVD API 2.0 for a given keyword/asset type.
    
    Uses the public NVD API (no key required, rate-limited to ~5 req/30s).
    Returns structured list of CVE entries with CVSS scores.
    Fetches recent CVEs and sorts by publication date (newest first).
    """
    from datetime import datetime
    
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    # Fetch more results than needed, then sort by date
    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": min(max_results * 3, 50),
    })
    url = f"{base}?{params}"

    req = urllib.request.Request(url, headers={"User-Agent": "Cytrusst-GRC/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return None, f"NVD API error {e.code}"
    except urllib.error.URLError:
        return None, "NVD API unavailable (check internet connection)"
    except Exception as e:
        return None, f"NVD API error: {str(e)[:100]}"

    vulns = data.get("vulnerabilities", [])
    results = []
    for item in vulns:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "Unknown")
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d["value"]
                break
        metrics = cve.get("metrics", {})
        cvss_score = None
        # Prefer CVSS 3.1, then 3.0, then 2.0
        for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if version in metrics:
                cvss_data = metrics[version][0]
                if "cvssData" in cvss_data:
                    cvss_score = cvss_data["cvssData"].get("baseScore")
                elif "baseScore" in cvss_data:
                    cvss_score = cvss_data["baseScore"]
                break
        
        pub_date = cve.get("published", "")[:10]
        results.append({
            "cve_id": cve_id,
            "description": desc[:200],
            "cvss": cvss_score or "N/A",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "published": pub_date,
        })

    # Sort by publication date (newest first)
    results.sort(key=lambda x: x.get("published", ""), reverse=True)
    return results[:max_results], None


# ─── AI-POWERED THREAT ANALYSIS ──────────────────────────────────────────
def analyze_asset_threats(api_key, api_base, model, asset, cve_data=None):
    """Analyze threats for an asset using AI with real CVE context.
    
    Uses the configured AI API (Groq/DeepSeek/OpenAI) to generate a
    live threat assessment that incorporates:
      - MITRE ATT&CK v14 technique mappings (from model training)
      - ENISA Threat Landscape 2024 categories (from model training)
      - Real CVE data from NVD (passed as context)
      - ISO/IEC 27001:2022 Annex A control recommendations
    """
    if not api_key:
        return None, "No AI API key configured. Configure one in the sidebar."

    cve_context = ""
    if cve_data:
        cve_lines = []
        for cve in cve_data:
            cvss_str = f"CVSS {cve['cvss']}" if cve['cvss'] != "N/A" else "No CVSS"
            cve_lines.append(f"  - {cve['cve_id']} ({cvss_str}): {cve['description'][:120]}")
        if cve_lines:
            cve_context = "\nKnown vulnerabilities from NVD database:\n" + "\n".join(cve_lines[:6])

    system_prompt = """You are a senior threat intelligence analyst specializing in ISO 27001:2022 risk assessment.
For the given asset, provide a structured threat analysis following this exact JSON format:

{
  "asset_summary": "one-line summary",
  "threats": [
    {
      "threat_name": "e.g. Ransomware",
      "threat_vector": "how this threat reaches the asset",
      "enisa_category": "threat category from ENISA 2024",
      "likelihood": 1-5,
      "impact": 1-5,
      "mitre_techniques": [{"id": "Txxxx", "name": "Technique Name", "tactic": "Tactic"}],
      "exploitable_weaknesses": ["weakness 1", "weakness 2"],
      "recommended_controls": ["A.x.x", "A.x.x"]
    }
  ],
  "top_recommendations": ["rec 1", "rec 2", "rec 3"]
}

VALID ISO 27001:2022 Annex A control IDs (use ONLY these):
A.5.1 A.5.2 A.5.3 A.5.4 A.5.5 A.5.6 A.5.7 A.5.8 A.5.9 A.5.10 A.5.11 A.5.12 A.5.13 A.5.14 A.5.15 A.5.16 A.5.17 A.5.18 A.5.19 A.5.20 A.5.21 A.5.22 A.5.23 A.5.24 A.5.25 A.5.26 A.5.27 A.5.28 A.5.29 A.5.30 A.5.31 A.5.32 A.5.33 A.5.34 A.5.35 A.5.36 A.5.37
A.6.1 A.6.2 A.6.3 A.6.4 A.6.5 A.6.6 A.6.7 A.6.8
A.7.1 A.7.2 A.7.3 A.7.4 A.7.5 A.7.6 A.7.7 A.7.8 A.7.9 A.7.10 A.7.11 A.7.12 A.7.13 A.7.14
A.8.1 A.8.2 A.8.3 A.8.4 A.8.5 A.8.6 A.8.7 A.8.8 A.8.9 A.8.10 A.8.11 A.8.12 A.8.13 A.8.14 A.8.15 A.8.16 A.8.17 A.8.18 A.8.19 A.8.20 A.8.21 A.8.22 A.8.23 A.8.24 A.8.25 A.8.26 A.8.27 A.8.28 A.8.29 A.8.30 A.8.31 A.8.32 A.8.33 A.8.34

IMPORTANT:
- Use REAL MITRE ATT&CK v14 technique IDs and names.
- Likelihood/impact scores should follow ENISA 2024 threat landscape severity.
- Recommended controls MUST be REAL ISO 27001:2022 Annex A control IDs from the list above.
- Return ONLY valid JSON, no markdown, no explanation."""

    user_prompt = f"""Asset Name: {asset['name']}
Asset Type: {asset['type']}
Criticality: {asset['criticality']}
Location: {asset['location']}
Owner: {asset['owner']}
Description: {asset['description']}
{cve_context}

Generate a structured threat analysis with 3-5 threat vectors relevant to this asset type.
Use real MITRE ATT&CK techniques, realistic ENISA-based scoring, and real ISO 27001:2022 controls."""

    # Call AI API
    from modules._core import call_ai
    result, error = call_ai(api_key, api_base, model, user_prompt, system_prompt)
    if error:
        return None, error
    if not result:
        return None, "AI returned empty response."

    # Parse JSON from response
    try:
        start = result.find("{")
        end = result.rfind("}") + 1
        if start >= 0 and end > start:
            parsed = json.loads(result[start:end])
            threats = parsed.get("threats", [])
            if threats:
                validated = _validate_threats(threats)
                if validated:
                    return {
                        "asset_summary": str(parsed.get("asset_summary", ""))[:300],
                        "threats": validated,
                        "top_recommendations": [str(r)[:200] for r in parsed.get("top_recommendations", [])][:5],
                    }, None
                return None, "AI returned invalid threat data."
            return None, "AI returned no threat entries in the analysis."
        return None, "Could not parse AI response as JSON."
    except (json.JSONDecodeError, KeyError) as e:
        return None, f"Failed to parse AI analysis: {str(e)[:80]}"
