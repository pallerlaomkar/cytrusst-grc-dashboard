import json
from modules._core import call_ai

def _clamp(val, lo=1, hi=5):
    try:
        return max(lo, min(hi, int(round(float(val)))))
    except (TypeError, ValueError):
        return lo


# Strict whitelist of valid ISO 27001:2022 Annex A control IDs and titles
_VALID_ISO27001_CONTROLS = {}
for _i in range(1, 38): _VALID_ISO27001_CONTROLS[f"A.5.{_i}"] = True
for _i in range(1, 9): _VALID_ISO27001_CONTROLS[f"A.6.{_i}"] = True
for _i in range(1, 15): _VALID_ISO27001_CONTROLS[f"A.7.{_i}"] = True
for _i in range(1, 35): _VALID_ISO27001_CONTROLS[f"A.8.{_i}"] = True

# Correct titles for ISO 27001:2022 Annex A controls
_CORRECT_CONTROL_TITLES = {
    "A.5.1": "Policies for Information Security",
    "A.5.2": "Information Security Roles and Responsibilities",
    "A.5.3": "Segregation of Duties",
    "A.5.4": "Management Responsibilities",
    "A.5.5": "Contact with Authorities",
    "A.5.6": "Contact with Special Interest Groups",
    "A.5.7": "Threat Intelligence",
    "A.5.8": "Information Security in Project Management",
    "A.5.9": "Inventory of Information and Other Associated Assets",
    "A.5.10": "Acceptable Use of Assets",
    "A.5.11": "Return of Assets",
    "A.5.12": "Classification of Information",
    "A.5.13": "Labelling of Information",
    "A.5.14": "Information Transfer",
    "A.5.15": "Access Control",
    "A.5.16": "Identity Management",
    "A.5.17": "Authentication Information",
    "A.5.18": "Access Rights",
    "A.5.19": "Information Security in Supplier Relationships",
    "A.5.20": "Addressing Security Within Supplier Agreements",
    "A.5.21": "Managing Security in the ICT Supply Chain",
    "A.5.22": "Monitoring, Review and Change Management of Supplier Services",
    "A.5.23": "Information Security for Use of Cloud Services",
    "A.5.24": "Information Security Incident Management Planning and Preparation",
    "A.5.25": "Assessment and Decision on Information Security Events",
    "A.5.26": "Response to Information Security Incidents",
    "A.5.27": "Learning from Information Security Incidents",
    "A.5.28": "Collection of Evidence",
    "A.5.29": "Information Security During Disruption",
    "A.5.30": "ICT Readiness for Business Continuity",
    "A.5.31": "Legal, Statutory, Regulatory and Contractual Requirements",
    "A.5.32": "Intellectual Property Rights",
    "A.5.33": "Protection of Records",
    "A.5.34": "Privacy and Protection of Personal Information",
    "A.5.35": "Independent Review of Information Security",
    "A.5.36": "Compliance with Policies, Rules and Standards",
    "A.5.37": "Documented Operating Procedures",
    "A.6.1": "Screening",
    "A.6.2": "Terms and Conditions of Employment",
    "A.6.3": "Information Security Awareness, Education and Training",
    "A.6.4": "Disciplinary Process",
    "A.6.5": "Responsibilities After Termination or Change of Employment",
    "A.6.6": "Confidentiality or Non-Disclosure Agreements",
    "A.6.7": "Remote Working",
    "A.6.8": "Information Security Event Reporting",
    "A.7.1": "Physical Security Perimeters",
    "A.7.2": "Physical Entry Controls",
    "A.7.3": "Securing Offices, Rooms and Facilities",
    "A.7.4": "Physical Security Monitoring",
    "A.7.5": "Protecting Against Physical and Environmental Threats",
    "A.7.6": "Working in Secure Areas",
    "A.7.7": "Clear Desk and Clear Screen",
    "A.7.8": "Equipment Siting and Protection",
    "A.7.9": "Security of Assets Off-Premises",
    "A.7.10": "Storage Media",
    "A.7.11": "Supporting Utilities",
    "A.7.12": "Cabling Security",
    "A.7.13": "Equipment Maintenance",
    "A.7.14": "Secure Disposal or Re-use of Equipment",
    "A.8.1": "User Endpoint Devices",
    "A.8.2": "Privileged Access Rights",
    "A.8.3": "Information Access Restriction",
    "A.8.4": "Access to Source Code",
    "A.8.5": "Secure Authentication",
    "A.8.6": "Capacity Management",
    "A.8.7": "Protection Against Malware",
    "A.8.8": "Management of Technical Vulnerabilities",
    "A.8.9": "Configuration Management",
    "A.8.10": "Information Deletion",
    "A.8.11": "Data Masking",
    "A.8.12": "Data Leakage Prevention",
    "A.8.13": "Information Backup",
    "A.8.14": "Redundancy of Information Processing Facilities",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring Activities",
    "A.8.17": "Clock Synchronisation",
    "A.8.18": "Use of Privileged Utility Programs",
    "A.8.19": "Installation of Software on Operational Systems",
    "A.8.20": "Networks Security",
    "A.8.21": "Security of Network Services",
    "A.8.22": "Segregation of Networks",
    "A.8.23": "Web Filtering",
    "A.8.24": "Use of Cryptography",
    "A.8.25": "Secure Development Lifecycle",
    "A.8.26": "Application Security Requirements",
    "A.8.27": "Secure System Architecture and Engineering Principles",
    "A.8.28": "Secure Coding",
    "A.8.29": "Security Testing in Development and Acceptance",
    "A.8.30": "Outsourced Development",
    "A.8.31": "Separation of Development, Test and Production Environments",
    "A.8.32": "Change Management",
    "A.8.33": "Test Information",
    "A.8.34": "Protection of Information Systems During Audit Testing",
}


def _validate_control_id(cid):
    cid = str(cid).strip()
    if cid in _VALID_ISO27001_CONTROLS:
        return cid
    return None


def _validate_controls(items):
    validated = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cid = _validate_control_id(item.get("id", ""))
        if not cid:
            continue
        # Use correct title from our mapping, not the AI's potentially wrong title
        correct_title = _CORRECT_CONTROL_TITLES.get(cid, str(item.get("title", ""))[:200])
        validated.append({
            "id": cid,
            "title": correct_title,
            "reason": str(item.get("reason", ""))[:300],
            "priority": str(item.get("priority", "Medium"))[:10],
            "treatment_actions": [str(a)[:200] for a in item.get("treatment_actions", [])][:4],
        })
    return validated[:8]


def _validate_threat_items(items):
    validated = []
    for item in items:
        if not isinstance(item, dict):
            continue
        threat = str(item.get("threat", "")).strip()
        vuln = str(item.get("vulnerability", "")).strip()
        if not threat:
            continue
        validated.append({
            "threat": threat[:300],
            "vulnerability": vuln[:300],
            "likelihood": _clamp(item.get("likelihood", 3)),
            "impact": _clamp(item.get("impact", 3)),
        })
    return validated[:5]


MOCK_CONTROLS = {
    "access": [
        {"id": "A.5.15", "title": "Access Control", "reason": "Enforces RBAC and least-privilege policies", "priority": "High",
         "treatment_actions": ["Implement role-based access control (RBAC) across all systems", "Conduct quarterly access reviews and revoke unused privileges", "Deploy privileged access management (PAM) solution"]},
        {"id": "A.5.16", "title": "Identity Management", "reason": "Manages user identities and lifecycle", "priority": "High",
         "treatment_actions": ["Centralise identity management via IAM platform", "Automate joiner/mover/leaver workflows", "Enforce unique user IDs and eliminate shared accounts"]},
        {"id": "A.5.18", "title": "Access Rights", "reason": "Controls who has access to what resources", "priority": "High",
         "treatment_actions": ["Define access rights based on business need-to-know", "Implement approval workflow for privileged access requests", "Document and maintain access control policy"]},
        {"id": "A.8.2", "title": "Privileged Access Rights", "reason": "Restricts admin-level access", "priority": "High",
         "treatment_actions": ["Restrict admin accounts to named individuals only", "Enable session recording for privileged sessions", "Rotate privileged credentials every 30 days"]},
        {"id": "A.8.5", "title": "Secure Authentication", "reason": "Enforces MFA and strong credentials", "priority": "High",
         "treatment_actions": ["Deploy MFA for all remote and admin access", "Enforce minimum 14-character password policy", "Implement account lockout after 5 failed attempts"]},
    ],
    "malware": [
        {"id": "A.8.7", "title": "Protection Against Malware", "reason": "Deploy EDR/antivirus solutions", "priority": "High",
         "treatment_actions": ["Deploy EDR agents on all endpoints and servers", "Configure real-time scanning and automatic quarantine", "Establish daily threat intelligence feed updates"]},
        {"id": "A.8.13", "title": "Information Backup", "reason": "3-2-1 backup strategy for recovery", "priority": "High",
         "treatment_actions": ["Implement 3-2-1 backup rule (3 copies, 2 media, 1 offsite)", "Test backup restoration monthly", "Encrypt all backup media at rest"]},
        {"id": "A.8.8", "title": "Management of Technical Vulnerabilities", "reason": "Patch management to close exploit paths", "priority": "High",
         "treatment_actions": ["Scan for vulnerabilities weekly using automated tools", "Apply critical patches within 72 hours of release", "Maintain asset inventory with patch status tracking"]},
        {"id": "A.8.16", "title": "Monitoring Activities", "reason": "SIEM alerts for anomalous behaviour", "priority": "Medium",
         "treatment_actions": ["Deploy SIEM with use-case-based detection rules", "Monitor for IoCs from threat intelligence feeds", "Conduct monthly log review and alert triage"]},
        {"id": "A.8.19", "title": "Installation of Software on Operational Systems", "reason": "Control software deployment", "priority": "Medium",
         "treatment_actions": ["Maintain approved software catalogue", "Restrict local admin rights to prevent shadow IT", "Use endpoint management tools for controlled deployment"]},
    ],
    "phishing": [
        {"id": "A.6.3", "title": "Information Security Awareness and Training", "reason": "Security awareness reduces human risk", "priority": "High",
         "treatment_actions": ["Conduct monthly phishing simulation campaigns", "Provide role-based security training for high-risk staff", "Track training completion and phishing click rates"]},
        {"id": "A.8.23", "title": "Web Filtering", "reason": "Block malicious URLs and phishing sites", "priority": "High",
         "treatment_actions": ["Deploy URL filtering on all egress points", "Block uncategorised and newly registered domains", "Integrate threat intelligence into web proxy rules"]},
        {"id": "A.5.24", "title": "Information Security Incident Management Planning", "reason": "Incident response for phishing attacks", "priority": "Medium",
         "treatment_actions": ["Develop phishing-specific incident response playbook", "Establish 24/7 incident reporting hotline", "Conduct tabletop exercises for BEC scenarios"]},
        {"id": "A.8.7", "title": "Protection Against Malware", "reason": "Email gateway sandboxing", "priority": "High",
         "treatment_actions": ["Enable attachment sandboxing on email gateway", "Block executable and macro-enabled attachments", "Implement DMARC/DKIM/SPF for domain spoofing protection"]},
        {"id": "A.5.14", "title": "Information Transfer", "reason": "Secure email policies", "priority": "Medium",
         "treatment_actions": ["Enforce TLS for all inbound/outbound email", "Classify emails and apply DLP rules for sensitive data", "Implement email encryption for confidential communications"]},
    ],
    "cloud": [
        {"id": "A.5.23", "title": "Information Security for Use of Cloud Services", "reason": "Cloud security governance and CSPM", "priority": "High",
         "treatment_actions": ["Establish cloud security governance framework", "Deploy CSPM tooling for continuous misconfiguration detection", "Define shared responsibility model per CSP contract"]},
        {"id": "A.8.9", "title": "Configuration Management", "reason": "Hardened cloud configurations", "priority": "High",
         "treatment_actions": ["Implement CIS benchmarks for cloud workloads", "Use infrastructure-as-code with security guardrails", "Enable cloud-native security posture dashboards"]},
        {"id": "A.8.20", "title": "Networks Security", "reason": "Network segmentation and firewalls", "priority": "Medium",
         "treatment_actions": ["Segment cloud VPCs/VNets by environment and sensitivity", "Deploy cloud-native firewalls with least-privilege rules", "Enable flow logging for network forensics"]},
        {"id": "A.5.10", "title": "Acceptable Use of Assets", "reason": "Cloud usage policies", "priority": "Medium",
         "treatment_actions": ["Define acceptable cloud service usage policy", "Require approval for new SaaS adoption", "Monitor cloud spend and enforce budget controls"]},
        {"id": "A.8.24", "title": "Use of Cryptography", "reason": "Encrypt cloud data at rest and in transit", "priority": "High",
         "treatment_actions": ["Enable encryption at rest using customer-managed keys", "Enforce TLS 1.2+ for all cloud API communications", "Implement key rotation schedule every 90 days"]},
    ],
    "data": [
        {"id": "A.8.12", "title": "Data Leakage Prevention", "reason": "Monitor and block data exfiltration", "priority": "High",
         "treatment_actions": ["Deploy DLP agents on endpoints and network egress points", "Create DLP policies for PII, PCI, and intellectual property", "Alert and block unauthorised USB and cloud upload attempts"]},
        {"id": "A.5.12", "title": "Classification of Information", "reason": "Classify data sensitivity levels", "priority": "High",
         "treatment_actions": ["Define data classification scheme (Public/Internal/Confidential/Restricted)", "Label all data stores and documents per classification", "Train staff on handling requirements per classification level"]},
        {"id": "A.8.24", "title": "Use of Cryptography", "reason": "Encrypt sensitive data", "priority": "High",
         "treatment_actions": ["Encrypt data at rest using AES-256", "Enforce TLS 1.3 for data in transit", "Manage encryption keys via HSM or cloud KMS"]},
        {"id": "A.6.7", "title": "Remote Working", "reason": "Secure remote access policies", "priority": "Medium",
         "treatment_actions": ["Mandate VPN with split tunnelling disabled for remote access", "Enforce device compliance checks before granting access", "Require full-disk encryption on all remote devices"]},
        {"id": "A.8.15", "title": "Logging", "reason": "Audit trails for data access", "priority": "Medium",
         "treatment_actions": ["Enable centralised logging for all data access events", "Retain audit logs for minimum 12 months", "Implement tamper-proof log storage (WORM)"]},
    ],
    "insider": [
        {"id": "A.6.2", "title": "Terms and Conditions of Employment", "reason": "Security obligations in contracts", "priority": "High",
         "treatment_actions": ["Include confidentiality and NDA clauses in employment contracts", "Define disciplinary process for security policy violations", "Conduct exit interviews and revoke access on termination day"]},
        {"id": "A.8.12", "title": "Data Leakage Prevention", "reason": "DLP monitors insider data transfers", "priority": "High",
         "treatment_actions": ["Monitor large data transfers via DLP and UEBA", "Block personal email and cloud storage uploads", "Generate weekly insider threat risk reports"]},
        {"id": "A.8.16", "title": "Monitoring Activities", "reason": "User behaviour analytics (UBA)", "priority": "High",
         "treatment_actions": ["Deploy UEBA to baseline normal user behaviour", "Alert on anomalous access patterns (off-hours, bulk downloads)", "Conduct monthly review of high-risk user activity"]},
        {"id": "A.5.15", "title": "Access Control", "reason": "Least-privilege enforcement", "priority": "High",
         "treatment_actions": ["Implement just-in-time (JIT) privileged access", "Enforce separation of duties for critical functions", "Review and recertify access quarterly"]},
        {"id": "A.6.8", "title": "Information Security Event Reporting", "reason": "Whistleblower and reporting channels", "priority": "Medium",
         "treatment_actions": ["Establish anonymous reporting hotline and web form", "Define event escalation and triage procedures", "Protect reporters from retaliation per policy"]},
    ],
    "backup": [
        {"id": "A.8.13", "title": "Information Backup", "reason": "3-2-1 backup with immutable copies", "priority": "High",
         "treatment_actions": ["Implement 3-2-1 backup strategy with immutable copies", "Test full restoration quarterly and document results", "Encrypt backup media and restrict access to backup admin"]},
        {"id": "A.5.29", "title": "Information Security During Disruption", "reason": "BCP/DRP planning", "priority": "High",
         "treatment_actions": ["Develop and maintain BCP and DRP documents", "Define RTO and RPO for critical systems", "Conduct bi-annual disaster recovery exercises"]},
        {"id": "A.5.30", "title": "ICT Readiness for Business Continuity", "reason": "RTO/RPO targets", "priority": "High",
         "treatment_actions": ["Map critical business processes to ICT dependencies", "Deploy failover infrastructure for Tier-1 systems", "Monitor RTO/RPO compliance via automated dashboards"]},
        {"id": "A.8.14", "title": "Redundancy of Information Processing Facilities", "reason": "Failover and redundancy", "priority": "Medium",
         "treatment_actions": ["Deploy redundant power (UPS/generators) for data centres", "Implement active-active clustering for critical applications", "Test failover mechanisms every 6 months"]},
    ],
    "default": [
        {"id": "A.5.1", "title": "Policies for Information Security", "reason": "Foundation of ISMS governance", "priority": "High",
         "treatment_actions": ["Establish and maintain information security policy framework", "Obtain management approval and communicate to all staff", "Review policies annually and after significant changes"]},
        {"id": "A.5.2", "title": "Information Security Roles and Responsibilities", "reason": "Clear ownership", "priority": "High",
         "treatment_actions": ["Define information security roles and assign owners", "Document responsibilities in RACI matrix", "Include security responsibilities in job descriptions"]},
        {"id": "A.5.15", "title": "Access Control", "reason": "Fundamental security control", "priority": "High",
         "treatment_actions": ["Implement RBAC and enforce least-privilege principle", "Conduct quarterly user access reviews", "Deploy MFA for all remote and administrative access"]},
        {"id": "A.8.8", "title": "Management of Technical Vulnerabilities", "reason": "Vulnerability management", "priority": "High",
         "treatment_actions": ["Run authenticated vulnerability scans monthly", "Track remediation SLAs by severity (Critical: 72h, High: 7d)", "Integrate vulnerability data into risk register"]},
        {"id": "A.8.16", "title": "Monitoring Activities", "reason": "Continuous monitoring", "priority": "Medium",
         "treatment_actions": ["Deploy SIEM with correlation rules for key use cases", "Monitor 24/7 with SOC or managed detection service", "Produce monthly security metrics dashboard"]},
        {"id": "A.5.24", "title": "Information Security Incident Management Planning", "reason": "Incident preparedness", "priority": "Medium",
         "treatment_actions": ["Develop incident response plan with defined roles", "Establish incident severity classification matrix", "Conduct annual incident response tabletop exercise"]},
    ],
}

MOCK_THREATS = {
    "Customer Data": [
        {"threat": "SQL injection attack on customer database", "vulnerability": "Unparameterised database queries in legacy application", "likelihood": 4, "impact": 5},
        {"threat": "Ransomware encryption of customer records", "vulnerability": "Unpatched systems with known CVEs", "likelihood": 3, "impact": 5},
        {"threat": "Insider exfiltration of customer PII", "vulnerability": "Overly broad access permissions", "likelihood": 2, "impact": 5},
    ],
    "Laptops": [
        {"threat": "Physical theft of unencrypted laptop", "vulnerability": "No full-disk encryption deployed", "likelihood": 4, "impact": 4},
        {"threat": "Unauthorised access via stolen device", "vulnerability": "Weak device authentication", "likelihood": 3, "impact": 4},
    ],
    "Email": [
        {"threat": "Spear phishing targeting executives", "vulnerability": "Low security awareness among staff", "likelihood": 5, "impact": 4},
        {"threat": "Business Email Compromise (BEC) fraud", "vulnerability": "No DMARC/DKIM/SPF configured", "likelihood": 4, "impact": 4},
    ],
    "Cloud": [
        {"threat": "Publicly exposed cloud storage bucket", "vulnerability": "Misconfigured S3/Azure blob permissions", "likelihood": 4, "impact": 5},
        {"threat": "Cloud account takeover via credential stuffing", "vulnerability": "No MFA on cloud admin accounts", "likelihood": 3, "impact": 5},
    ],
    "default": [
        {"threat": "Unauthorised access attempt", "vulnerability": "Weak authentication controls", "likelihood": 3, "impact": 4},
        {"threat": "Malware infection via USB drive", "vulnerability": "USB ports not restricted", "likelihood": 3, "impact": 3},
        {"threat": "Denial of Service attack", "vulnerability": "No DDoS protection in place", "likelihood": 3, "impact": 3},
    ],
}


def _mock_keyword_match(text, keywords):
    text_lower = text.lower()
    return sum(1 for kw in keywords if kw in text_lower)


def mock_control_recommendations(risk_title, asset, threat, vulnerability, score, level):
    combined = f"{risk_title} {asset} {threat} {vulnerability}".lower()
    matched = []
    for keyword, controls in MOCK_CONTROLS.items():
        if keyword == "default":
            continue
        if _mock_keyword_match(combined, [keyword]):
            matched.extend(controls)
    if not matched:
        matched = MOCK_CONTROLS["default"]
    seen = set()
    unique = []
    for c in matched:
        if c["id"] not in seen:
            seen.add(c["id"])
            unique.append(c)
    if len(unique) < 5:
        for c in MOCK_CONTROLS["default"]:
            if c["id"] not in seen:
                seen.add(c["id"])
                unique.append(c)
            if len(unique) >= 8:
                break
    return unique[:8]


def mock_threat_analysis(asset_name):
    for key, threats in MOCK_THREATS.items():
        if key.lower() in asset_name.lower():
            return threats
    return MOCK_THREATS["default"]


def mock_risk_summary(risks):
    total = len(risks)
    crit = sum(1 for r in risks if r["inherent_level"] == "Critical")
    high = sum(1 for r in risks if r["inherent_level"] == "High")
    impl = sum(1 for r in risks if r.get("status") == "Implemented")
    avg_residual = sum(r["residual_score"] for r in risks) / total if total else 0
    return f"""**Executive Risk Summary**

The organisation has identified **{total} key risks**. **{crit} are Critical** and **{high} are High**.

**Key Findings:**
- Average residual risk: **{avg_residual:.1f}** (target: < 6)
- **{impl}/{total}** risks have implemented treatment plans

**Recommended Priorities:**
1. Deploy MFA for privileged access (RK-001)
2. Harden email gateway for phishing (RK-003)
3. Deploy EDR across endpoints (RK-004)
4. Establish patch management SLA (RK-005)"""


def get_ai_control_recommendations(api_key, api_base, model, risk_title, asset, threat, vulnerability, score, level):
    system = """You are an ISO/IEC 27001:2022 expert. Return ONLY valid JSON array.
Each item: {"id": "A.x.x", "title": "...", "reason": "...", "priority": "High/Medium/Low", "treatment_actions": ["action 1", "action 2", "action 3"]}

VALID ISO 27001:2022 Annex A control IDs (use ONLY these):
A.5.1 A.5.2 A.5.3 A.5.4 A.5.5 A.5.6 A.5.7 A.5.8 A.5.9 A.5.10 A.5.11 A.5.12 A.5.13 A.5.14 A.5.15 A.5.16 A.5.17 A.5.18 A.5.19 A.5.20 A.5.21 A.5.22 A.5.23 A.5.24 A.5.25 A.5.26 A.5.27 A.5.28 A.5.29 A.5.30 A.5.31 A.5.32 A.5.33 A.5.34 A.5.35 A.5.36 A.5.37
A.6.1 A.6.2 A.6.3 A.6.4 A.6.5 A.6.6 A.6.7 A.6.8
A.7.1 A.7.2 A.7.3 A.7.4 A.7.5 A.7.6 A.7.7 A.7.8 A.7.9 A.7.10 A.7.11 A.7.12 A.7.13 A.7.14
A.8.1 A.8.2 A.8.3 A.8.4 A.8.5 A.8.6 A.8.7 A.8.8 A.8.9 A.8.10 A.8.11 A.8.12 A.8.13 A.8.14 A.8.15 A.8.16 A.8.17 A.8.18 A.8.19 A.8.20 A.8.21 A.8.22 A.8.23 A.8.24 A.8.25 A.8.26 A.8.27 A.8.28 A.8.29 A.8.30 A.8.31 A.8.32 A.8.33 A.8.34

Return 5-8 most relevant Annex A controls for the given risk. Each control must include 2-4 specific treatment actions (concrete steps to implement the control). Use ONLY the valid control IDs listed above."""

    prompt = f"""Risk: {risk_title}
Asset: {asset}
Threat: {threat}
Vulnerability: {vulnerability}
Risk Score: {score} ({level})

Recommend the most relevant ISO 27001:2022 Annex A controls with specific treatment actions for each. Use ONLY valid Annex A control IDs. Return JSON array only."""

    result, error = call_ai(api_key, api_base, model, prompt, system)
    if result:
        try:
            start = result.find("[")
            end = result.rfind("]") + 1
            if start >= 0 and end > start:
                parsed = json.loads(result[start:end])
                validated = _validate_controls(parsed)
                if validated:
                    return validated, None
        except Exception:
            pass
    return mock_control_recommendations(risk_title, asset, threat, vulnerability, score, level), error


def get_ai_threat_analysis(api_key, api_base, model, asset_name, asset_type):
    system = """You are a cybersecurity threat analyst. Return ONLY valid JSON array.
Each item: {"threat": "...", "vulnerability": "...", "likelihood": 1-5, "impact": 1-5}
Return 3-5 realistic threats for the given asset."""

    prompt = f"""Asset: {asset_name}
Asset Type: {asset_type}

Identify plausible threats and vulnerabilities for this asset. Return JSON array only."""

    result, error = call_ai(api_key, api_base, model, prompt, system)
    if result:
        try:
            start = result.find("[")
            end = result.rfind("]") + 1
            if start >= 0 and end > start:
                parsed = json.loads(result[start:end])
                validated = _validate_threat_items(parsed)
                if validated:
                    return validated, None
        except Exception:
            pass
    return mock_threat_analysis(asset_name), error


def get_ai_risk_summary(api_key, api_base, model, risks):
    system = "You are a GRC consultant. Provide a concise executive summary of the risk posture."
    risk_text = "\n".join([
        f"- {r['id']}: {r['title']} | Score: {r['inherent_score']} ({r['inherent_level']}) | Residual: {r['residual_score']}"
        for r in risks
    ])
    prompt = f"Here are the identified risks:\n{risk_text}\n\nProvide a brief executive summary of the overall risk posture, key concerns, and recommended priorities."
    result, error = call_ai(api_key, api_base, model, prompt, system)
    if result:
        return result, None
    return mock_risk_summary(risks), error
