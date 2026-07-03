"""ISO 27001:2022 GRC Simulation – Risk Data Module
All data aligned with Cytrusst Services Organisation ISMS documents:
  - Risk_Register.xlsx        (CYTRUSST-RR-2026-001)
  - Statement_of_Applicability.xlsx (CYTRUSST-SOA-2026-001)
  - Risk_Treatment_Plan.xlsx  (CYTRUSST-RTP-2026-001)
"""

# ─── SCORING SCALES ─────────────────────────────────────────────────────
LIKELIHOOD_SCALE = {
    1: {"rating": "Rare",            "desc": "Once in 10+ years",            "trigger": "No known incidents"},
    2: {"rating": "Unlikely",        "desc": "Once in 5–10 years",           "trigger": "Isolated historical incident"},
    3: {"rating": "Possible",        "desc": "Once in 2–5 years",            "trigger": "Known vuln, limited exploitation"},
    4: {"rating": "Likely",          "desc": "Once per 1–2 years",           "trigger": "Active threat actor in sector"},
    5: {"rating": "Almost Certain",  "desc": "More than once per year",      "trigger": "Ongoing targeted campaigns"},
}

IMPACT_SCALE = {
    1: {"rating": "Negligible", "desc": "Minimal disruption",                        "trigger": "Brief system slowdown"},
    2: {"rating": "Minor",      "desc": "Small loss; few records; quick recovery",    "trigger": "Single account compromise"},
    3: {"rating": "Moderate",   "desc": "Moderate loss; temp disruption; some rep",   "trigger": "Dept data breach"},
    4: {"rating": "Major",      "desc": "Significant loss; regulatory penalty",       "trigger": "Mass data breach"},
    5: {"rating": "Critical",   "desc": "Severe loss; litigation; permanent rep",     "trigger": "Full ransomware; loss of IP"},
}

RISK_LEVELS = {
    "Low":      {"range": (1, 4),   "color": "#27ae60"},
    "Medium":   {"range": (5, 9),   "color": "#f39c12"},
    "High":     {"range": (10, 14), "color": "#e67e22"},
    "Critical": {"range": (15, 25), "color": "#e74c3c"},
}

def calc_risk_level(score):
    for lv, info in RISK_LEVELS.items():
        if info["range"][0] <= score <= info["range"][1]:
            return lv
    return "Unknown"

def risk_color(score):
    return RISK_LEVELS.get(calc_risk_level(score), {}).get("color", "#95a5a6")

# ─── 8 IDENTIFIED RISKS (from Risk Register) ────────────────────────────
RISKS = [
    {
        "id": "RK-001", "title": "Unauthorised Access to Customer Data",
        "asset_category": "Customer Data Repositories",
        "threat_description": "Unauthorised user access attempts targeting sensitive personal and business data",
        "vulnerability": "Inadequate access control mechanisms; lack of least-privilege enforcement",
        "likelihood": 4, "impact": 5, "inherent_score": 20, "inherent_level": "Critical",
        "controls": ["A.5.15", "A.5.16", "A.5.18", "A.8.2", "A.8.3"],
        "control_category": "Organisational / Technological",
        "residual_likelihood": 2, "residual_impact": 4, "residual_score": 8, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Implement Role-Based Access Control (RBAC) for all data repositories",
            "Deploy Identity & Access Management (IAM) platform with SSO",
            "Enforce Multi-Factor Authentication (MFA) for all privileged accounts",
            "Conduct quarterly access rights review and remove dormant accounts",
            "Enable comprehensive access logging via SIEM",
        ],
        "owner": "IT Security Manager", "start_date": "Nov 2025", "target_date": "Feb 2026",
        "status": "Implemented",
        "success_metric": "Zero unauthorised access incidents; quarterly access reviews completed; MFA adoption >95%",
    },
    {
        "id": "RK-002", "title": "Loss or Theft of Mobile Computing Devices",
        "asset_category": "Laptops & Endpoint Devices",
        "threat_description": "Physical theft or accidental loss of laptops containing unencrypted sensitive data",
        "vulnerability": "Absence of full-disk encryption; insufficient physical security controls",
        "likelihood": 3, "impact": 4, "inherent_score": 12, "inherent_level": "High",
        "controls": ["A.7.9", "A.8.5", "A.8.24", "A.5.14"],
        "control_category": "Physical / Technological",
        "residual_likelihood": 2, "residual_impact": 3, "residual_score": 6, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Deploy Full Disk Encryption (FDE) on all organisational laptops",
            "Implement Mobile Device Management (MDM) for remote wipe capability",
            "Enforce device PIN/biometric lock with auto-lock timeout policy",
            "Register all portable devices in asset register with assigned owner",
            "Issue clear mobile device usage and travel security policy",
        ],
        "owner": "IT Operations Manager", "start_date": "Nov 2025", "target_date": "Feb 2026",
        "status": "Implemented",
        "success_metric": "100% FDE deployment verified; MDM enrolled devices >98%; zero data loss from device theft",
    },
    {
        "id": "RK-003", "title": "Email-Based Phishing and Malware Distribution",
        "asset_category": "Email Communication Systems",
        "threat_description": "Targeted phishing campaigns and malware-laden email attachments delivered to staff",
        "vulnerability": "Insufficient email filtering capability; low security awareness among end users",
        "likelihood": 4, "impact": 4, "inherent_score": 16, "inherent_level": "Critical",
        "controls": ["A.6.3", "A.8.7", "A.5.24", "A.8.23"],
        "control_category": "People / Technological",
        "residual_likelihood": 2, "residual_impact": 3, "residual_score": 6, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Deploy enterprise-grade email gateway with anti-phishing and sandboxing",
            "Enable DMARC, DKIM and SPF email authentication records",
            "Deliver mandatory security awareness training to all staff – annually minimum",
            "Conduct quarterly simulated phishing exercises with targeted follow-up training",
            "Document and test phishing incident response playbook",
        ],
        "owner": "Security Awareness Lead", "start_date": "Nov 2025", "target_date": "Apr 2026",
        "status": "In Progress",
        "success_metric": "Phishing click rate <5%; 100% staff training completion; email filtering blocking >95% malicious emails",
    },
    {
        "id": "RK-004", "title": "Malware and Ransomware Attack on Endpoints",
        "asset_category": "Endpoint Devices & IT Systems",
        "threat_description": "Infiltration of malicious software causing data loss, encryption, or system disruption",
        "vulnerability": "Outdated antivirus signatures; absence of endpoint detection and response (EDR) monitoring",
        "likelihood": 3, "impact": 5, "inherent_score": 15, "inherent_level": "Critical",
        "controls": ["A.8.7", "A.8.13", "A.8.16", "A.8.8", "A.8.19"],
        "control_category": "Technological",
        "residual_likelihood": 2, "residual_impact": 4, "residual_score": 8, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Deploy Endpoint Detection and Response (EDR) solution across all endpoints",
            "Establish centralised patch management with 14-day critical patch SLA",
            "Implement and test offline/immutable backup strategy (3-2-1 rule)",
            "Configure SIEM alerts for anomalous endpoint behaviour",
            "Develop and test ransomware-specific incident response playbook",
        ],
        "owner": "IT Security Manager", "start_date": "Dec 2025", "target_date": "May 2026",
        "status": "In Progress",
        "success_metric": "Zero ransomware-induced data loss; patch compliance >95% within SLA; backup recovery tested quarterly",
    },
    {
        "id": "RK-005", "title": "Exploitation of Known System Vulnerabilities",
        "asset_category": "IT Infrastructure & Applications",
        "threat_description": "External or internal actors exploiting unpatched or misconfigured systems",
        "vulnerability": "Inconsistent patch management; lack of formal vulnerability management processes",
        "likelihood": 3, "impact": 4, "inherent_score": 12, "inherent_level": "High",
        "controls": ["A.8.8", "A.8.9", "A.8.20", "A.5.37"],
        "control_category": "Technological / Organisational",
        "residual_likelihood": 2, "residual_impact": 3, "residual_score": 6, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Implement continuous vulnerability scanning with authenticated scans",
            "Establish formal patch management programme with risk-tiered SLAs",
            "Apply CIS Benchmark hardening standards to all servers and endpoints",
            "Conduct annual penetration testing of internet-facing infrastructure",
            "Document and enforce configuration management baselines",
        ],
        "owner": "Infrastructure Lead", "start_date": "Dec 2025", "target_date": "Jun 2026",
        "status": "In Progress",
        "success_metric": "Critical vulns remediated within 7 days; no exploited known CVEs; annual pen test passed",
    },
    {
        "id": "RK-006", "title": "Insider Threat – Intentional Data Exfiltration",
        "asset_category": "Customer & Employee Data",
        "threat_description": "Malicious insider copying or transmitting confidential data to unauthorised parties",
        "vulnerability": "Overly broad data access permissions; insufficient data loss prevention (DLP) controls",
        "likelihood": 2, "impact": 5, "inherent_score": 10, "inherent_level": "High",
        "controls": ["A.6.2", "A.8.12", "A.5.15", "A.5.16", "A.8.16"],
        "control_category": "People / Organisational / Technological",
        "residual_likelihood": 1, "residual_impact": 4, "residual_score": 4, "residual_level": "Low",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Deploy Data Loss Prevention (DLP) solution on endpoints and email gateway",
            "Enforce principle of least privilege; remove over-privileged access",
            "Implement user behaviour analytics (UBA) for anomaly detection",
            "Ensure security obligations are explicit in employment contracts",
            "Define and communicate consequence framework for policy violations",
        ],
        "owner": "HR & Security Manager", "start_date": "Jan 2025", "target_date": "Aug 2026",
        "status": "Planned",
        "success_metric": "DLP deployed and monitored; zero confirmed exfiltration incidents; UBA alerts investigated within 24 hours",
    },
    {
        "id": "RK-007", "title": "Cloud Service Misconfiguration Leading to Data Exposure",
        "asset_category": "Cloud Storage & Collaboration Platforms",
        "threat_description": "Misconfigured cloud storage buckets or sharing settings exposing data publicly",
        "vulnerability": "Lack of cloud security posture management; inadequate configuration review processes",
        "likelihood": 3, "impact": 4, "inherent_score": 12, "inherent_level": "High",
        "controls": ["A.5.23", "A.8.9", "A.8.20", "A.5.10"],
        "control_category": "Technological / Organisational",
        "residual_likelihood": 2, "residual_impact": 3, "residual_score": 6, "residual_level": "Medium",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Implement Cloud Security Posture Management (CSPM) tooling",
            "Conduct quarterly cloud configuration audit against CIS Cloud Benchmarks",
            "Enforce least-privilege IAM policies for all cloud service accounts",
            "Enable cloud access logging and integrate into SIEM",
            "Establish cloud change management process with security review gate",
        ],
        "owner": "Cloud & IT Manager", "start_date": "Jan 2025", "target_date": "Jun 2026",
        "status": "In Progress",
        "success_metric": "Zero publicly exposed storage buckets; CSPM health score >90%; no high-severity misconfigurations",
    },
    {
        "id": "RK-008", "title": "Failure of Business-Critical IT Systems",
        "asset_category": "Mission-Critical IT Infrastructure",
        "threat_description": "Unplanned outage of critical systems due to hardware failure or software fault",
        "vulnerability": "Absence of tested business continuity and disaster recovery plans",
        "likelihood": 2, "impact": 4, "inherent_score": 8, "inherent_level": "Medium",
        "controls": ["A.5.29", "A.5.30", "A.8.13", "A.8.14"],
        "control_category": "Technological / Organisational",
        "residual_likelihood": 1, "residual_impact": 3, "residual_score": 3, "residual_level": "Low",
        "treatment_option": "MODIFY",
        "treatment_actions": [
            "Conduct Business Impact Analysis (BIA) for all critical systems",
            "Develop and document Business Continuity and Disaster Recovery Plan",
            "Define Recovery Time Objectives (RTO) and Recovery Point Objectives (RPO)",
            "Implement redundant infrastructure for tier-1 systems",
            "Test DR plan semi-annually with documented results and lessons learned",
        ],
        "owner": "IT Operations Manager", "start_date": "Feb 2025", "target_date": "Oct 2026",
        "status": "Planned",
        "success_metric": "DR plan tested semi-annually; RTO/RPO targets met; zero unplanned outages exceeding defined tolerance",
    },
]

# ─── CONTROL EFFECTIVENESS RATINGS (for simulation) ─────────────────────
# Each value represents the control's contribution to risk reduction when
# fully implemented. Sources:
#
#   ISO/IEC 27001:2022 Annex A – Control categories and capability guidance:
#     - 0.30-0.35: Core preventive/detective controls (Access Control A.5.15,
#       Malware Protection A.8.7, Awareness Training A.6.3, DLP A.8.12)
#     - 0.22-0.28: Supporting controls (Identity Mgmt A.5.16, Backup A.8.13,
#       Monitoring A.8.16, Cloud Security A.5.23, Authentication A.8.5)
#     - 0.15-0.20: Administrative/enabling controls (Policies, Procedures,
#       Configuration A.8.9, Capacity Mgmt A.8.6)
#
#   NIST SP 800-53 Rev. 5 – Control baseline mappings aligned to Low/Mod/High
#     impact levels (e.g., AC-1→A.5.1, AC-2→A.5.16, SI-3→A.8.7)
#
#   FAIR Model – Industry-average Loss Event Frequency reduction factors.
#     Controls reduce likelihood (~0.55 weight) more than impact (~0.20 weight).
#
# The effectiveness values and reduction weights are calibrated so that the
# sum of effectiveness across a risk's mapped controls produces a realistic
# residual score when all controls are active, matching the expected risk
# posture from the ISMS Risk Treatment Plan.
CONTROL_EFFECTIVENESS = {
    "A.5.10": 0.15, "A.5.14": 0.18, "A.5.15": 0.35, "A.5.16": 0.30,
    "A.5.18": 0.25, "A.5.23": 0.30, "A.5.24": 0.20, "A.5.29": 0.22,
    "A.5.30": 0.28, "A.5.37": 0.15, "A.6.2": 0.18, "A.6.3": 0.32,
    "A.7.9": 0.22, "A.8.2": 0.30, "A.8.3": 0.25, "A.8.5": 0.28,
    "A.8.7": 0.35, "A.8.8": 0.30, "A.8.9": 0.25, "A.8.12": 0.32,
    "A.8.13": 0.28, "A.8.14": 0.20, "A.8.16": 0.28, "A.8.19": 0.18,
    "A.8.20": 0.22, "A.8.23": 0.20, "A.8.24": 0.30,
}

# ─── 93 ANNEX A CONTROLS (from Statement of Applicability) ──────────────
# Statuses and applicability match CYTRUSST-SOA-2026-001 exactly
# N/A controls: A.5.21, A.5.32, A.8.4, A.8.11, A.8.25, A.8.26, A.8.27,
#               A.8.28, A.8.29, A.8.30, A.8.31, A.8.33  (12 total)
ANNEX_A_CONTROLS = [
    # ── A.5 Organisational Controls (37) ──
    {"id":"A.5.1",  "title":"Policies for Information Security",                      "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-003","RK-004","RK-005","RK-006","RK-007"]},
    {"id":"A.5.2",  "title":"Information Security Roles and Responsibilities",        "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["All"]},
    {"id":"A.5.3",  "title":"Segregation of Duties",                                 "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.4",  "title":"Management Responsibilities",                           "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-003","RK-006"]},
    {"id":"A.5.5",  "title":"Contact with Authorities",                              "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-003","RK-004"]},
    {"id":"A.5.6",  "title":"Contact with Special Interest Groups",                  "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-005","RK-007"]},
    {"id":"A.5.7",  "title":"Threat Intelligence",                                   "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-004","RK-005"]},
    {"id":"A.5.8",  "title":"Information Security in Project Management",             "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-007","RK-008"]},
    {"id":"A.5.9",  "title":"Inventory of Information and Other Associated Assets",   "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-002","RK-004"]},
    {"id":"A.5.10", "title":"Acceptable Use of Assets",                              "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-003","RK-007"]},
    {"id":"A.5.11", "title":"Return of Assets",                                      "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.12", "title":"Classification of Information",                         "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.13", "title":"Labelling of Information",                              "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.14", "title":"Information Transfer",                                  "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-002","RK-006"]},
    {"id":"A.5.15", "title":"Access Control",                                        "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.16", "title":"Identity Management",                                   "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.17", "title":"Authentication Information",                            "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-003"]},
    {"id":"A.5.18", "title":"Access Rights",                                         "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.19", "title":"Information Security in Supplier Relationships",         "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-007","RK-008"]},
    {"id":"A.5.20", "title":"Addressing Security Within Supplier Agreements",         "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-007"]},
    {"id":"A.5.21", "title":"Managing Security in the ICT Supply Chain",             "domain":"Organisational", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.5.22", "title":"Monitoring, Review and Change Mgmt of Supplier Services","domain":"Organisational","applicable":True,  "status":"Planned",        "linked_risks":["RK-007"]},
    {"id":"A.5.23", "title":"Information Security for Use of Cloud Services",         "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-007"]},
    {"id":"A.5.24", "title":"Information Security Incident Management Planning",      "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-003","RK-004"]},
    {"id":"A.5.25", "title":"Assessment and Decision on Information Security Events", "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-003","RK-004"]},
    {"id":"A.5.26", "title":"Response to Information Security Incidents",             "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-003","RK-004","RK-008"]},
    {"id":"A.5.27", "title":"Learning from Information Security Incidents",           "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["All"]},
    {"id":"A.5.28", "title":"Collection of Evidence",                                "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-006"]},
    {"id":"A.5.29", "title":"Information Security During Disruption",                 "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-008"]},
    {"id":"A.5.30", "title":"ICT Readiness for Business Continuity",                 "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["RK-008"]},
    {"id":"A.5.31", "title":"Legal, Statutory, Regulatory and Contractual Requirements","domain":"Organisational","applicable":True, "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.32", "title":"Intellectual Property Rights",                          "domain":"Organisational", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.5.33", "title":"Protection of Records",                                 "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-004"]},
    {"id":"A.5.34", "title":"Privacy and Protection of Personal Information",         "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.5.35", "title":"Independent Review of Information Security",             "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["All"]},
    {"id":"A.5.36", "title":"Compliance with Policies, Rules and Standards",          "domain":"Organisational", "applicable":True,  "status":"Planned",        "linked_risks":["All"]},
    {"id":"A.5.37", "title":"Documented Operating Procedures",                       "domain":"Organisational", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-005"]},
    # ── A.6 People Controls (8) ──
    {"id":"A.6.1",  "title":"Screening",                                              "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-006"]},
    {"id":"A.6.2",  "title":"Terms and Conditions of Employment",                     "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-006"]},
    {"id":"A.6.3",  "title":"Information Security Awareness, Education and Training",  "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-003","RK-006"]},
    {"id":"A.6.4",  "title":"Disciplinary Process",                                   "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-006"]},
    {"id":"A.6.5",  "title":"Responsibilities After Termination",                     "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-001","RK-006"]},
    {"id":"A.6.6",  "title":"Confidentiality or Non-Disclosure Agreements",            "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-001","RK-006"]},
    {"id":"A.6.7",  "title":"Remote Working",                                         "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-002","RK-003"]},
    {"id":"A.6.8",  "title":"Information Security Event Reporting",                    "domain":"People", "applicable":True, "status":"Implemented", "linked_risks":["RK-003","RK-004"]},
    # ── A.7 Physical Controls (14) ──
    {"id":"A.7.1",  "title":"Physical Security Perimeters",                            "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-002"]},
    {"id":"A.7.2",  "title":"Physical Entry Controls",                                "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-002"]},
    {"id":"A.7.3",  "title":"Securing Offices, Rooms and Facilities",                 "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-002"]},
    {"id":"A.7.4",  "title":"Physical Security Monitoring",                           "domain":"Physical", "applicable":True, "status":"Planned",     "linked_risks":["RK-002"]},
    {"id":"A.7.5",  "title":"Protecting Against Physical and Environmental Threats",   "domain":"Physical", "applicable":True, "status":"Planned",     "linked_risks":["RK-008"]},
    {"id":"A.7.6",  "title":"Working in Secure Areas",                                "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-001","RK-002"]},
    {"id":"A.7.7",  "title":"Clear Desk and Clear Screen",                            "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-001","RK-002"]},
    {"id":"A.7.8",  "title":"Equipment Siting and Protection",                        "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-002","RK-008"]},
    {"id":"A.7.9",  "title":"Security of Assets Off-Premises",                        "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-002"]},
    {"id":"A.7.10", "title":"Storage Media",                                          "domain":"Physical", "applicable":True, "status":"Planned",     "linked_risks":["RK-001","RK-002"]},
    {"id":"A.7.11", "title":"Supporting Utilities",                                   "domain":"Physical", "applicable":True, "status":"Planned",     "linked_risks":["RK-008"]},
    {"id":"A.7.12", "title":"Cabling Security",                                       "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-001"]},
    {"id":"A.7.13", "title":"Equipment Maintenance",                                  "domain":"Physical", "applicable":True, "status":"Implemented", "linked_risks":["RK-008"]},
    {"id":"A.7.14", "title":"Secure Disposal or Re-use of Equipment",                 "domain":"Physical", "applicable":True, "status":"Planned",     "linked_risks":["RK-001","RK-002"]},
    # ── A.8 Technological Controls (34) ──
    {"id":"A.8.1",  "title":"User Endpoint Devices",                                  "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-002","RK-003","RK-004"]},
    {"id":"A.8.2",  "title":"Privileged Access Rights",                               "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-006"]},
    {"id":"A.8.3",  "title":"Information Access Restriction",                         "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001"]},
    {"id":"A.8.4",  "title":"Access to Source Code",                                  "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.5",  "title":"Secure Authentication",                                 "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-002"]},
    {"id":"A.8.6",  "title":"Capacity Management",                                   "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-008"]},
    {"id":"A.8.7",  "title":"Protection Against Malware",                             "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-003","RK-004"]},
    {"id":"A.8.8",  "title":"Management of Technical Vulnerabilities",                "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-004","RK-005"]},
    {"id":"A.8.9",  "title":"Configuration Management",                              "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-005","RK-007"]},
    {"id":"A.8.10", "title":"Information Deletion",                                   "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-001"]},
    {"id":"A.8.11", "title":"Data Masking",                                           "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.12", "title":"Data Leakage Prevention",                                "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-006"]},
    {"id":"A.8.13", "title":"Information Backup",                                     "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-004","RK-008"]},
    {"id":"A.8.14", "title":"Redundancy of Information Processing Facilities",        "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-008"]},
    {"id":"A.8.15", "title":"Logging",                                                "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-004","RK-006"]},
    {"id":"A.8.16", "title":"Monitoring Activities",                                  "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-004","RK-006"]},
    {"id":"A.8.17", "title":"Clock Synchronisation",                                  "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-004"]},
    {"id":"A.8.18", "title":"Use of Privileged Utility Programs",                     "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-001","RK-006"]},
    {"id":"A.8.19", "title":"Installation of Software on Operational Systems",         "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-004"]},
    {"id":"A.8.20", "title":"Networks Security",                                      "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-005","RK-007"]},
    {"id":"A.8.21", "title":"Security of Network Services",                           "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-007"]},
    {"id":"A.8.22", "title":"Segregation of Networks",                                "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["RK-004","RK-005"]},
    {"id":"A.8.23", "title":"Web Filtering",                                          "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-003"]},
    {"id":"A.8.24", "title":"Use of Cryptography",                                    "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-001","RK-002"]},
    {"id":"A.8.25", "title":"Secure Development Lifecycle",                           "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.26", "title":"Application Security Requirements",                      "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.27", "title":"Secure System Architecture and Engineering Principles",   "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.28", "title":"Secure Coding",                                          "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.29", "title":"Security Testing in Development and Acceptance",          "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.30", "title":"Outsourced Development",                                 "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.31", "title":"Separation of Dev, Test and Production Environments",     "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.32", "title":"Change Management",                                      "domain":"Technological", "applicable":True,  "status":"Implemented",    "linked_risks":["RK-005","RK-008"]},
    {"id":"A.8.33", "title":"Test Information",                                       "domain":"Technological", "applicable":False, "status":"Not Applicable", "linked_risks":[]},
    {"id":"A.8.34", "title":"Protection of Information Systems During Audit Testing",  "domain":"Technological", "applicable":True,  "status":"Planned",        "linked_risks":["All"]},
]

def get_soa_summary():
    impl = sum(1 for c in ANNEX_A_CONTROLS if c["status"] == "Implemented")
    plan = sum(1 for c in ANNEX_A_CONTROLS if c["status"] == "Planned")
    na   = sum(1 for c in ANNEX_A_CONTROLS if c["status"] == "Not Applicable")
    return {"total": len(ANNEX_A_CONTROLS), "applicable": impl + plan, "implemented": impl, "planned": plan, "not_applicable": na}

def get_domain_stats():
    stats = {}
    for c in ANNEX_A_CONTROLS:
        d = c["domain"]
        if d not in stats:
            stats[d] = {"total": 0, "applicable": 0, "implemented": 0, "planned": 0, "not_applicable": 0}
        stats[d]["total"] += 1
        if c["status"] == "Implemented":
            stats[d]["implemented"] += 1
            stats[d]["applicable"] += 1
        elif c["status"] == "Planned":
            stats[d]["planned"] += 1
            stats[d]["applicable"] += 1
        else:
            stats[d]["not_applicable"] += 1
    return stats
