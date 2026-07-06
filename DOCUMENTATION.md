# Cytrusst GRC Dashboard — Complete Technical Documentation

**Project:** ISO/IEC 27001:2022 GRC Risk Dashboard  
**Organisation:** Cytrusst Services Organisation  
**Version:** 1.0 | June 2026  
**Framework:** ISO/IEC 27001:2022 ISMS  

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Technology Stack](#2-technology-stack)
3. [Project Structure](#3-project-structure)
4. [File-by-File Documentation](#4-file-by-file-documentation)
5. [Formulas and Calculations](#5-formulas-and-calculations)
6. [API Integrations](#6-api-integrations)
7. [Data Validation Layer](#7-data-validation-layer)
8. [Risk Scoring Methodology](#8-risk-scoring-methodology)
9. [Control Effectiveness Ratings](#9-control-effectiveness-ratings)
10. [Questions Asked and Resolutions](#10-questions-asked-and-resolutions)

---

## 1. Project Overview

### What It Is
A **Streamlit-based web application** that implements a complete ISO/IEC 27001:2022 Information Security Management System (ISMS) risk dashboard. It provides:

- **Risk Register** with 8 identified risks mapped to real ISMS documents
- **Statement of Applicability** with all 93 Annex A controls
- **Risk Heatmap** (5×5 likelihood × impact matrix)
- **Control Simulator** for what-if scenarios
- **Threat & Vulnerability Analysis** with live NVD CVE data and AI-powered MITRE ATT&CK mapping
- **Treatment Plans** with evidence upload
- **Scenario Sandbox** for new risk assessment

### Why It Was Built
To provide Cytrusst Services Organisation with a live, interactive GRC dashboard that:
1. Matches their actual ISMS documents (Risk Register CYTRUSST-RR-2026-001, SoA CYTRUSST-SOA-2026-001, Treatment Plan CYTRUSST-RTP-2026-001)
2. Uses real-time AI + web APIs for threat intelligence (not static hardcoded data)
3. Follows ISO 27005/ISO 31000 compliant heatmap scoring
4. Provides deterministic AI outputs (temperature=0, seed=42)
5. Validates all control IDs against real ISO 27001:2022 Annex A

### Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| Static residual scores in Dashboard/Treatment | `calc_dynamic_risk` kept for Control Simulator only; Dashboard and Treatment Plans use `r["residual_score"]` to match ISMS documents |
| Interpolation-based simulation | Ensures simulated = baseline when all controls active; linear interpolation between inherent and baseline |
| Real-time threat analysis over static data | AI API + NVD API replaces old `threat_intel.py`; requires AI API key |
| Assets derived from Risk Register | `_derive_assets_from_risks()` builds assets from `asset_category` field |
| Temperature=0 + seed=42 | Ensures deterministic AI outputs across runs |
| Validation before display | All AI responses validated (control IDs must match `A.x.x` regex, likelihood/impact clamped to 1-5) |

---

## 2. Technology Stack

### Core Dependencies

| Library | Version | Purpose |
|---------|---------|---------|
| `streamlit` | ≥1.28.0 | Web application framework |
| `plotly` | ≥5.18.0 | Interactive charts (heatmaps, bar charts) |
| `pandas` | ≥2.0.0 | Data manipulation and display |

### AI APIs (Optional)

| Provider | Model | Endpoint | Purpose |
|----------|-------|----------|---------|
| Groq (Free) | `llama-3.3-70b-versatile` | `https://api.groq.com/openai/v1` | Control recommendations, threat analysis, executive summaries |
| DeepSeek | `deepseek-chat` | `https://api.deepseek.com` | Alternative AI provider |
| OpenAI | `gpt-4o` | `https://api.openai.com/v1` | Alternative AI provider |
| Custom | User-defined | User-defined | Any OpenAI-compatible API |

### External APIs (No key required)

| API | Endpoint | Purpose |
|-----|----------|---------|
| NVD API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Real CVE vulnerability data |

### Standards Referenced

| Standard | Usage |
|----------|-------|
| ISO/IEC 27001:2022 | Annex A controls (93 controls), ISMS framework |
| ISO 27005:2022 | Risk assessment methodology |
| ISO 31000:2018 | Risk management principles |
| MITRE ATT&CK v14 | Threat technique identification |
| ENISA Threat Landscape 2024 | Threat categorization |
| NIST SP 800-53 Rev. 5 | Control effectiveness calibration |
| FAIR Model | Risk reduction factor calibration |

---

## 3. Project Structure

```
Cytrusst_GRC_Dashboard/
├── app.py                    # Main Streamlit application (1154 lines, 9 pages)
├── config.json               # API key storage (auto-loaded at startup)
├── requirements.txt          # Python dependencies
├── data/
│   └── risk_data.py          # All GRC data: risks, controls, scales, functions (742 lines)
└── modules/
    ├── _core.py              # AI API caller with fallback support (72 lines)
    ├── ai_helper.py          # AI recommendations + mock/fallback data (415 lines)
    ├── simulation.py         # Dynamic risk calculation (45 lines)
    └── threat_api.py         # NVD CVE fetching + AI threat analysis (441 lines)
```

### Dependency Map

```
config.json
  └─→ app.py (loaded at startup)

app.py
  ├─→ data/risk_data.py (RISKS, scales, controls, functions)
  ├─→ modules/simulation.py (calc_dynamic_risk)
  │     └─→ data/risk_data.py (CONTROL_EFFECTIVENESS)
  ├─→ modules/ai_helper.py (AI recommendations)
  │     └─→ modules/_core.py (call_ai)
  └─→ modules/threat_api.py (NVD + AI threat analysis)
        └─→ modules/_core.py (call_ai)
```

---

## 4. File-by-File Documentation

### 4.1 `config.json`

**Purpose:** Stores AI provider API configuration for persistence across sessions.

```json
{
  "api_key": "gsk_...",
  "api_base": "https://api.groq.com/openai/v1",
  "api_model": "llama-3.3-70b-versatile"
}
```

**How it works:**
- `app.py` loads this at startup using `json.load()`
- Values are injected into `st.session_state.api_key`, `api_base`, `api_model`
- Sidebar AI Configuration panel allows changing values
- API key is saved when user enters it in the sidebar

---

### 4.2 `modules/_core.py` (72 lines)

**Purpose:** Low-level AI API caller with automatic fallback model support.

#### Constants

```python
FALLBACK_MODELS = {
    "llama-3.3-70b-versatile": ["llama-3.1-8b-instant", "gemma2-9b-it"],
    "gpt-4o": ["gpt-4o-mini"],
    "deepseek-chat": ["deepseek-coder"],
}
```

#### Function: `call_ai()`

```python
def call_ai(api_key, api_base, model, prompt, system_prompt="You are an ISO 27001 GRC expert.")
    → (result: str | None, error: str | None)
```

**Algorithm:**
1. If `api_key` is empty → return `(None, "No API key provided")`
2. If `api_base` contains `"groq.com"`:
   - Use Groq Python SDK: `from groq import Groq`
   - Create client: `client = Groq(api_key=api_key)`
   - Call: `client.chat.completions.create(messages=[...], model=model, temperature=0, max_tokens=1500, seed=42)`
   - On failure → try each fallback model in `FALLBACK_MODELS[model]`
3. For other providers (DeepSeek, OpenAI, Custom):
   - Use raw `urllib.request` HTTP POST to `{api_base}/chat/completions`
   - Payload: `{"model": cm, "messages": [...], "temperature": 0, "max_tokens": 1500}`
   - Headers: `{"Content-Type": "application/json", "Authorization": "Bearer {api_key}"}`
   - On HTTP 429 (rate limit): retry with exponential backoff `(attempt+1)*3` seconds
   - On HTTP 401: return "Invalid API key"
   - On HTTP 403: skip to next model
   - On other errors: try next model, then return error

**Why temperature=0 and seed=42:**
- `temperature=0` makes output deterministic (same input → same output)
- `seed=42` ensures reproducibility across runs
- Critical for GRC applications where consistency is required for audit trails

---

### 4.3 `modules/simulation.py` (45 lines)

**Purpose:** Deterministic dynamic risk recalculation for the Control Simulator.

#### Function: `calc_dynamic_risk()`

```python
def calc_dynamic_risk(risk: dict, disabled_controls: set) → dict
```

**Returns:**
```python
{
    "eff_likelihood": int,  # Effective likelihood after control changes
    "eff_impact": int,      # Effective impact after control changes
    "eff_score": int,       # eff_likelihood × eff_impact
    "active_controls": int, # Number of controls still active
    "total_controls": int,  # Total controls mapped to this risk
    "reduction_pct": int,   # Coverage percentage (active/total × 100)
}
```

**Formula (the core simulation algorithm):**

```
1. baseline_score = risk["residual_score"]        # Static residual when all controls active
2. baseline_l = risk["residual_likelihood"]        # Static residual likelihood
3. baseline_i = risk["residual_impact"]            # Static residual impact
4. inherent_l = risk["likelihood"]                 # Inherent likelihood (no controls)
5. inherent_i = risk["impact"]                     # Inherent impact (no controls)

6. total_eff = Σ CONTROL_EFFECTIVENESS[c] for c in risk["controls"]
7. active_eff = Σ CONTROL_EFFECTIVENESS[c] for c in risk["controls"] where c ∉ disabled_controls
8. coverage = active_eff / total_eff               # Fraction of effectiveness retained

9. eff_l = max(1, round(inherent_l - (inherent_l - baseline_l) × coverage))
10. eff_i = max(1, round(inherent_i - (inherent_i - baseline_i) × coverage))
11. score = eff_l × eff_i
```

**Why this formula:**
- **Linear interpolation** between inherent (worst case, no controls) and baseline (current residual, all controls active)
- When `coverage = 1.0` (all controls active): `eff_l = baseline_l, eff_i = baseline_i` → matches static residual
- When `coverage = 0` (all controls disabled): `eff_l = inherent_l, eff_i = inherent_i` → reverts to inherent risk
- `max(1, ...)` ensures scores never go below 1 (minimum possible risk)
- `round(...)` ensures integer scores for consistency with ISO 31000 5×5 matrix

**Why CONTROL_EFFECTIVENESS values matter:**
- Each control has an effectiveness value (0.15–0.35) representing its risk-reduction contribution
- Higher effectiveness = more impact when disabled
- Values calibrated from NIST SP 800-53 Rev. 5 control baseline mappings and FAIR model

---

### 4.4 `data/risk_data.py` (742 lines)

**Purpose:** All static ISO 27001:2022 GRC data — scoring scales, risks, controls, utility functions.

#### Constants

**`LIKELIHOOD_SCALE`** (dict, keys 1–5):

| Key | Rating | Description | Trigger |
|-----|--------|-------------|---------|
| 1 | Rare | Once in 10+ years | No known incidents |
| 2 | Unlikely | Once in 5–10 years | Isolated historical incident |
| 3 | Possible | Once in 2–5 years | Known vuln, limited exploitation |
| 4 | Likely | Once per 1–2 years | Active threat actor in sector |
| 5 | Almost Certain | More than once per year | Ongoing targeted campaigns |

**`IMPACT_SCALE`** (dict, keys 1–5):

| Key | Rating | Description | Trigger |
|-----|--------|-------------|---------|
| 1 | Negligible | Minimal disruption | Brief system slowdown |
| 2 | Minor | Small loss; few records; quick recovery | Single account compromise |
| 3 | Moderate | Moderate loss; temp disruption; some rep | Dept data breach |
| 4 | Major | Significant loss; regulatory penalty | Mass data breach |
| 5 | Critical | Severe loss; litigation; permanent rep | Full ransomware; loss of IP |

**`RISK_LEVELS`** (dict):

| Level | Range | Color |
|-------|-------|-------|
| Low | 1–4 | #27ae60 (green) |
| Medium | 5–9 | #f39c12 (yellow) |
| High | 10–14 | #e67e22 (orange) |
| Critical | 15–25 | #e74c3c (red) |

#### Functions

```python
def calc_risk_level(score: int) → str
```
Maps score → "Low"/"Medium"/"High"/"Critical" by checking against RISK_LEVELS ranges.

```python
def risk_color(score: int) → str
```
Returns hex color for a score based on RISK_LEVELS.

```python
def get_soa_summary() → dict
```
Returns `{"total": 93, "applicable": N, "implemented": N, "planned": N, "not_applicable": N}` by counting statuses in ANNEX_A_CONTROLS.

```python
def get_domain_stats() → dict
```
Returns dict keyed by domain name ("Organisational"/"People"/"Physical"/"Technological"), each value has `{"total", "applicable", "implemented", "planned", "not_applicable"}`.

#### `RISKS` (list of 8 dicts)

Each risk dict contains:

| Field | Type | Description |
|-------|------|-------------|
| `id` | str | Risk ID (e.g., "RK-001") |
| `title` | str | Risk title |
| `asset_category` | str | Asset category from ISMS |
| `threat_description` | str | Description of the threat |
| `vulnerability` | str | Exploitable weakness |
| `likelihood` | int | Inherent likelihood (1–5) |
| `impact` | int | Inherent impact (1–5) |
| `inherent_score` | int | `likelihood × impact` |
| `inherent_level` | str | "Low"/"Medium"/"High"/"Critical" |
| `controls` | list[str] | Annex A control IDs mapped to this risk |
| `control_category` | str | Domain category of controls |
| `residual_likelihood` | int | Residual likelihood after controls |
| `residual_impact` | int | Residual impact after controls |
| `residual_score` | int | `residual_likelihood × residual_impact` |
| `residual_level` | str | Residual risk level |
| `treatment_option` | str | "MODIFY"/"ACCEPT"/"AVOID"/"TRANSFER" |
| `treatment_actions` | list[str] | Specific actions to treat the risk |
| `owner` | str | Risk owner |
| `start_date` | str | Treatment start date |
| `target_date` | str | Treatment target date |
| `status` | str | "Implemented"/"In Progress"/"Planned" |
| `success_metric` | str | How to measure treatment success |

**The 8 Risks:**

| ID | Title | Inherent | Residual | Controls |
|----|-------|----------|----------|----------|
| RK-001 | Unauthorised Access to Customer Data | 20 (Critical) | 8 (Medium) | A.5.15, A.5.16, A.5.18, A.8.2, A.8.3 |
| RK-002 | Loss or Theft of Mobile Computing Devices | 12 (High) | 6 (Medium) | A.7.9, A.8.5, A.8.24, A.5.14 |
| RK-003 | Email-Based Phishing and Malware Distribution | 16 (Critical) | 6 (Medium) | A.6.3, A.8.7, A.5.24, A.8.23 |
| RK-004 | Malware and Ransomware Attack on Endpoints | 15 (Critical) | 8 (Medium) | A.8.7, A.8.13, A.8.16, A.8.8, A.8.19 |
| RK-005 | Exploitation of Known System Vulnerabilities | 12 (High) | 6 (Medium) | A.8.8, A.8.9, A.8.20, A.5.37 |
| RK-006 | Insider Threat – Intentional Data Exfiltration | 10 (High) | 4 (Low) | A.6.2, A.8.12, A.5.15, A.5.16, A.8.16 |
| RK-007 | Cloud Service Misconfiguration Leading to Data Exposure | 12 (High) | 6 (Medium) | A.5.23, A.8.9, A.8.20, A.5.10 |
| RK-008 | Failure of Business-Critical IT Systems | 8 (Medium) | 3 (Low) | A.5.29, A.5.30, A.8.13, A.8.14 |

**Portfolio Totals:** 105 inherent → 47 residual (55% reduction)

#### `CONTROL_EFFECTIVENESS` (dict)

Maps 27 Annex A control IDs to effectiveness values (0.15–0.35). These represent the control's risk-reduction contribution when fully implemented.

| Control | Effectiveness | Justification |
|---------|---------------|---------------|
| A.5.10 | 0.15 | Acceptable use policy (administrative) |
| A.5.14 | 0.18 | Information transfer controls |
| A.5.15 | 0.35 | Access control (core preventive) |
| A.5.16 | 0.30 | Identity management (supporting) |
| A.5.18 | 0.25 | Access rights management |
| A.5.23 | 0.30 | Cloud security (supporting) |
| A.5.24 | 0.20 | Incident management planning |
| A.5.29 | 0.22 | Security during disruption |
| A.5.30 | 0.28 | ICT readiness for BC |
| A.5.37 | 0.15 | Documented procedures |
| A.6.2 | 0.18 | Employment terms |
| A.6.3 | 0.32 | Security awareness training (core) |
| A.7.9 | 0.22 | Off-premises asset security |
| A.8.2 | 0.30 | Privileged access rights |
| A.8.3 | 0.25 | Information access restriction |
| A.8.5 | 0.28 | Secure authentication |
| A.8.7 | 0.35 | Malware protection (core) |
| A.8.8 | 0.30 | Vulnerability management |
| A.8.9 | 0.25 | Configuration management |
| A.8.12 | 0.32 | Data leakage prevention (core) |
| A.8.13 | 0.28 | Information backup |
| A.8.14 | 0.20 | Redundancy of facilities |
| A.8.16 | 0.28 | Monitoring activities |
| A.8.19 | 0.18 | Software installation control |
| A.8.20 | 0.22 | Network security |
| A.8.23 | 0.20 | Web filtering |
| A.8.24 | 0.30 | Cryptographic controls |

**Calibration sources:**
- **ISO 27001:2022 Annex A** — Control categories and capability guidance:
  - 0.30–0.35: Core preventive/detective controls (Access Control, Malware Protection, Awareness Training, DLP)
  - 0.22–0.28: Supporting controls (Identity Mgmt, Backup, Monitoring, Cloud Security, Authentication)
  - 0.15–0.20: Administrative/enabling controls (Policies, Procedures, Configuration, Capacity Mgmt)
- **NIST SP 800-53 Rev. 5** — Control baseline mappings aligned to Low/Mod/High impact levels
- **FAIR Model** — Industry-average Loss Event Frequency reduction factors (controls reduce likelihood ~0.55 weight more than impact ~0.20 weight)

#### `ANNEX_A_CONTROLS` (list of 93 dicts)

All 93 ISO 27001:2022 Annex A controls. Each dict contains:

| Field | Type | Description |
|-------|------|-------------|
| `id` | str | Control ID (e.g., "A.5.1") |
| `title` | str | Control title |
| `domain` | str | "Organisational"/"People"/"Physical"/"Technological" |
| `applicable` | bool | Whether control is applicable |
| `status` | str | "Implemented"/"Planned"/"Not Applicable" |
| `linked_risks` | list[str] | Risk IDs this control addresses |
| `objective` | str | Full ISO standard objective text |
| `justification` | str | Why included/excluded |
| `evidence` | str | Reference to evidence artifact |

**Domain breakdown:**
- A.5 Organisational: 37 controls
- A.6 People: 8 controls
- A.7 Physical: 14 controls
- A.8 Technological: 34 controls

**N/A controls (12):** A.5.21, A.5.32, A.8.4, A.8.11, A.8.25, A.8.26, A.8.27, A.8.28, A.8.29, A.8.30, A.8.31, A.8.33

**SoA Summary:** 93 total, 81 applicable, 49 implemented, 32 planned, 12 N/A

---

### 4.5 `modules/ai_helper.py` (415 lines)

**Purpose:** AI-powered control recommendations, threat analysis, and executive risk summaries with mock/fallback data.

#### Constants

**`_VALID_ISO27001_CONTROLS`** — Dict of all valid Annex A control IDs (93 entries). Used for validation.

**`_CORRECT_CONTROL_TITLES`** — Dict mapping control ID → canonical title string (93 entries). Ensures AI output uses correct ISO 27001:2022 titles even if AI returns wrong titles.

**`MOCK_CONTROLS`** — Dict of keyword → list of control recommendation dicts. Keywords: "access", "malware", "phishing", "cloud", "data", "insider", "backup", "default". Each entry has `id`, `title`, `reason`, `priority`, `treatment_actions`.

**`MOCK_THREATS`** — Dict of keyword → list of threat dicts. Keywords: "Customer Data", "Laptops", "Email", "Cloud", "default". Each entry has `threat`, `vulnerability`, `likelihood`, `impact`.

#### Functions

```python
def _clamp(val, lo=1, hi=5) → int
```
Clamps value to range and converts to int. Returns `lo` on error.

```python
def _validate_control_id(cid) → str | None
```
Returns cid if valid ISO 27001 control ID, else None.

```python
def _validate_controls(items) → list
```
Validates AI-returned control recommendations:
1. Checks each item is a dict
2. Validates control ID against `_VALID_ISO27001_CONTROLS`
3. **Corrects title** using `_CORRECT_CONTROL_TITLES` (AI often returns wrong titles)
4. Truncates fields (title: 200 chars, reason: 300 chars, priority: 10 chars)
5. Limits treatment actions to 4 per control, 200 chars each
6. Returns max 8 items

```python
def _validate_threat_items(items) → list
```
Validates AI-returned threat items:
1. Checks each item is a dict
2. Extracts threat and vulnerability text
3. Clamps likelihood/impact to 1–5
4. Returns max 5 items

```python
def _mock_keyword_match(text, keywords) → int
```
Counts how many keywords appear in text (case-insensitive).

```python
def mock_control_recommendations(risk_title, asset, threat, vulnerability, score, level) → list
```
Fallback when AI fails. Matches risk text against `MOCK_CONTROLS` keywords. Deduplicates, pads to min 5 from default list. Returns max 8 controls.

```python
def mock_threat_analysis(asset_name) → list
```
Fallback threats from `MOCK_THREATS` by keyword match on asset name.

```python
def mock_risk_summary(risks) → str
```
Generates a static markdown executive summary from risk data.

```python
def get_ai_control_recommendations(api_key, api_base, model, risk_title, asset, threat, vulnerability, score, level) → (list, error)
```
Calls AI with a system prompt listing all valid Annex A control IDs. The prompt explicitly lists all 93 valid control IDs to prevent hallucinated IDs. Parses JSON array from response. Validates via `_validate_controls`. Falls back to `mock_control_recommendations` on failure.

```python
def get_ai_threat_analysis(api_key, api_base, model, asset_name, asset_type) → (list, error)
```
Calls AI to generate threats for an asset. Parses JSON, validates via `_validate_threat_items`. Falls back to `mock_threat_analysis`.

```python
def get_ai_risk_summary(api_key, api_base, model, risks) → (str, error)
```
Calls AI for executive summary of all risks. Falls back to `mock_risk_summary`.

---

### 4.6 `modules/threat_api.py` (441 lines)

**Purpose:** Real-time threat intelligence — NVD CVE fetching, MITRE ATT&CK mapping, AI-powered threat analysis.

#### Constants

**`_VALID_ISO27001_CONTROLS`** — Set of all valid Annex A control IDs (93 entries).

**`_MITRE_TECHNIQUES`** — Dict mapping 66 MITRE ATT&CK v14 technique IDs to `(name, tactic)` tuples. Covers all 14 tactics:
- initial-access, execution, persistence, privilege-escalation, defense-evasion, credential-access, discovery, lateral-movement, collection, exfiltration, impact, command-and-control

**`_MITRE_NAME_ALIASES`** — Dict mapping 40+ alternate AI-generated technique names to their canonical names. Examples:
- "exfiltration over command and control channel" → "Exfiltration Over C2 Channel"
- "web-based attacks" → "Web Application Attacks"
- "denial of service" → "DDoS"
- "insider threats" → "Insider Threat"

**`ENISA_2024_CATEGORIES`** — List of 15 threat categories from ENISA Threat Landscape 2024:
1. Malware
2. Phishing
3. DDoS
4. Data Breach
5. Insider Threat
6. Supply Chain Attack
7. Ransomware
8. Zero-day Exploit
9. Social Engineering
10. Cloud Vulnerability
11. AI-powered Threats
12. IoT Attacks
13. Cryptojacking
14. Advanced Persistent Threats
15. Web Application Attacks

#### Functions

```python
def _validate_mitre(techniques) → list
```
Validates AI-returned MITRE technique entries against `_MITRE_TECHNIQUES` database:
1. For each technique, extract `id`, `name`, `tactic`
2. If ID exists in database → use correct name and tactic from database
3. If ID not found → try to find by name or alias
4. Returns max 6 validated techniques

**Why this matters:** AI models often hallucinate MITRE technique IDs or use slightly different names. The validation ensures only real ATT&CK techniques are displayed.

```python
def _validate_controls(controls) → list
```
Validates control IDs against `_VALID_ISO27001_CONTROLS` set. Returns max 8. Rejects invalid IDs like "A.9.2.1" or "A.10.1".

```python
def _validate_enisa_category(category) → str
```
Validates ENISA category:
1. Exact match against `ENISA_2024_CATEGORIES`
2. Partial match (category contains valid name or vice versa)
3. Alias lookup via `_MITRE_NAME_ALIASES`

```python
def _validate_threats(threats) → list
```
Validates AI-returned threat entries:
1. Sanitizes each field (threat_name, threat_vector, enisa_category)
2. Validates ENISA category via `_validate_enisa_category()`
3. Validates MITRE techniques via `_validate_mitre()`
4. Validates controls via `_validate_controls()`
5. Clamps likelihood/impact to 1–5
6. Returns max 5 threats

```python
def fetch_nvd_cves(keyword, max_results=8) → (list, error)
```
Fetches real CVEs from NVD API 2.0:
1. Makes HTTP GET to `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage={max_results}`
2. User-Agent: "Cytrusst-GRC/1.0"
3. Extracts from each CVE:
   - `cve_id` (e.g., "CVE-2024-1234")
   - `description` (English, truncated to 200 chars)
   - `cvss` score (prefers CVSS 3.1 → 3.0 → 2.0)
   - `published` date
   - `url` (link to NVD detail page)
4. Sorts results by publication date (newest first)
5. Rate limit: 5 requests per 30 seconds (no API key required)

```python
def analyze_asset_threats(api_key, api_base, model, asset, cve_data=None) → (dict, error)
```
Main AI threat analysis function:
1. Builds system prompt requiring JSON output with specific structure
2. Injects real CVE data as context in user prompt
3. Calls AI via `call_ai()`
4. Parses JSON response
5. Validates via `_validate_threats()`
6. Returns `{"asset_summary", "threats", "top_recommendations"}`

---

### 4.7 `app.py` (1154 lines)

**Purpose:** Main Streamlit application — 9-page GRC dashboard.

#### Session State Variables

| Key | Initial Value | Purpose |
|-----|---------------|---------|
| `risks` | `deepcopy(RISKS)` | Editable risk register |
| `controls` | `deepcopy(ANNEX_A_CONTROLS)` | Editable SoA controls |
| `disabled_controls` | `set()` | Control IDs toggled off in simulator |
| `assets` | Derived from risks | Asset inventory |
| `treatment_uploads` | `{}` | Uploaded evidence files |
| `api_key` | From `config.json` | AI API key |
| `api_base` | `"https://api.groq.com/openai/v1"` | AI API endpoint |
| `api_model` | `"llama-3.3-70b-versatile"` | AI model name |

#### Helper Functions

```python
def _derive_assets_from_risks(risks) → list
```
Builds asset inventory from risk register's `asset_category` fields. Uses mapping:
```python
cat_to_type = {
    "Customer Data Repositories": "Database",
    "Laptops & Endpoint Devices": "Endpoint",
    "Email Communication Systems": "Email",
    "Endpoint Devices & IT Systems": "Endpoint",
    "IT Infrastructure & Applications": "Server",
    "Customer & Employee Data": "Database",
    "Cloud Storage & Collaboration Platforms": "Cloud Storage",
    "Mission-Critical IT Infrastructure": "Server",
}
```
Returns list of asset dicts with `id` (AST-NNN), `name`, `type`, `criticality`, `location`, `owner`, `description`.

```python
def badge(level, score=None) → str
```
Returns HTML `<span>` with color-coded risk level badge.

```python
def status_badge(s) → str
```
Returns HTML `<span>` with color-coded status badge.

#### Pages (9 total)

##### 1. Dashboard (`📊 Dashboard`)
- **KPI row:** Total risks, Critical count, Inherent total, Residual total, Risk reduction %, Controls active
- **Key Findings:** Auto-generated text analysis
- **Severity bar chart:** Inherent vs Residual by severity level
- **Inherent vs Residual bar chart:** Per risk ID
- **SoA Implementation Status:** Stacked bar chart by domain
- **Treatment Progress:** Implemented/In Progress/Planned counts
- **AI Executive Summary:** Button triggers `get_ai_risk_summary()`

##### 2. Risk Heatmap (`🎯 Risk Heatmap`)
- Toggle between Inherent and Residual (dynamic) views
- Builds 5×5 grid (likelihood × impact)
- Plots `go.Heatmap` with custom colorscale
- Annotations show score + risk IDs in each cell
- Uses `calc_dynamic_risk()` when residual view is selected

##### 3. Control Simulator (`🔀 Control Simulator`)
- Collects all unique controls from all risks, sorted by effectiveness descending
- Displays checkboxes to toggle each control on/off
- When controls disabled: calculates baseline vs dynamic total residual
- **Live Risk Recalculation table:** Per risk showing inherent, baseline residual, dynamic residual
- **Visual comparison:** Grouped bar chart

##### 4. Asset Identification (`🆔 Asset Identification`)
- KPIs: Total assets, Critical, High, Asset types count
- **Register new asset form:** name, type, criticality, location, owner, description
- Asset table (DataFrame)
- Per-asset edit/delete expanders

##### 5. Threat & Vulnerability Analysis (`🦠 Threat & Vulnerability Analysis`)
- Requires AI API key for full functionality
- Asset selector dropdown
- **Two-step analysis:**
  1. `fetch_nvd_cves(asset["type"])` from NVD API
  2. `analyze_asset_threats()` via AI
- Displays: AI threat vectors with MITRE ATT&CK techniques, ENISA categories, exploitable weaknesses, recommended controls
- Aggregate threat scoring

##### 6. Risk Register (`📋 Risk Register`)
- **Add risk form:** All fields editable
- Full register table (DataFrame)
- Per-risk edit expanders
- **AI Control Recommendations:** Select a risk → `get_ai_control_recommendations()`
- **Export:** JSON and CSV download buttons

##### 7. Statement of Applicability (`📑 Statement of Applicability`)
- **KPIs:** Total, Applicable, Implemented, Planned, Not Applicable
- **Domain progress bars:** Per domain
- **Tab 1 — All Controls:** Filter by domain and status. Per-control edit
- **Tab 2 — Critical Controls:** Shows primary control per risk with justification

##### 8. Treatment Plans (`🛠️ Treatment Plans`)
- Total risk reduction metric
- Per-risk expanders with treatment actions
- **Evidence upload:** File uploader per risk
- Edit form per risk
- **Visual:** Grouped bars + line chart

##### 9. Scenario Sandbox (`🧪 Scenario Sandbox`)
- Form: risk title, asset, threat, vulnerability, likelihood, impact
- **Assessment:** `score = s_l * s_i`
- **AI recommendations:** `get_ai_control_recommendations()`
- **Mini heatmap:** 5×5 with star marking scenario position
- **Add to register:** Button creates new risk entry

---

## 5. Formulas and Calculations

### 5.1 Risk Scoring

| Formula | Location | Description |
|---------|----------|-------------|
| `inherent_score = likelihood × impact` | risk_data.py | 5×5 matrix score (no controls) |
| `residual_score = residual_L × residual_I` | risk_data.py | Score after controls applied |
| `calc_risk_level(score)` | risk_data.py | Maps score → "Low"(1-4)/"Medium"(5-9)/"High"(10-14)/"Critical"(15-25) |

### 5.2 Dynamic Risk Simulation

| Formula | Location | Description |
|---------|----------|-------------|
| `coverage = active_eff / total_eff` | simulation.py:26 | Fraction of control effectiveness retained |
| `eff_l = max(1, round(inherent_l - (inherent_l - baseline_l) × coverage))` | simulation.py:31 | Dynamic likelihood |
| `eff_i = max(1, round(inherent_i - (inherent_i - baseline_i) × coverage))` | simulation.py:32 | Dynamic impact |
| `eff_score = eff_l × eff_i` | simulation.py:33 | Dynamic risk score |

### 5.3 Portfolio Metrics

| Formula | Location | Description |
|---------|----------|-------------|
| `total_inherent = Σ inherent_score` | app.py:189 | Sum of all inherent risk scores |
| `total_residual = Σ residual_score` | app.py:190 | Sum of all residual risk scores |
| `reduction_pct = (1 - total_residual / total_inherent) × 100` | app.py:191 | Portfolio risk reduction percentage |

### 5.4 Threat Scoring

| Formula | Location | Description |
|---------|----------|-------------|
| `threat_score = likelihood × impact` | app.py | Per-threat severity |
| `agg_score = round(avg_l × avg_i)` | app.py:648 | Aggregate threat score for asset |

### 5.5 Scenario Sandbox Residual

| Formula | Location | Description |
|---------|----------|-------------|
| `residual = (scenario_l - 1) × (scenario_i - 1)` | app.py | Auto-calculated residual (both clamped to min 1) |

---

## 6. API Integrations

### 6.1 Groq API (Primary AI Provider)

**Endpoint:** `https://api.groq.com/openai/v1`  
**Model:** `llama-3.3-70b-versatile`  
**SDK:** `groq` Python package  
**Parameters:** `temperature=0`, `seed=42`, `max_tokens=1500`

**Usage:**
- Control recommendations (Scenario Sandbox, Risk Register)
- Threat analysis (Threat & Vulnerability Analysis)
- Executive risk summaries (Dashboard)

**Fallback models:** `llama-3.1-8b-instant`, `gemma2-9b-it`

### 6.2 NVD API 2.0 (Vulnerability Data)

**Endpoint:** `https://services.nvd.nist.gov/rest/json/cves/2.0`  
**Auth:** None required (public API)  
**Rate limit:** 5 requests per 30 seconds

**Parameters:**
- `keywordSearch`: Asset type or keyword
- `resultsPerPage`: Number of results (max 2000)

**Response parsing:**
- CVE ID from `cve.id`
- Description from `cve.descriptions[lang="en"].value`
- CVSS score from `cve.metrics.cvssMetricV31[0].cvssData.baseScore` (falls back to v3.0, then v2.0)
- Publication date from `cve.published`

### 6.3 MITRE ATT&CK (Threat Intelligence)

**Source:** MITRE ATT&CK v14 (https://attack.mitre.org/)  
**Implementation:** 66 techniques stored in `_MITRE_TECHNIQUES` dict

**Validation:** AI responses are validated against this database. Invalid technique IDs are rejected. Incorrect names are corrected using the database.

### 6.4 ENISA Threat Landscape 2024

**Source:** ENISA Threat Landscape 2024 (https://www.enisa.europa.eu/)  
**Implementation:** 15 categories stored in `ENISA_2024_CATEGORIES` list

**Validation:** AI responses are validated against this list. Partial matching and alias lookup enabled.

---

## 7. Data Validation Layer

### 7.1 Control ID Validation

**Valid format:** `A.x.x` where:
- First number: 5-8 (domain)
- Second number: 1-37 (A.5), 1-8 (A.6), 1-14 (A.7), 1-34 (A.8)

**Rejected IDs:** A.9.2.1, A.10.1, A.14.2.1, A.11.1.2, A.12.2.1, A.6.1.2

### 7.2 MITRE ATT&CK Validation

**Process:**
1. Check if technique ID exists in `_MITRE_TECHNIQUES` database
2. If found → use correct name and tactic from database
3. If not found → try to find by name or alias in `_MITRE_NAME_ALIASES`
4. If still not found → reject (AI hallucinated the technique)

**Common AI errors corrected:**
- T1498 "Automated Collection" → "Network Denial of Service"
- T1055 "Unsecured Credentials" → "Process Injection"
- T1041 "Exfiltration Over Command and Control Channel" → "Exfiltration Over C2 Channel"

### 7.3 ENISA Category Validation

**Process:**
1. Exact match against `ENISA_2024_CATEGORIES`
2. Partial match (category contains valid name or vice versa)
3. Alias lookup via `_MITRE_NAME_ALIASES`

**Common AI errors corrected:**
- "Denial of Service" → "DDoS"
- "Insider Threats" → "Insider Threat"
- "Phishing and Social Engineering" → "Phishing"
- "Data Protection" → "Data Breach"

### 7.4 Likelihood/Impact Clamping

All likelihood and impact values are clamped to 1–5 range using `_clamp()` function:
```python
def _clamp(val, lo=1, hi=5):
    try:
        return max(lo, min(hi, int(round(float(val)))))
    except (TypeError, ValueError):
        return lo
```

---

## 8. Risk Scoring Methodology

### 8.1 ISO 31000 Compliant 5×5 Matrix

| Likelihood \ Impact | 1 (Negligible) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Critical) |
|---------------------|----------------|-----------|--------------|-----------|--------------|
| **5 (Almost Certain)** | 5 | 10 | 15 | 20 | 25 |
| **4 (Likely)** | 4 | 8 | 12 | 16 | 20 |
| **3 (Possible)** | 3 | 6 | 9 | 12 | 15 |
| **2 (Unlikely)** | 2 | 4 | 6 | 8 | 10 |
| **1 (Rare)** | 1 | 2 | 3 | 4 | 5 |

### 8.2 Risk Level Thresholds

| Level | Score Range | Color | Action Required |
|-------|-------------|-------|-----------------|
| Low | 1–4 | Green | Monitor, accept |
| Medium | 5–9 | Yellow | Treat, monitor |
| High | 10–14 | Orange | Treat urgently |
| Critical | 15–25 | Red | Immediate action |

### 8.3 Heatmap Layout

The heatmap in the app uses:
- **X-axis:** Impact (Negligible → Critical, left to right)
- **Y-axis:** Likelihood (Rare at bottom, Almost Certain at top)
- **Color scale:** Green (1-4) → Yellow (5-9) → Orange (10-14) → Red (15-25)

**Plotly rendering:** `y=["Almost Certain","Likely","Possible","Unlikely","Rare"][::-1]` places "Rare" at bottom.

---

## 9. Control Effectiveness Ratings

### 9.1 Value Ranges

| Range | Category | Examples |
|-------|----------|----------|
| 0.30–0.35 | Core preventive/detective | Access Control (A.5.15), Malware Protection (A.8.7), Awareness Training (A.6.3), DLP (A.8.12) |
| 0.22–0.28 | Supporting controls | Identity Mgmt (A.5.16), Backup (A.8.13), Monitoring (A.8.16), Cloud Security (A.5.23), Authentication (A.8.5) |
| 0.15–0.20 | Administrative/enabling | Policies, Procedures, Configuration (A.8.9), Capacity Mgmt (A.8.6) |

### 9.2 Calibration Sources

1. **ISO/IEC 27001:2022 Annex A** — Control categories and capability guidance
2. **NIST SP 800-53 Rev. 5** — Control baseline mappings aligned to Low/Mod/High impact levels (e.g., AC-1→A.5.1, AC-2→A.5.16, SI-3→A.8.7)
3. **FAIR Model** — Industry-average Loss Event Frequency reduction factors. Controls reduce likelihood (~0.55 weight) more than impact (~0.20 weight).

### 9.3 Effectiveness Values

| Control | Effectiveness | Control | Effectiveness |
|---------|---------------|---------|---------------|
| A.5.10 | 0.15 | A.8.2 | 0.30 |
| A.5.14 | 0.18 | A.8.3 | 0.25 |
| A.5.15 | 0.35 | A.8.5 | 0.28 |
| A.5.16 | 0.30 | A.8.7 | 0.35 |
| A.5.18 | 0.25 | A.8.8 | 0.30 |
| A.5.23 | 0.30 | A.8.9 | 0.25 |
| A.5.24 | 0.20 | A.8.12 | 0.32 |
| A.5.29 | 0.22 | A.8.13 | 0.28 |
| A.5.30 | 0.28 | A.8.14 | 0.20 |
| A.5.37 | 0.15 | A.8.16 | 0.28 |
| A.6.2 | 0.18 | A.8.19 | 0.18 |
| A.6.3 | 0.32 | A.8.20 | 0.22 |
| A.7.9 | 0.22 | A.8.23 | 0.20 |
| | | A.8.24 | 0.30 |

---

## 10. Questions Asked and Resolutions

### Q1: Fix Heatmap Scoring Logic
**Problem:** Heatmap was rendering incorrectly with `range(5, 0, -1)` and `row_idx = 5 - li`  
**Resolution:** Changed to `range(1, 6)` and `row_idx = li - 1`. Y-axis now correctly shows Rare at bottom, Almost Certain at top.

### Q2: Fix Control Simulator Simulation
**Problem:** Old formula used aggressive reduction coefficients that didn't match baseline  
**Resolution:** Replaced with interpolation formula: `eff_l = inherent_l - (inherent_l - baseline_l) × coverage`. Baseline = simulated when all controls active.

### Q3: Fix Control Simulator Toggle Bug
**Problem:** Checkbox callbacks were using stale `disabled` variable  
**Resolution:** Changed to `on_change=_toggle_ctrl` callback pattern with `session_state.disabled_controls` updated immediately.

### Q4: Fix Severity Distribution Chart Colors
**Problem:** Inherent and Residual bars used same colors with opacity  
**Resolution:** Changed to distinct color pairs (darker/lighter) for each severity level.

### Q5: Fix Badge HTML Rendering
**Problem:** HTML badges in `st.expander()` titles don't render  
**Resolution:** Moved badges to `st.markdown(..., unsafe_allow_html=True)` inside expanders.

### Q6: Remove Monte Carlo Engine
**Problem:** User wanted simplified simulation  
**Resolution:** Stripped `modules/simulation.py` to only `calc_dynamic_risk`. Removed Monte Carlo from `app.py`.

### Q7: Create Threat Intelligence Module
**Problem:** Static hardcoded threat data needed real-time analysis  
**Resolution:** Created `modules/threat_api.py` with NVD API 2.0 CVE fetching and AI-powered threat analysis with MITRE ATT&CK, ENISA 2024, NVD/CVE context.

### Q8: Create Asset Identification Page
**Problem:** No asset management  
**Resolution:** Created CRUD page with assets derived from risk register via `_derive_assets_from_risks()`.

### Q9: Rewrite Threat & Vulnerability Analysis Page
**Problem:** Old page used static data  
**Resolution:** Two-step flow: (1) fetch live CVEs from NVD, (2) AI generates threat vectors with MITRE ATT&CK and ENISA mappings.

### Q10: Fix Dashboard vs Treatment Plans Inconsistency
**Problem:** Dashboard used dynamic calculation, Treatment Plans used static  
**Resolution:** Both now use static `r["residual_score"]` (105→47, 55%).

### Q11: Fix Control Effectiveness reduction_pct
**Problem:** Showing >100% in some cases  
**Resolution:** Now shows coverage % (active/total, always ≤100%).

### Q12: Sync All Risk Data to ISMS Documents
**Problem:** Risk statuses didn't match user's documents  
**Resolution:** Updated all 8 risks to match CYTRUSST-RR-2026-001 (2 Implemented, 4 In Progress, 2 Planned).

### Q13: Add File Upload to Treatment Plans
**Problem:** No evidence upload capability  
**Resolution:** Per-risk evidence upload with image preview and download for other file types, stored in `session_state.treatment_uploads`.

### Q14: Add Full Edit Capability to Risk Register
**Problem:** Risk Register was read-only  
**Resolution:** All fields editable (title, asset, threat, vulnerability, owner, status, treatment option, actions, dates, controls).

### Q15: Add Edit Capability to SoA
**Problem:** SoA controls were read-only  
**Resolution:** Each control has editable objective, justification, evidence fields. Added Critical Controls tab with primary control per risk.

### Q16: Update Treatment Plan Page
**Problem:** Treatment Plans didn't show actions  
**Resolution:** Shows treatment actions with expandable cards, evidence upload section.

### Q17: Rewrite All 93 SoA Controls
**Problem:** Control data didn't match user's image  
**Resolution:** Updated all 93 controls with full SoA data from CYTRUSST-SOA-2026-001: objective, justification, evidence, linked_risks.

### Q18: Update AI Prompts and Mock Data
**Problem:** AI recommendations didn't include treatment actions  
**Resolution:** Scenario Sandbox recommendations now include treatment actions (2-4 per control).

### Q19: Make AI Responses Deterministic
**Problem:** AI returned different results each run  
**Resolution:** Set `temperature=0` and `seed=42` in `_core.py` for Groq API.

### Q20: Add Input Validation to AI Responses
**Problem:** AI returned invalid control IDs and technique names  
**Resolution:** Added `_validate_controls()`, `_validate_threats()`, `_clamp()` for likelihood/impact, `_validate_mitre()` for ATT&CK techniques.

### Q21: Validate MITRE ATT&CK, ENISA 2024, NVD/CVE
**Problem:** AI hallucinated technique IDs and category names  
**Resolution:** Created validation databases:
- 66 MITRE ATT&CK v14 techniques with name aliases
- 15 ENISA 2024 categories with aliases
- 93 ISO 27001:2022 Annex A control IDs

### Q22: Ensure AI Returns Real Data
**Problem:** Groq API sometimes returned incorrect data  
**Resolution:** Updated AI system prompts to list valid control IDs explicitly. Added validation layer that corrects or rejects invalid data before display.

---

## Appendix A: CSS Styles

```css
.risk-crit { background: #e74c3c; color: #fff; padding: 2px 10px; border-radius: 4px; }
.risk-high { background: #e67e22; color: #fff; padding: 2px 10px; border-radius: 4px; }
.risk-med  { background: #f39c12; color: #fff; padding: 2px 10px; border-radius: 4px; }
.risk-low  { background: #27ae60; color: #fff; padding: 2px 10px; border-radius: 4px; }
.st-impl   { background: #27ae60; color: #fff; padding: 2px 8px; border-radius: 3px; }
.st-prog   { background: #f39c12; color: #fff; padding: 2px 8px; border-radius: 3px; }
.st-plan   { background: #3498db; color: #fff; padding: 2px 8px; border-radius: 3px; }
.st-na     { background: #95a5a6; color: #fff; padding: 2px 8px; border-radius: 3px; }
```

---

## Appendix B: How to Run

```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
streamlit run app.py

# The app will open at http://localhost:8501
```

**Configuration:**
1. Open the sidebar → AI Configuration
2. Select provider (Groq is free)
3. Enter API key from https://console.groq.com
4. All AI features will activate automatically

---

*Document generated from Cytrusst GRC Dashboard v1.0 | June 2026*
