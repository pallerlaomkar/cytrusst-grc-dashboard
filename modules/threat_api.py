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


# ─── NVD API 2.0 ─────────────────────────────────────────────────────────
def fetch_nvd_cves(keyword, max_results=8):
    """Fetch real CVEs from the NVD API 2.0 for a given keyword/asset type.
    
    Uses the public NVD API (no key required, rate-limited to ~5 req/30s).
    Returns structured list of CVE entries with CVSS scores.
    """
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": max_results,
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
    for item in vulns[:max_results]:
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

        results.append({
            "cve_id": cve_id,
            "description": desc[:200],
            "cvss": cvss_score or "N/A",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    return results, None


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

IMPORTANT:
- Use REAL MITRE ATT&CK v14 technique IDs and names.
- Likelihood/impact scores should follow ENISA 2024 threat landscape severity.
- Recommended controls must be REAL ISO 27001:2022 Annex A control IDs.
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
                return {
                    "asset_summary": parsed.get("asset_summary", ""),
                    "threats": threats,
                    "top_recommendations": parsed.get("top_recommendations", []),
                }, None
            return None, "AI returned no threat entries in the analysis."
        return None, "Could not parse AI response as JSON."
    except (json.JSONDecodeError, KeyError) as e:
        return None, f"Failed to parse AI analysis: {str(e)[:80]}"
