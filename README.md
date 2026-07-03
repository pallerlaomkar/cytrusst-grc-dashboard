# Cytrusst GRC Dashboard — ISO/IEC 27001:2022 Risk Simulation

## What This Is

An interactive GRC (Governance, Risk & Compliance) dashboard built for the
Cytrusst Services Organisation ISO/IEC 27001:2022 ISMS project. It turns the
static Risk Register, Statement of Applicability, and Risk Treatment Plan into
a live simulation and threat analysis tool with dynamic risk modeling.

**Built with:** Python · Streamlit · Plotly · Pandas

---

## Quick Start (3 commands)

### Windows

```
pip install -r requirements.txt
streamlit run app.py
```

Or just double-click **run.bat**.

### Mac / Linux

```
pip install -r requirements.txt
streamlit run app.py
```

Or run `bash run.sh`.

The app opens automatically at **http://localhost:8501** in your browser.

---

## Requirements

- Python 3.9 or higher (download from https://www.python.org/downloads/)
- pip (comes with Python)
- A web browser (Chrome, Edge, Firefox, Safari)

To check if Python is installed, open a terminal/command prompt and type:

```
python --version
```

If you see `Python 3.9+`, you are good to go. On Mac/Linux you may need to
use `python3` instead of `python`.

---

## Step-by-Step Installation Guide

### 1. Extract the zip

Extract `grc_simulation.zip` to any folder on your computer.

### 2. Open a terminal in that folder

- **Windows:** Open the extracted folder, click the address bar, type `cmd`,
  press Enter.
- **Mac:** Right-click the folder → "New Terminal at Folder".
- **Linux:** Right-click → "Open Terminal Here".

### 3. Install dependencies

```
pip install -r requirements.txt
```

This installs three packages: `streamlit`, `plotly`, and `pandas`.
Takes about 30 seconds on a good connection.

### 4. Run the app

```
streamlit run app.py
```

Your browser will open automatically. If it does not, go to
**http://localhost:8501** manually.

### 5. Stop the app

Press `Ctrl + C` in the terminal window.

---

## Pages & Features

### 1. Dashboard

Live overview of the entire risk posture: total/critical/high risks, inherent
vs residual bar chart, SoA implementation by domain, and treatment progress.
Click "Generate Executive Summary" for an AI-powered or rule-based summary.

### 2. Risk Heatmap

Interactive 5×5 Likelihood × Impact heat map. Toggle between inherent and
residual views. When controls are disabled in the simulator, risk positions
shift on the grid in real time.

### 3. Control Simulator

The signature feature. Every Annex A control mapped to the 8 risks is shown
as a checkbox. Control effectiveness values are sourced from ISO/IEC 27001:2022,
NIST SP 800-53 Rev. 5, and the FAIR model. Uncheck a control and the table
below instantly recalculates all residual scores. A three-way bar chart
compares inherent, baseline residual, and simulated residual side by side.

### 4. Asset Identification

Register and manage IT assets with criticality classification (Critical/High/
Medium/Low). Track asset type, location, and owner. This page aligns with
ISO/IEC 27001:2022 Annex A control A.5.9 (Inventory of Information Assets).

### 5. Threat & Vulnerability Analysis

Select an asset and run a threat analysis mapped from ENISA Threat Landscape
2024, MITRE ATT&CK v14 techniques, CIS Benchmarks, and NVD/CVE vulnerability
references. AI-powered enrichment is available (with offline fallback).
Results include plausible threat vectors (phishing, ransomware, insider
threats, misconfigurations), mapped exploit techniques, CVSS-scored CVEs,
and recommended ISO 27001:2022 controls.

### 6. Risk Register

Full CRUD: add, edit, delete risks. Each risk shows inherent/residual
scores, mapped controls, and treatment status. AI-powered control
recommendations (with offline fallback). Export to JSON or CSV.

### 7. Statement of Applicability

All 93 Annex A controls with correct implementation status and N/A
exclusions matching the ISMS documents. Filter by domain or status.
Progress bars per domain.

### 8. Treatment Plans

View and edit treatment actions, owners, timelines, and success metrics
for each risk. Visual chart showing inherent vs residual with reduction
overlay.

### 9. Scenario Sandbox

Create custom "what-if" risk scenarios. Enter a threat and vulnerability,
set likelihood and impact, and get AI-powered control recommendations.
Add scenarios directly to the risk register.

---

## AI Configuration (Optional)

The app works fully offline using smart rule-based recommendations. For
AI-powered analysis, click the "AI Configuration" section in the sidebar
and enter an API key from any of these providers:

| Provider        | Free tier?  | Get a key at                          |
|-----------------|-------------|---------------------------------------|
| Groq            | Yes (free)  | https://console.groq.com              |
| DeepSeek        | Yes (cheap) | https://platform.deepseek.com         |
| OpenAI          | No          | https://platform.openai.com           |

Groq is recommended for demos — it is free and fast.

---

## Project Structure

```
grc_simulation/
├── app.py                  # Main Streamlit application (all pages)
├── requirements.txt        # Python dependencies
├── run.bat                 # Windows launcher
├── run.sh                  # Mac/Linux launcher
├── README.md               # This file
├── data/
│   ├── __init__.py
│   ├── risk_data.py        # All 8 risks, 93 controls, scoring scales
│   └── threat_intel.py     # ENISA 2024, MITRE ATT&CK, NVD/CVE threat intel
└── modules/
    ├── __init__.py
    ├── _core.py             # AI API client (Groq/DeepSeek/OpenAI)
    ├── ai_helper.py         # AI recommendations + offline fallback
    └── simulation.py        # Dynamic risk calc with control toggles
```

---

## Data Alignment

All data matches the original ISMS documents exactly:

| Document                     | Reference               | Verified |
|------------------------------|-------------------------|----------|
| Risk Register                | CYTRUSST-RR-2026-001    | Yes      |
| Statement of Applicability   | CYTRUSST-SOA-2026-001   | Yes      |
| Risk Treatment Plan          | CYTRUSST-RTP-2026-001   | Yes      |

- 8 risks (RK-001 to RK-008)
- 93 Annex A controls (81 applicable, 12 Not Applicable)
- 49 Implemented, 32 Planned
- 12 N/A: A.5.21, A.5.32, A.8.4, A.8.11, A.8.25–A.8.31, A.8.33

---

## Troubleshooting

**"streamlit: command not found"**
→ Try `python -m streamlit run app.py` instead.

**"ModuleNotFoundError: No module named 'streamlit'"**
→ Run `pip install -r requirements.txt` first.

**App opens but shows errors**
→ Make sure you are running the command from inside the `grc_simulation`
  folder (where `app.py` is located).

**Port already in use**
→ Run on a different port: `streamlit run app.py --server.port 8505`

---

## Author

Omkar Pallerla — M.Sc. Dissertation Project  
Amity Institute of Information Technology  
ISO/IEC 27001:2022 Risk Assessment & GRC Implementation
