import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import json, copy, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from data.risk_data import (
    RISKS, LIKELIHOOD_SCALE, IMPACT_SCALE, ANNEX_A_CONTROLS,
    CONTROL_EFFECTIVENESS, calc_risk_level, risk_color, get_soa_summary, get_domain_stats,
)
from modules.ai_helper import (
    get_ai_control_recommendations, get_ai_risk_summary,
)
from modules.simulation import calc_dynamic_risk
from modules.threat_api import fetch_nvd_cves, analyze_asset_threats

# ═══════════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════════
st.set_page_config(
    page_title="Cytrusst GRC Dashboard – ISO 27001:2022",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""<style>
.block-container{padding-top:.8rem}
[data-testid="stMetric"]{background:rgba(28,31,51,.06);border-radius:10px;padding:12px 16px;border:1px solid rgba(100,100,100,.1)}
[data-testid="stMetric"] label{font-size:.78rem;color:#888}
[data-testid="stMetric"] [data-testid="stMetricValue"]{font-size:1.5rem;font-weight:600}
.risk-crit{background:#e74c3c;color:#fff;padding:2px 10px;border-radius:4px;font-weight:600;font-size:.82rem}
.risk-high{background:#e67e22;color:#fff;padding:2px 10px;border-radius:4px;font-weight:600;font-size:.82rem}
.risk-med{background:#f39c12;color:#fff;padding:2px 10px;border-radius:4px;font-weight:600;font-size:.82rem}
.risk-low{background:#27ae60;color:#fff;padding:2px 10px;border-radius:4px;font-weight:600;font-size:.82rem}
.st-impl{background:#27ae60;color:#fff;padding:2px 8px;border-radius:3px;font-size:.78rem}
.st-prog{background:#f39c12;color:#fff;padding:2px 8px;border-radius:3px;font-size:.78rem}
.st-plan{background:#3498db;color:#fff;padding:2px 8px;border-radius:3px;font-size:.78rem}
.st-na{background:#95a5a6;color:#fff;padding:2px 8px;border-radius:3px;font-size:.78rem}
div[data-testid="stExpander"] details summary p{font-size:.9rem}
</style>""", unsafe_allow_html=True)

# ═══════════════════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════════════════
if "risks" not in st.session_state:
    st.session_state.risks = copy.deepcopy(RISKS)
if "controls" not in st.session_state:
    st.session_state.controls = copy.deepcopy(ANNEX_A_CONTROLS)
    for _c in st.session_state.controls:
        _c.setdefault("objective", "")
        _c.setdefault("justification", "")
        _c.setdefault("evidence", "")
if "disabled_controls" not in st.session_state:
    st.session_state.disabled_controls = set()
# Load config: environment variables (Render) take priority, then config.json (local dev)
_config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
_saved_config = {}
if os.path.exists(_config_path):
    try:
        with open(_config_path, "r") as _f:
            _saved_config = json.load(_f)
    except Exception:
        pass

if "api_key" not in st.session_state:
    st.session_state.api_key = os.environ.get("API_KEY", _saved_config.get("api_key", ""))
if "api_base" not in st.session_state:
    st.session_state.api_base = os.environ.get("API_BASE", _saved_config.get("api_base", "https://api.groq.com/openai/v1"))
if "api_model" not in st.session_state:
    st.session_state.api_model = os.environ.get("API_MODEL", _saved_config.get("api_model", "llama-3.3-70b-versatile"))
def _derive_assets_from_risks(risks):
    """Build asset inventory directly from the Risk Register's asset_category fields."""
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
    cat_to_location = {
        "Customer Data Repositories": "Cloud (Azure SQL)",
        "Laptops & Endpoint Devices": "Office / Remote",
        "Email Communication Systems": "Cloud (Microsoft 365)",
        "Endpoint Devices & IT Systems": "Office / Data Centre",
        "IT Infrastructure & Applications": "Data Centre / Cloud (Azure)",
        "Customer & Employee Data": "Cloud (Azure SQL)",
        "Cloud Storage & Collaboration Platforms": "Cloud (Azure Blob / SharePoint)",
        "Mission-Critical IT Infrastructure": "Data Centre (Primary + DR Site)",
    }
    seen = set()
    assets = []
    for r in risks:
        cat = r.get("asset_category", "")
        if cat and cat not in seen:
            seen.add(cat)
            assets.append({
                "id": f"AST-{len(assets)+1:03d}",
                "name": cat,
                "type": cat_to_type.get(cat, "Server"),
                "criticality": r.get("inherent_level", "Medium"),
                "location": cat_to_location.get(cat, "On-Premises"),
                "owner": r.get("owner", "TBD"),
                "description": f"Asset category from risk {r['id']}: {r.get('title', '')}",
            })
    return assets

if "assets" not in st.session_state:
    st.session_state.assets = _derive_assets_from_risks(st.session_state.risks)
if "treatment_uploads" not in st.session_state:
    st.session_state.treatment_uploads = {}

# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════
def badge(level, score=None):
    cls = {"Critical":"crit","High":"high","Medium":"med","Low":"low"}.get(level,"med")
    label = f"{level} ({score})" if score else level
    return f"<span class='risk-{cls}'>{label}</span>"

def status_badge(s):
    cls = {"Implemented":"impl","In Progress":"prog","Planned":"plan","Not Applicable":"na"}.get(s,"plan")
    return f"<span class='st-{cls}'>{s}</span>"

def get_active_risks():
    return st.session_state.risks

def get_disabled():
    return st.session_state.disabled_controls

# ═══════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ═══════════════════════════════════════════════════════════════════════════
st.sidebar.markdown("### 🛡️ Cytrusst GRC")
st.sidebar.caption("ISO/IEC 27001:2022 Risk Simulation")
st.sidebar.divider()

page = st.sidebar.radio("Navigate", [
    "📊 Dashboard",
    "🎯 Risk Heatmap",
    "🔀 Control Simulator",
    "🆔 Asset Identification",
    "🦠 Threat & Vulnerability Analysis",
    "📋 Risk Register",
    "📑 Statement of Applicability",
    "🛠️ Treatment Plans",
    "🧪 Scenario Sandbox",
], label_visibility="collapsed")

st.sidebar.divider()
with st.sidebar.expander("🤖 AI Configuration", expanded=False):
    provider = st.selectbox("Provider", ["Groq (Free)", "DeepSeek", "OpenAI", "Custom"], key="ai_prov")
    if provider == "Groq (Free)":
        st.session_state.api_base = "https://api.groq.com/openai/v1"
        st.session_state.api_model = "llama-3.3-70b-versatile"
        st.caption("Free key → https://console.groq.com")
    elif provider == "DeepSeek":
        st.session_state.api_base = "https://api.deepseek.com"
        st.session_state.api_model = "deepseek-chat"
    elif provider == "OpenAI":
        st.session_state.api_base = "https://api.openai.com/v1"
        st.session_state.api_model = "gpt-4o"
    else:
        st.session_state.api_base = st.text_input("Base URL", st.session_state.api_base)
        st.session_state.api_model = st.text_input("Model", st.session_state.api_model)
    key = st.text_input("API Key", st.session_state.api_key, type="password")
    if key:
        st.session_state.api_key = key

st.sidebar.divider()
disabled_n = len(get_disabled())
if disabled_n:
    st.sidebar.warning(f"⚠️ {disabled_n} control(s) disabled")
    if st.sidebar.button("Re-enable all controls"):
        st.session_state.disabled_controls = set()
        st.rerun()
st.sidebar.caption("Risk: 1–4 Low · 5–9 Med · 10–14 High · 15–25 Critical")


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════
if page == "📊 Dashboard":
    st.title("ISO/IEC 27001:2022 GRC Risk Dashboard")
    st.caption("Cytrusst Services Organisation · ISMS Live Overview")

    risks = get_active_risks()
    disabled = get_disabled()
    soa = get_soa_summary()

    # ── KPI Row ──────────────────────────────────────────────────────────
    total_inherent = sum(r["inherent_score"] for r in risks)
    total_residual = sum(r["residual_score"] for r in risks)
    reduction_pct = round((1 - total_residual / total_inherent) * 100) if total_inherent else 0
    crit_count = sum(1 for r in risks if r["inherent_level"] == "Critical")
    high_count = sum(1 for r in risks if r["inherent_level"] == "High")

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total risks", len(risks))
    c2.metric("Critical", crit_count)
    c3.metric("Inherent total", total_inherent)
    c4.metric("Residual total", total_residual)
    c5.metric("Risk reduction", f"{reduction_pct}%")
    c6.metric("Controls active", f"{soa['implemented']}/{soa['total']}")

    # ── Key Findings (auto-generated from data) ──────────────────────────
    res_crit = sum(1 for r in risks if r["residual_level"] == "Critical")
    res_high = sum(1 for r in risks if r["residual_level"] == "High")
    impl_count = sum(1 for r in risks if r["status"] == "Implemented")
    inprog_count = sum(1 for r in risks if r["status"] == "In Progress")
    planned_count = sum(1 for r in risks if r["status"] == "Planned")

    st.subheader("Key Findings")
    f1, f2 = st.columns([2, 1])

    with f1:
        findings = []
        findings.append(f"**Risk posture:** Portfolio inherent risk of **{total_inherent}** reduced to **{total_residual}** ({reduction_pct}% reduction) through **{soa['implemented']}** implemented controls.")
        if res_crit == 0 and res_high == 0:
            findings.append(f"**Controls effective:** No risks remain at Critical or High after controls — all residual risks are Low or Medium.")
        else:
            findings.append(f"**Residual exposure:** {res_crit} Critical and {res_high} High risks remain after controls.")
        worst_risk = max(risks, key=lambda r: r["residual_score"])
        findings.append(f"**Highest residual risk:** {worst_risk['id']} ({worst_risk['title']}) at {worst_risk['residual_level']} ({worst_risk['residual_score']}).")
        if planned_count > 0:
            need_attention = [r for r in risks if r["status"] == "Planned"]
            findings.append(f"**Attention needed:** {planned_count} risk(s) still have Planned treatment — {', '.join(r['id'] for r in need_attention)}.")
        pct_impl = round(soa['implemented'] / soa['applicable'] * 100) if soa['applicable'] else 0
        findings.append(f"**SoA progress:** {pct_impl}% of applicable Annex A controls implemented ({soa['implemented']}/{soa['applicable']}). Target: 100%.")
        st.markdown("\n\n".join(findings))

    with f2:
        severity_labels = ["Critical", "High", "Medium", "Low"]
        severity_values = [
            sum(1 for r in risks if r["inherent_level"] == "Critical"),
            sum(1 for r in risks if r["inherent_level"] == "High"),
            sum(1 for r in risks if r["inherent_level"] == "Medium"),
            sum(1 for r in risks if r["inherent_level"] == "Low"),
        ]
        res_sev_values = [
            sum(1 for r in risks if r["residual_level"] == "Critical"),
            sum(1 for r in risks if r["residual_level"] == "High"),
            sum(1 for r in risks if r["residual_level"] == "Medium"),
            sum(1 for r in risks if r["residual_level"] == "Low"),
        ]
        fig_sev = go.Figure()
        fig_sev.add_trace(go.Bar(name="Inherent", x=severity_labels, y=severity_values,
                                  marker_color=["#c0392b","#d35400","#f39c12","#27ae60"]))
        fig_sev.add_trace(go.Bar(name="Residual", x=severity_labels, y=res_sev_values,
                                  marker_color=["#e74c3c","#e67e22","#f1c40f","#2ecc71"]))
        fig_sev.update_layout(barmode="group", height=200, margin=dict(t=10,b=10,l=10,r=10),
                               legend=dict(orientation="h", y=1.12), yaxis_title="Count")
        st.plotly_chart(fig_sev, use_container_width=True)

    st.divider()

    # ── Charts Row ──────────────────────────────────────────────────────
    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Inherent vs Residual Risk")
        ids = [r["id"] for r in risks]
        inh = [r["inherent_score"] for r in risks]
        res = [r["residual_score"] for r in risks]
        fig = go.Figure()
        fig.add_trace(go.Bar(name="Inherent", x=ids, y=inh, marker_color="#e74c3c"))
        fig.add_trace(go.Bar(name="Residual", x=ids, y=res, marker_color="#27ae60"))
        fig.update_layout(barmode="group", height=320, margin=dict(t=20,b=40,l=40,r=20),
                          yaxis_title="Risk score", legend=dict(orientation="h",y=1.12))
        st.plotly_chart(fig, use_container_width=True)

    with col_b:
        st.subheader("SoA Implementation Status")
        ds = get_domain_stats()
        domains = list(ds.keys())
        fig2 = go.Figure()
        fig2.add_trace(go.Bar(name="Implemented", x=domains, y=[ds[d]["implemented"] for d in domains], marker_color="#27ae60"))
        fig2.add_trace(go.Bar(name="Planned", x=domains, y=[ds[d]["planned"] for d in domains], marker_color="#3498db"))
        fig2.add_trace(go.Bar(name="N/A", x=domains, y=[ds[d]["not_applicable"] for d in domains], marker_color="#95a5a6"))
        fig2.update_layout(barmode="stack", height=320, margin=dict(t=20,b=40,l=40,r=20),
                           yaxis_title="Controls", legend=dict(orientation="h",y=1.12))
        st.plotly_chart(fig2, use_container_width=True)

    # ── Treatment & Risk Classification Breakdown ────────────────────────
    st.subheader("Treatment Progress")
    tc1, tc2, tc3 = st.columns(3)
    tc1.metric("✅ Implemented", impl_count)
    tc2.metric("🔄 In Progress", inprog_count)
    tc3.metric("📋 Planned", planned_count)

    st.divider()

    # ── AI-powered Executive Summary ─────────────────────────────────────
    if st.button("Generate Executive Summary (AI)"):
        with st.spinner("Generating..."):
            summary, err = get_ai_risk_summary(
                st.session_state.api_key, st.session_state.api_base,
                st.session_state.api_model, risks)
            if err:
                st.info(f"Smart rule-based analysis used. ({err})")
            st.markdown(summary)


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: RISK HEATMAP
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🎯 Risk Heatmap":
    st.title("Dynamic Risk Heat Map")
    st.caption("Risk positions shift in real-time as controls are toggled on/off.")

    risks = get_active_risks()
    disabled = get_disabled()

    view = st.radio("View", ["Inherent risk", "Residual risk (with controls)"], horizontal=True)

    # Build 5x5 grid data
    grid = {}
    for li in range(1, 6):
        for ii in range(1, 6):
            grid[(li, ii)] = []

    for r in risks:
        if view == "Inherent risk":
            l, i = r["likelihood"], r["impact"]
        else:
            dr = calc_dynamic_risk(r, disabled)
            l, i = dr["eff_likelihood"], dr["eff_impact"]
        l = max(1, min(5, l))
        i = max(1, min(5, i))
        grid[(l, i)].append(r)

    # Render with Plotly heatmap background + annotations
    z = [[0]*5 for _ in range(5)]
    annotations = []
    for li in range(1, 6):
        for ii in range(1, 6):
            score = li * ii
            row_idx = li - 1
            col_idx = ii - 1
            z[row_idx][col_idx] = score
            items = grid.get((li, ii), [])
            text_parts = [str(score)]
            for r in items:
                text_parts.append(f"<b>{r['id']}</b>")
            annotations.append(dict(
                x=col_idx, y=row_idx, text="<br>".join(text_parts),
                showarrow=False, font=dict(size=11, color="white"),
            ))

    colorscale = [
        [0, "#27ae60"], [0.16, "#27ae60"],
        [0.20, "#f39c12"], [0.36, "#f39c12"],
        [0.40, "#e67e22"], [0.56, "#e67e22"],
        [0.60, "#e74c3c"], [1.0, "#e74c3c"],
    ]

    fig = go.Figure(data=go.Heatmap(
        z=z, colorscale=colorscale, showscale=False,
        x=["Negligible","Minor","Moderate","Major","Critical"],
        y=["Almost Certain","Likely","Possible","Unlikely","Rare"][::-1],
    ))
    fig.update_layout(
        annotations=annotations, height=420,
        xaxis_title="Impact", yaxis_title="Likelihood",
        margin=dict(t=30, b=60, l=100, r=20),
    )
    st.plotly_chart(fig, use_container_width=True)

    if disabled:
        st.warning(f"⚠️ {len(disabled)} control(s) disabled. Risk positions may differ from baseline.")


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: CONTROL SIMULATOR
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🔀 Control Simulator":
    st.title("Control Toggle Simulator")
    st.caption("Why this matters: ISO/IEC 27001:2022 Clause 6.1.3 requires organisations to understand how controls affect residual risk. This simulator lets you test 'what-if' scenarios — disabling a control shows its contribution to the overall risk posture in real-time.")

    risks = get_active_risks()

    # Collect all unique controls from risks, sorted by effectiveness descending
    all_ctrls = {}
    for r in risks:
        for c in r["controls"]:
            if c not in all_ctrls:
                eff = CONTROL_EFFECTIVENESS.get(c, 0.15)
                all_ctrls[c] = {"eff": eff, "risks": []}
            all_ctrls[c]["risks"].append(r["id"])

    sorted_ctrls = sorted(all_ctrls.keys(), key=lambda c: all_ctrls[c]["eff"], reverse=True)

    def _toggle_ctrl(ctrl_id):
        if st.session_state[f"ctrl_tog_{ctrl_id}"]:
            st.session_state.disabled_controls.discard(ctrl_id)
        else:
            st.session_state.disabled_controls.add(ctrl_id)

    st.subheader("Toggle Controls")
    st.caption("Controls sorted by effectiveness (highest first). Uncheck to simulate control failure or removal.")
    cols = st.columns(3)
    for idx, ctrl_id in enumerate(sorted_ctrls):
        info = all_ctrls[ctrl_id]
        col = cols[idx % 3]
        is_active = ctrl_id not in st.session_state.disabled_controls
        label = f"**{ctrl_id}** ({info['eff']:.0%}) — {', '.join(info['risks'])}"
        col.checkbox(label, value=is_active, key=f"ctrl_tog_{ctrl_id}", on_change=_toggle_ctrl, args=(ctrl_id,))

    st.divider()
    disabled = get_disabled()  # Read current disabled set

    # Summary delta when controls are disabled
    if disabled:
        baseline_total = sum(r["residual_score"] for r in risks)
        dynamic_total = sum(calc_dynamic_risk(r, disabled)["eff_score"] for r in risks)
        delta = dynamic_total - baseline_total
        if delta > 0:
            st.error(f"⚠️ **{len(disabled)} control(s) disabled → residual risk increased by +{delta} points** (baseline: {baseline_total} → now: {dynamic_total})")
        else:
            st.warning(f"⚠️ {len(disabled)} control(s) disabled — residual risk unchanged at baseline ({baseline_total})")
    else:
        baseline_total = sum(r["residual_score"] for r in risks)
        st.success(f"✅ All controls active — portfolio residual risk: **{baseline_total}**")

    st.subheader("Live Risk Recalculation")
    rows = []
    for r in risks:
        dr = calc_dynamic_risk(r, disabled)
        rows.append({
            "Risk ID": r["id"],
            "Risk": r["title"][:45],
            "Inherent": r["inherent_score"],
            "Inh Level": r["inherent_level"],
            "Residual (dynamic)": dr["eff_score"],
            "Res Level": calc_risk_level(dr["eff_score"]),
            "Controls": f"{dr['active_controls']}/{dr['total_controls']}",
            "Coverage": f"{dr['reduction_pct']}%",
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # Visual comparison
    ids = [r["id"] for r in risks]
    inh = [r["inherent_score"] for r in risks]
    orig_res = [r["residual_score"] for r in risks]
    dyn_res = [calc_dynamic_risk(r, disabled)["eff_score"] for r in risks]

    fig = go.Figure()
    fig.add_trace(go.Bar(name="Inherent (no controls)", x=ids, y=inh, marker_color="#e74c3c", opacity=0.4))
    fig.add_trace(go.Bar(name="Baseline residual", x=ids, y=orig_res, marker_color="#3498db"))
    fig.add_trace(go.Bar(name="Simulated residual", x=ids, y=dyn_res, marker_color="#27ae60"))
    fig.update_layout(barmode="group", height=350, margin=dict(t=20,b=40), yaxis_title="Risk score",
                      legend=dict(orientation="h", y=1.12))
    st.plotly_chart(fig, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: ASSET IDENTIFICATION
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🆔 Asset Identification":
    st.title("Asset Identification & Inventory")
    st.caption("ISO/IEC 27001:2022 A.5.9 — Register of information assets and associated assets")

    assets = st.session_state.assets

    # Summary KPIs
    crit_count = sum(1 for a in assets if a["criticality"] == "Critical")
    high_count = sum(1 for a in assets if a["criticality"] == "High")
    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Total assets", len(assets))
    a2.metric("Critical", crit_count)
    a3.metric("High", high_count)
    a4.metric("Asset types", len(set(a["type"] for a in assets)))

    # Add asset
    with st.expander("➕ Register new asset", expanded=False):
        with st.form("add_asset", clear_on_submit=True):
            c1, c2 = st.columns(2)
            aname = c1.text_input("Asset name")
            atype = c2.selectbox("Asset type", ["Server", "Endpoint", "Cloud Storage", "Database",
                                                  "Email", "Network", "Web Application", "Firewall",
                                                  "Backup System", "User Account", "Other"])
            c3, c4 = st.columns(2)
            acrit = c3.selectbox("Criticality", ["Critical", "High", "Medium", "Low"])
            aloc = c4.text_input("Location")
            c5, c6 = st.columns(2)
            aowner = c5.text_input("Owner")
            adesc = c6.text_area("Description", height=68)
            if st.form_submit_button("Register asset"):
                if aname:
                    new_id = f"AST-{len(assets)+1:03d}"
                    assets.append({
                        "id": new_id, "name": aname, "type": atype,
                        "criticality": acrit, "location": aloc,
                        "owner": aowner, "description": adesc,
                    })
                    st.success(f"Asset {new_id} registered!")
                    st.rerun()

    # Full asset table
    st.subheader("Asset Inventory")
    asset_df = pd.DataFrame(assets)
    st.dataframe(asset_df, use_container_width=True, hide_index=True)

    # Edit / Delete
    for idx, a in enumerate(assets):
        with st.expander(f"{a['id']}: {a['name']} — {a['type']} ({a['criticality']})"):
            e1, e2 = st.columns(2)
            new_name = e1.text_input("Name", a["name"], key=f"an_{idx}")
            new_type = e2.selectbox("Type", ["Server", "Endpoint", "Cloud Storage", "Database",
                                              "Email", "Network", "Web Application", "Firewall",
                                              "Backup System", "User Account", "Other"],
                                     index=["Server", "Endpoint", "Cloud Storage", "Database",
                                            "Email", "Network", "Web Application", "Firewall",
                                            "Backup System", "User Account", "Other"].index(a["type"]),
                                     key=f"at_{idx}")
            e3, e4 = st.columns(2)
            new_crit = e3.selectbox("Criticality", ["Critical", "High", "Medium", "Low"],
                                     index=["Critical", "High", "Medium", "Low"].index(a["criticality"]),
                                     key=f"ac_{idx}")
            new_loc = e4.text_input("Location", a["location"], key=f"al_{idx}")
            e5, e6 = st.columns(2)
            new_owner = e5.text_input("Owner", a["owner"], key=f"ao_{idx}")
            new_desc = e6.text_area("Description", a["description"], height=68, key=f"ad_{idx}")
            b1, b2 = st.columns(2)
            if b1.button("Save", key=f"asave_{idx}"):
                assets[idx].update({
                    "name": new_name, "type": new_type, "criticality": new_crit,
                    "location": new_loc, "owner": new_owner, "description": new_desc,
                })
                st.success("Asset updated!")
                st.rerun()
            if b2.button("Delete", key=f"adel_{idx}"):
                assets.pop(idx)
                st.rerun()


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: THREAT & VULNERABILITY ANALYSIS
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🦠 Threat & Vulnerability Analysis":
    st.title("Threat & Vulnerability Analysis")
    st.caption("Real-time AI-powered threat analysis using NVD API, MITRE ATT&CK, and ENISA 2024 threat intelligence")

    if not st.session_state.api_key:
        st.warning("⚠️ Configure an AI API key in the sidebar (Groq is free) to enable real-time threat analysis.")

    assets = st.session_state.assets
    risks = get_active_risks()

    # Asset selector
    asset_opts = {f"{a['name']} ({a['id']})": a for a in assets}
    sel = st.selectbox("Select an asset", list(asset_opts.keys()),
                        index=0, key="threat_asset")
    asset = asset_opts[sel]

    col_info, col_risk_match = st.columns(2)
    with col_info:
        st.markdown(f"**Type:** {asset['type']}  ·  **Criticality:** {asset['criticality']}")
        st.markdown(f"**Location:** {asset['location']}  ·  **Owner:** {asset['owner']}")

    with col_risk_match:
        linked_risks = [r for r in risks if asset["name"].lower() in r.get("asset_category", "").lower()
                        or asset["type"].lower() in r.get("asset_category", "").lower()]
        if linked_risks:
            st.markdown("**Linked risk register entries:**")
            for r in linked_risks:
                st.markdown(f"• {r['id']}: {r['title']}")

    st.divider()

    # Run analysis
    run_analysis = st.button("🔍 Run Real-Time Threat Analysis", type="primary")

    if run_analysis or st.session_state.get("last_asset_analyzed") == asset["id"]:
        st.session_state.last_asset_analyzed = asset["id"]

        # Step 1: Fetch real CVEs from NVD API
        with st.status("Fetching real-time threat data...", expanded=True) as status:
            st.write("📡 Querying NVD API for live CVE data...")
            cve_data, cve_err = fetch_nvd_cves(asset["type"])
            if cve_data:
                st.write(f"✅ Retrieved {len(cve_data)} CVEs from NVD database")
            else:
                st.write(f"⚠️ NVD API unavailable: {cve_err or 'no results'}")

            # Step 2: AI-powered threat analysis with real CVE context
            st.write("🤖 Analyzing threats with AI (MITRE ATT&CK + ENISA 2024)...")
            if st.session_state.api_key:
                analysis, ai_err = analyze_asset_threats(
                    st.session_state.api_key,
                    st.session_state.api_base,
                    st.session_state.api_model,
                    asset,
                    cve_data,
                )
            else:
                analysis, ai_err = None, "No API key configured"

            if analysis:
                status.update(label="✅ Threat analysis complete", state="complete")
            else:
                status.update(label="⚠️ AI analysis unavailable — showing available data", state="error")

        # Display AI Analysis Results
        if analysis:
            threats = analysis.get("threats", [])
            top_recs = analysis.get("top_recommendations", [])

            st.subheader("AI-Generated Threat Vectors")
            st.caption(f"Real-time analysis for **{asset['name']}** — references MITRE ATT&CK v14, ENISA 2024, NVD/CVE")

            for t in threats:
                score = t.get("likelihood", 1) * t.get("impact", 1)
                severity = "Critical" if score >= 15 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"
                with st.expander(f"**{t['threat_name']}** — L:{t['likelihood']} × I:{t['impact']} = {score} ({severity})", expanded=True):
                    st.markdown(f"**Vector:** {t.get('threat_vector', '')}")
                    st.markdown(f"**ENISA Category:** {t.get('enisa_category', '')}")

                    c_mitre, c_weak = st.columns(2)
                    with c_mitre:
                        st.markdown("**MITRE ATT&CK Techniques:**")
                        for tech in t.get("mitre_techniques", []):
                            st.markdown(f"• `{tech['id']}` {tech['name']} _({tech['tactic']})_")

                    with c_weak:
                        st.markdown("**Exploitable Weaknesses:**")
                        for w in t.get("exploitable_weaknesses", []):
                            st.markdown(f"• {w}")

                    st.markdown("**Recommended ISO 27001:2022 Controls:**")
                    for cid in t.get("recommended_controls", []):
                        for c in st.session_state.controls:
                            if c["id"] == cid:
                                st.markdown(f"• `{c['id']}` {c['title']}")
                                break

            # Top recommendations
            if top_recs:
                st.divider()
                st.subheader("Top Recommendations")
                for rec in top_recs:
                    st.markdown(f"• {rec}")

        # Aggregate scoring
        if analysis and analysis.get("threats"):
            threats = analysis["threats"]
            st.divider()
            st.subheader("Aggregate Threat Score")
            avg_l = round(sum(t["likelihood"] for t in threats) / len(threats), 1)
            avg_i = round(sum(t["impact"] for t in threats) / len(threats), 1)
            agg_score = round(avg_l * avg_i)

            s1, s2, s3 = st.columns(3)
            s1.metric("Avg Likelihood", avg_l)
            s2.metric("Avg Impact", avg_i)
            s3.metric("Aggregate Score", f"{agg_score} ({calc_risk_level(agg_score)})")

        # Live CVEs from NVD
        if cve_data:
            st.divider()
            st.subheader("Live CVE Data from NVD Database")
            st.caption("Real CVEs fetched from services.nvd.nist.gov")
            for cve in cve_data:
                cvss_score = cve.get("cvss", "N/A")
                cvss_str = f"CVSS {cvss_score}" if cvss_score != "N/A" else "No CVSS"
                st.markdown(f"• **{cve['cve_id']}** ({cvss_str}) — {cve['description'][:150]}  \n  [View on NVD]({cve['url']})")

        # AI analysis error
        if ai_err and not analysis:
            st.info(f"ℹ️ {ai_err}")
            if not st.session_state.api_key:
                st.markdown("Configure an AI key in the sidebar to get full threat analysis with MITRE ATT&CK and ENISA mappings.")


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: RISK REGISTER
# ═══════════════════════════════════════════════════════════════════════════
elif page == "📋 Risk Register":
    st.title("Risk Register")
    risks = get_active_risks()

    # Add risk
    with st.expander("➕ Add new risk", expanded=False):
        with st.form("add_risk", clear_on_submit=True):
            r1, r2 = st.columns(2)
            r_title = r1.text_input("Risk title")
            r_asset = r2.text_input("Asset category")
            r_threat = r1.text_area("Threat description", height=68)
            r_vuln = r2.text_area("Vulnerability", height=68)
            r3, r4, r5, r6 = st.columns(4)
            r_l = r3.slider("Likelihood", 1, 5, 3)
            r_i = r4.slider("Impact", 1, 5, 3)
            r_rl = r5.slider("Residual L", 1, 5, 2)
            r_ri = r6.slider("Residual I", 1, 5, 2)
            r7, r8 = st.columns(2)
            r_owner = r7.text_input("Owner")
            r_status = r8.selectbox("Status", ["Planned", "In Progress", "Implemented"])
            if st.form_submit_button("Add risk"):
                if r_title:
                    new_id = f"RK-{len(risks)+1:03d}"
                    inh = r_l * r_i
                    res = r_rl * r_ri
                    risks.append({
                        "id": new_id, "title": r_title, "asset_category": r_asset,
                        "threat_description": r_threat, "vulnerability": r_vuln,
                        "likelihood": r_l, "impact": r_i,
                        "inherent_score": inh, "inherent_level": calc_risk_level(inh),
                        "controls": [], "control_category": "",
                        "residual_likelihood": r_rl, "residual_impact": r_ri,
                        "residual_score": res, "residual_level": calc_risk_level(res),
                        "treatment_option": "MODIFY", "treatment_actions": [],
                        "owner": r_owner, "start_date": "", "target_date": "",
                        "status": r_status, "success_metric": "",
                    })
                    st.success(f"Risk {new_id} added!")
                    st.rerun()

    # Full register table
    register = []
    for r in risks:
        register.append({
            "Risk ID": r["id"], "Title": r["title"], "Asset": r["asset_category"],
            "L": r["likelihood"], "I": r["impact"],
            "Inherent": r["inherent_score"], "Level": r["inherent_level"],
            "Residual": r["residual_score"], "Res Level": r["residual_level"],
            "Treatment": r.get("treatment_option", "MODIFY"),
            "Owner": r["owner"], "Status": r["status"],
        })
    st.dataframe(pd.DataFrame(register), use_container_width=True, hide_index=True)

    # Detailed view + edit
    for idx, r in enumerate(risks):
        with st.expander(f"{r['id']}: {r['title']}"):
            st.markdown(f"{badge(r['inherent_level'], r['inherent_score'])}", unsafe_allow_html=True)
            # ── Edit fields ────────────────────────────────────────────────
            st.markdown("**Edit Risk Details**")
            e1, e2 = st.columns(2)
            new_title = e1.text_input("Title", r["title"], key=f"et_{idx}")
            new_asset = e2.text_input("Asset category", r["asset_category"], key=f"ea_{idx}")
            new_threat = e1.text_area("Threat description", r["threat_description"], height=68, key=f"eth_{idx}")
            new_vuln = e2.text_area("Vulnerability", r["vulnerability"], height=68, key=f"ev_{idx}")

            e3, e4, e5, e6 = st.columns(4)
            new_l = e3.slider("Likelihood", 1, 5, r["likelihood"], key=f"rl_{idx}")
            new_i = e4.slider("Impact", 1, 5, r["impact"], key=f"ri_{idx}")
            new_rl = e5.slider("Res Likelihood", 1, 5, r["residual_likelihood"], key=f"rrl_{idx}")
            new_ri = e6.slider("Res Impact", 1, 5, r["residual_impact"], key=f"rri_{idx}")

            e7, e8, e9 = st.columns(3)
            new_owner = e7.text_input("Owner", r["owner"], key=f"eo_{idx}")
            new_status = e8.selectbox("Status", ["Planned", "In Progress", "Implemented"],
                                       index=["Planned","In Progress","Implemented"].index(r["status"]),
                                       key=f"es_{idx}")
            new_treatment = e9.selectbox("Treatment", ["MODIFY", "ACCEPT", "AVOID", "TRANSFER"],
                                          index=["MODIFY","ACCEPT","AVOID","TRANSFER"].index(r.get("treatment_option","MODIFY")),
                                          key=f"etreat_{idx}")

            e10, e11 = st.columns(2)
            new_actions = e10.text_area("Treatment actions (one per line)",
                                         "\n".join(r.get("treatment_actions",[])),
                                         height=100, key=f"ea_{idx}_actions")
            new_metric = e11.text_input("Success metric", r.get("success_metric",""), key=f"em_{idx}")

            e12, e13 = st.columns(2)
            new_start = e12.text_input("Start date", r.get("start_date",""), key=f"estart_{idx}")
            new_target = e13.text_input("Target date", r.get("target_date",""), key=f"etarget_{idx}")

            new_controls = st.text_input("Controls (comma-separated)",
                                          ", ".join(r.get("controls",[])), key=f"ec_{idx}")

            b1, b2 = st.columns(2)
            if b1.button("Save", key=f"save_{idx}"):
                inh = new_l * new_i
                res = new_rl * new_ri
                risks[idx].update({
                    "title": new_title,
                    "asset_category": new_asset,
                    "threat_description": new_threat,
                    "vulnerability": new_vuln,
                    "likelihood": new_l, "impact": new_i,
                    "inherent_score": inh, "inherent_level": calc_risk_level(inh),
                    "residual_likelihood": new_rl, "residual_impact": new_ri,
                    "residual_score": res, "residual_level": calc_risk_level(res),
                    "owner": new_owner,
                    "status": new_status,
                    "treatment_option": new_treatment,
                    "treatment_actions": [a.strip() for a in new_actions.split("\n") if a.strip()],
                    "success_metric": new_metric,
                    "start_date": new_start,
                    "target_date": new_target,
                    "controls": [c.strip() for c in new_controls.split(",") if c.strip()],
                })
                st.success("Updated!")
                st.rerun()
            if b2.button("Delete", key=f"del_{idx}"):
                risks.pop(idx)
                st.rerun()

    # Control recommendations
    st.divider()
    st.subheader("AI Control Recommendations")
    risk_opts = {f"{r['id']}: {r['title'][:50]}": r for r in risks}
    sel = st.selectbox("Select a risk", list(risk_opts.keys()))
    if st.button("Get recommendations"):
        r = risk_opts[sel]
        with st.spinner("Analyzing..."):
            recs, err = get_ai_control_recommendations(
                st.session_state.api_key, st.session_state.api_base, st.session_state.api_model,
                r["title"], r["asset_category"], r["threat_description"], r["vulnerability"],
                r["inherent_score"], r["inherent_level"])
            if err:
                st.info(f"Smart rule-based analysis used. ({err})")
            for rec in recs:
                st.markdown(f"• **{rec['id']}** {rec['title']} — _{rec.get('reason','')}_ `{rec.get('priority','')}`")

    # Export
    st.divider()
    e1, e2 = st.columns(2)
    e1.download_button("📥 Export JSON", json.dumps(register, indent=2), "risk_register.json", "application/json")
    csv_text = pd.DataFrame(register).to_csv(index=False)
    e2.download_button("📥 Export CSV", csv_text, "risk_register.csv", "text/csv")


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: STATEMENT OF APPLICABILITY
# ═══════════════════════════════════════════════════════════════════════════
elif page == "📑 Statement of Applicability":
    st.title("Statement of Applicability (SoA)")
    st.caption("ISO/IEC 27001:2022 Annex A — 93 controls across 4 domains")
    controls = st.session_state.controls
    risks = get_active_risks()

    # Summary KPIs
    soa = get_soa_summary()
    ds = get_domain_stats()
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total", soa["total"])
    k2.metric("Applicable", soa["applicable"])
    k3.metric("Implemented", soa["implemented"])
    k4.metric("Planned", soa["planned"])
    k5.metric("Not applicable", soa["not_applicable"])

    # Domain progress
    st.subheader("Implementation by Domain")
    for domain, stats in ds.items():
        pct = round(stats["implemented"] / stats["applicable"] * 100) if stats["applicable"] else 0
        st.markdown(f"**{domain}** — {stats['implemented']}/{stats['applicable']} ({pct}%)")
        st.progress(pct / 100)

    st.divider()

    tab_all, tab_critical = st.tabs(["All Controls", "Critical Controls"])

    # ── TAB: All Controls ────────────────────────────────────────────────
    with tab_all:
        f1, f2 = st.columns(2)
        dom_filter = f1.selectbox("Domain", ["All", "Organisational", "People", "Physical", "Technological"])
        stat_filter = f2.selectbox("Status", ["All", "Implemented", "Planned", "Not Applicable"])

        filtered = controls
        if dom_filter != "All":
            filtered = [c for c in filtered if c["domain"] == dom_filter]
        if stat_filter != "All":
            filtered = [c for c in filtered if c["status"] == stat_filter]

        st.subheader(f"Controls ({len(filtered)})")
        for cidx, c in enumerate(filtered):
            global_idx = next(i for i, ctrl in enumerate(controls) if ctrl["id"] == c["id"])
            linked = ", ".join(c.get("linked_risks", [])) or "—"
            with st.expander(f"{c['id']} — {c['title']}"):
                # Display info
                st.markdown(f"**Domain:** {c['domain']} · **Status:** {status_badge(c['status'])} · **Linked Risks:** {linked}", unsafe_allow_html=True)

                # Edit fields
                st.markdown("**Edit Control Details**")
                e1, e2 = st.columns(2)
                new_status = e1.selectbox("Status", ["Implemented", "Planned", "Not Applicable"],
                                           index=["Implemented","Planned","Not Applicable"].index(c["status"]),
                                           key=f"soa_s_{global_idx}")
                new_applicable = e2.checkbox("Applicable", value=c.get("applicable", True), key=f"soa_a_{global_idx}")

                new_objective = st.text_area("Control Objective / Description",
                                              c.get("objective", ""), height=68, key=f"soa_obj_{global_idx}")
                new_justification = st.text_area("Justification for Inclusion / Exclusion",
                                                  c.get("justification", ""), height=68, key=f"soa_j_{global_idx}")
                new_evidence = st.text_input("Evidence / Artefact Reference",
                                              c.get("evidence", ""), key=f"soa_e_{global_idx}")

                if st.button("Save", key=f"soa_save_{global_idx}"):
                    controls[global_idx]["status"] = new_status
                    controls[global_idx]["applicable"] = new_applicable
                    controls[global_idx]["objective"] = new_objective
                    controls[global_idx]["justification"] = new_justification
                    controls[global_idx]["evidence"] = new_evidence
                    st.success(f"{c['id']} updated!")
                    st.rerun()

    # ── TAB: Critical Controls ───────────────────────────────────────────
    with tab_critical:
        st.subheader("Primary Control per Risk — 8 Risks × Critical Annex A Control")
        st.caption("The single most important ISO 27001:2022 Annex A control selected for each identified risk.")

        # Build primary control mapping: first control in each risk's control list
        for r in risks:
            ctrl_ids = r.get("controls", [])
            primary_id = ctrl_ids[0] if ctrl_ids else None
            primary_ctrl = next((ctrl for ctrl in controls if ctrl["id"] == primary_id), None) if primary_id else None

            with st.expander(f"{r['id']}: {r['title']} — Score: {r['inherent_score']} ({r['inherent_level']})"):
                rc1, rc2 = st.columns(2)
                with rc1:
                    st.markdown(f"**Asset Affected:** {r['asset_category']}")
                    st.markdown(f"**Threat:** {r['threat_description']}")
                    st.markdown(f"**Vulnerability:** {r['vulnerability']}")
                with rc2:
                    if primary_ctrl:
                        st.markdown(f"**Primary Control:** {primary_ctrl['id']} — {primary_ctrl['title']}")
                        st.markdown(f"**Domain:** {primary_ctrl['domain']} · **Status:** {status_badge(primary_ctrl['status'])}", unsafe_allow_html=True)
                    else:
                        st.warning("No control assigned to this risk.")

                # Why this control was selected
                st.markdown("**Why This Control Was Selected for This Risk:**")
                if primary_ctrl and primary_ctrl.get("justification"):
                    st.markdown(primary_ctrl["justification"])
                else:
                    # Auto-generate based on risk and control mapping
                    reasons = {
                        "RK-001": "A.5.15 (Access Control) directly addresses the root cause — inadequate access control mechanisms and lack of least-privilege enforcement. It is the foundational control for preventing unauthorised access to customer data repositories.",
                        "RK-002": "A.7.9 (Security of Assets Off-Premises) specifically covers assets taken outside organisational premises, addressing the physical theft/loss risk to laptops and portable devices.",
                        "RK-003": "A.6.3 (Information Security Awareness, Education and Training) targets the human factor — the primary attack vector for phishing. Trained users are the strongest defence against social engineering.",
                        "RK-004": "A.8.7 (Protection Against Malware) directly counters malware/ransomware by deploying EDR solutions that detect, block, and respond to malicious software execution on endpoints.",
                        "RK-005": "A.8.8 (Management of Technical Vulnerabilities) addresses the root cause — unpatched systems with known CVEs. Proactive vulnerability management closes exploit paths before attackers can use them.",
                        "RK-006": "A.5.16 (Identity Management) controls who can access the system by managing user identities and lifecycle, preventing unauthorised or excessive access to sensitive data.",
                        "RK-007": "A.5.23 (Information Security for Use of Cloud Services) provides governance and security controls specifically designed for cloud environments, addressing misconfiguration and unauthorised access risks.",
                        "RK-008": "A.5.29 (Information Security During Disruption) ensures security controls remain operational during service disruptions, maintaining protection of critical infrastructure under stress.",
                    }
                    st.markdown(reasons.get(r["id"], f"This control was selected to mitigate the {r['inherent_level'].lower()}-rated risk of {r['title'].lower()}."))

                # All controls for this risk
                if len(ctrl_ids) > 1:
                    st.markdown(f"**All Assigned Controls ({len(ctrl_ids)}):**")
                    for cid in ctrl_ids:
                        ctrl = next((x for x in controls if x["id"] == cid), None)
                        if ctrl:
                            st.markdown(f"• {ctrl['id']} — {ctrl['title']} [{ctrl['status']}]")


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: TREATMENT PLANS
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🛠️ Treatment Plans":
    st.title("Risk Treatment Plans")
    st.caption("ISO/IEC 27001:2022 Clause 6.1.3 — Risk Treatment")
    risks = get_active_risks()

    st.markdown("**Treatment Options:** MODIFY · ACCEPT · AVOID · TRANSFER")

    # Summary
    inh_total = sum(r["inherent_score"] for r in risks)
    res_total = sum(r["residual_score"] for r in risks)
    st.metric("Total risk reduction", f"{inh_total} → {res_total} ({inh_total - res_total} points)")

    for idx, r in enumerate(risks):
        with st.expander(f"{r['id']}: {r['title']}"):
            st.markdown(f"{badge(r['inherent_level'], r['inherent_score'])} → {badge(r['residual_level'], r['residual_score'])}", unsafe_allow_html=True)
            st.markdown(f"**Owner:** {r['owner']} · **Treatment:** {r.get('treatment_option','MODIFY')} · **Status:** {r['status']}", unsafe_allow_html=True)
            st.markdown(f"**Timeline:** {r.get('start_date','')} → {r.get('target_date','')}")

            if r.get("treatment_actions"):
                st.markdown("**Treatment actions:**")
                for i, action in enumerate(r["treatment_actions"], 1):
                    st.markdown(f"{i}. {action}")

            if r.get("success_metric"):
                st.info(f"**Success metric:** {r['success_metric']}")

            # ── Evidence / Implementation Proof ──────────────────────────────
            st.markdown("---")
            st.markdown("**Upload Implementation Evidence**")
            st.caption("Upload screenshots, documents, configs, or any files proving this treatment has been implemented.")

            rid = r["id"]
            if rid not in st.session_state.treatment_uploads:
                st.session_state.treatment_uploads[rid] = []

            uploaded_files = st.file_uploader(
                "Choose files",
                type=None,
                accept_multiple_files=True,
                key=f"upload_{rid}",
                label_visibility="collapsed",
            )

            if uploaded_files:
                existing_names = {f["name"] for f in st.session_state.treatment_uploads[rid]}
                for uf in uploaded_files:
                    if uf.name not in existing_names:
                        file_bytes = uf.read()
                        st.session_state.treatment_uploads[rid].append({
                            "name": uf.name,
                            "type": uf.type or "application/octet-stream",
                            "size": len(file_bytes),
                            "data": file_bytes,
                        })

            uploads = st.session_state.treatment_uploads[rid]
            if uploads:
                st.markdown(f"**{len(uploads)} file(s) uploaded:**")
                for uidx, u in enumerate(uploads):
                    col_a, col_b = st.columns([0.85, 0.15])
                    with col_a:
                        st.caption(f"{u['name']} ({u['type']}, {u['size']:,} bytes)")
                    with col_b:
                        if st.button("Remove", key=f"rm_{rid}_{uidx}"):
                            st.session_state.treatment_uploads[rid].pop(uidx)
                            st.rerun()

                    # Preview images
                    if u["type"].startswith("image/"):
                        st.image(u["data"], caption=u["name"], use_container_width=True)
                    else:
                        st.download_button(
                            label=f"Download {u['name']}",
                            data=u["data"],
                            file_name=u["name"],
                            mime=u["type"],
                            key=f"dl_{rid}_{uidx}",
                        )

            # ── Edit ────────────────────────────────────────────────────────
            st.markdown("---")
            tp1, tp2 = st.columns(2)
            new_opt = tp1.selectbox("Treatment", ["MODIFY", "ACCEPT", "AVOID", "TRANSFER"],
                                     index=["MODIFY","ACCEPT","AVOID","TRANSFER"].index(r.get("treatment_option","MODIFY")),
                                     key=f"tpo_{idx}")
            new_st = tp2.selectbox("Status", ["Planned", "In Progress", "Implemented"],
                                    index=["Planned","In Progress","Implemented"].index(r["status"]),
                                    key=f"tps_{idx}")
            new_actions = st.text_area("Actions (one per line)",
                                       "\n".join(r.get("treatment_actions",[])), key=f"tpa_{idx}", height=100)
            new_metric = st.text_input("Success metric", r.get("success_metric",""), key=f"tpm_{idx}")
            if st.button("Save", key=f"tp_save_{idx}"):
                risks[idx]["treatment_option"] = new_opt
                risks[idx]["status"] = new_st
                risks[idx]["treatment_actions"] = [a.strip() for a in new_actions.split("\n") if a.strip()]
                risks[idx]["success_metric"] = new_metric
                st.success("Updated!")
                st.rerun()

    # Visual
    st.divider()
    ids = [r["id"] for r in risks]
    fig = go.Figure()
    fig.add_trace(go.Bar(name="Inherent", x=ids, y=[r["inherent_score"] for r in risks], marker_color="#e74c3c"))
    fig.add_trace(go.Bar(name="Residual", x=ids, y=[r["residual_score"] for r in risks], marker_color="#27ae60"))
    fig.add_trace(go.Scatter(name="Reduction", x=ids,
                             y=[r["inherent_score"] - r["residual_score"] for r in risks],
                             mode="lines+markers", marker_color="#6c5ce7", yaxis="y2"))
    fig.update_layout(
        barmode="group", height=350, margin=dict(t=20, b=40),
        yaxis_title="Risk score",
        yaxis2=dict(title="Points reduced", overlaying="y", side="right"),
        legend=dict(orientation="h", y=1.12),
    )
    st.plotly_chart(fig, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════
# PAGE: SCENARIO SANDBOX
# ═══════════════════════════════════════════════════════════════════════════
elif page == "🧪 Scenario Sandbox":
    st.title("Scenario Sandbox")
    st.caption("Create custom risk scenarios and get AI-powered control recommendations.")

    with st.form("sandbox"):
        st.subheader("Define a risk scenario")
        s1, s2 = st.columns(2)
        s_title = s1.text_input("Risk title", "Unauthorised access to HR database")
        s_asset = s2.text_input("Asset", "Employee Records Database")
        s_threat = s1.text_area("Threat", "External attacker exploits weak credentials", height=80)
        s_vuln = s2.text_area("Vulnerability", "No MFA on database access; shared admin accounts", height=80)
        s3, s4 = st.columns(2)
        s_l = s3.slider("Likelihood", 1, 5, 3)
        s_i = s4.slider("Impact", 1, 5, 4)
        submitted = st.form_submit_button("Assess scenario", type="primary")

    if submitted:
        score = s_l * s_i
        level = calc_risk_level(score)

        st.divider()
        st.subheader("Assessment Result")
        r1, r2, r3, r4 = st.columns(4)
        r1.metric("Score", score)
        r2.metric("Level", level)
        r3.metric("Likelihood", LIKELIHOOD_SCALE[s_l]["rating"])
        r4.metric("Impact", IMPACT_SCALE[s_i]["rating"])

        st.markdown(f"### {badge(level, score)}", unsafe_allow_html=True)

        # Recommendations
        st.subheader("Recommended Annex A Controls & Treatment Actions")
        with st.spinner("Analyzing..."):
            recs, err = get_ai_control_recommendations(
                st.session_state.api_key, st.session_state.api_base, st.session_state.api_model,
                s_title, s_asset, s_threat, s_vuln, score, level)
            if err:
                st.info(f"Smart rule-based analysis used. ({err})")
            for rec in recs:
                actions = rec.get('treatment_actions', [])
                with st.expander(f"**{rec['id']}** {rec['title']} — `{rec.get('priority','')}`"):
                    st.caption(f"_{rec.get('reason','')}_")
                    if actions:
                        st.markdown("**Treatment Actions:**")
                        for action in actions:
                            st.markdown(f"• {action}")
                    else:
                        st.caption("No treatment actions available.")

        # Mini heatmap showing scenario position
        st.subheader("Risk Heat Map Position")
        z = [[li * ii for ii in range(1, 6)] for li in range(1, 6)]
        annot = []
        for row_i, li in enumerate(range(1, 6)):
            for col_i, ii in enumerate(range(1, 6)):
                sc = li * ii
                bold = "★ " if li == s_l and ii == s_i else ""
                annot.append(dict(x=col_i, y=row_i, text=f"{bold}{sc}", showarrow=False,
                                  font=dict(size=12, color="white", family="monospace")))
        colorscale = [[0,"#27ae60"],[0.16,"#27ae60"],[0.20,"#f39c12"],[0.36,"#f39c12"],[0.40,"#e67e22"],[0.56,"#e67e22"],[0.60,"#e74c3c"],[1,"#e74c3c"]]
        fig = go.Figure(data=go.Heatmap(z=z, colorscale=colorscale, showscale=False,
            x=["Negligible","Minor","Moderate","Major","Critical"],
            y=["Rare","Unlikely","Possible","Likely","Almost Certain"]))
        fig.update_layout(annotations=annot, height=350, margin=dict(t=20,b=50,l=100,r=20),
                          xaxis_title="Impact", yaxis_title="Likelihood")
        st.plotly_chart(fig, use_container_width=True)

        # Add to register option
        if st.button("➕ Add this scenario to the Risk Register"):
            new_id = f"RK-{len(get_active_risks())+1:03d}"
            get_active_risks().append({
                "id": new_id, "title": s_title, "asset_category": s_asset,
                "threat_description": s_threat, "vulnerability": s_vuln,
                "likelihood": s_l, "impact": s_i,
                "inherent_score": score, "inherent_level": level,
                "controls": [r["id"] for r in recs[:5]],
                "control_category": "AI-recommended",
                "residual_likelihood": max(1, s_l - 1), "residual_impact": max(1, s_i - 1),
                "residual_score": max(1, s_l - 1) * max(1, s_i - 1),
                "residual_level": calc_risk_level(max(1, s_l - 1) * max(1, s_i - 1)),
                "treatment_option": "MODIFY", "treatment_actions": [],
                "owner": "TBD", "start_date": "", "target_date": "",
                "status": "Planned", "success_metric": "",
            })
            st.success(f"Scenario added as {new_id}!")
            st.rerun()
