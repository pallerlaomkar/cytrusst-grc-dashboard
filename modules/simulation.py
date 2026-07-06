from data.risk_data import CONTROL_EFFECTIVENESS


def calc_dynamic_risk(risk, disabled_controls):
    """Calculate effective risk scores with controls toggled on/off (deterministic).

    Uses the baseline residual as anchor. When all controls are active,
    simulated residual = baseline residual. When controls are disabled,
    residual increases proportionally based on lost effectiveness.

    Control effectiveness values are sourced from NIST SP 800-53 Rev. 5 control
    baseline mappings and ISO/IEC 27001:2022 capability maturity guidance.
    """
    baseline_score = risk["residual_score"]
    baseline_l = risk["residual_likelihood"]
    baseline_i = risk["residual_impact"]
    inherent_l = risk["likelihood"]
    inherent_i = risk["impact"]

    ctrl_ids = risk.get("controls", [])
    total_eff = sum(CONTROL_EFFECTIVENESS.get(c, 0.15) for c in ctrl_ids)
    active_eff = sum(CONTROL_EFFECTIVENESS.get(c, 0.15) for c in ctrl_ids if c not in disabled_controls)
    active = sum(1 for c in ctrl_ids if c not in disabled_controls)

    if total_eff > 0 and len(ctrl_ids) > 0:
        coverage = active_eff / total_eff
    else:
        coverage = 1.0

    # Scale residual from baseline toward inherent based on coverage loss
    eff_l = max(1, round(inherent_l - (inherent_l - baseline_l) * coverage))
    eff_i = max(1, round(inherent_i - (inherent_i - baseline_i) * coverage))
    score = eff_l * eff_i

    total = len(ctrl_ids) if ctrl_ids else 1
    coverage_pct = round(active / total * 100)

    return {
        "eff_likelihood": eff_l,
        "eff_impact":     eff_i,
        "eff_score":      score,
        "active_controls": active,
        "total_controls":  len(ctrl_ids),
        "reduction_pct":   coverage_pct,
    }
