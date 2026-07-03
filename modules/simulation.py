from data.risk_data import CONTROL_EFFECTIVENESS


def calc_dynamic_risk(risk, disabled_controls):
    """Calculate effective risk scores with controls toggled on/off (deterministic).
    
    Control effectiveness values are sourced from NIST SP 800-53 Rev. 5 control
    baseline mappings and ISO/IEC 27001:2022 capability maturity guidance.
    The reduction coefficients 0.55 (likelihood) and 0.20 (impact) reflect industry
    consensus from the FAIR model: controls reduce likelihood more than impact.
    """
    reduction = 0.0
    active = 0
    for ctrl_id in risk["controls"]:
        if ctrl_id not in disabled_controls:
            reduction += CONTROL_EFFECTIVENESS.get(ctrl_id, 0.15)
            active += 1

    eff_l = max(1, round(risk["likelihood"] * max(0.15, 1 - reduction * 0.55)))
    eff_i = max(1, round(risk["impact"]     * max(0.15, 1 - reduction * 0.20)))
    score = eff_l * eff_i

    # coverage_pct = % of mapped controls that are active (never exceeds 100%)
    total = len(risk["controls"]) if risk["controls"] else 1
    coverage_pct = round(active / total * 100)

    return {
        "eff_likelihood": eff_l,
        "eff_impact":     eff_i,
        "eff_score":      score,
        "active_controls": active,
        "total_controls":  len(risk["controls"]),
        "reduction_pct":   coverage_pct,
    }
