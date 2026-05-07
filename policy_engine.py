from models import MergeRequest, Decision


RATING_PENALTY = {
    "A": 0,
    "B": 5,
    "C": 15,
    "D": 30,
    "E": 50
}


# =========================
# SONAR RISK
# =========================
def calculate_sonar_risk(data: MergeRequest):
    sonar = data.sonar
    issues = sonar.issues

    score = 0
    score += issues.blocker_bugs * 30
    score += issues.critical_bugs * 15
    score += issues.major_bugs * 5
    score += max(0, 80 - sonar.coverage) * 1.5
    score += sonar.duplication * 1.2
    score += RATING_PENALTY.get(sonar.reliability_rating, 0)

    return min(score, 100)


# =========================
# SBOM RISK
# =========================
def calculate_sbom_risk(data: MergeRequest):
    sbom = data.sbom

    score = (
        sbom.critical_vulnerabilities * 100 +
        sbom.high_vulnerabilities * 40 +
        sbom.medium_vulnerabilities * 10 +
        sbom.low_vulnerabilities * 2
    )

    return min(score / 5, 100)


# =========================
# ZAP RISK
# =========================
def calculate_zap_risk(data: MergeRequest):
    zap = data.zap

    score = (
        zap.high * 100 +
        zap.medium * 40 +
        zap.low * 10
    )

    return min(score / 5, 100)

# =========================
# ENTERPRISE EVALUATION
# =========================
def evaluate_merge(data: MergeRequest):

    policy = data.policy
    reasons = []

    sonar_risk = calculate_sonar_risk(data)
    sbom_risk = calculate_sbom_risk(data)
    zap_risk = calculate_zap_risk(data)

    # =========================
    # HARD RULE: Critical SBOM
    # =========================
    seen = set()
    critical_vulns = []

    for v in data.sbom.vulnerabilities:
        if v.severity == "CRITICAL":
            key = (v.vulnerability_id, v.version)
            if key not in seen:
                seen.add(key)
                critical_vulns.append(v)

    if critical_vulns:
        reasons.append({
            "type": "SBOM",
            "policy": "No Critical SBOM Vulnerabilities Allowed",
            "violations": [
                {
                    "vulnerability_id": v.vulnerability_id,
                    "version": v.version,
                    "fixed_version": v.fixed_version,
                    "severity": v.severity
                }
                for v in critical_vulns
            ]
        })

        return Decision.DO_NOT_MERGE, sonar_risk, sbom_risk, zap_risk, 100.0, reasons

    # =========================
    # HARD RULE: High ZAP
    # =========================
    if data.zap.high > 0:

        high_alerts = [
            alert for alert in data.zap.alerts
            if alert.risk.lower() == "high"
        ]

        reasons.append({
            "type": "ZAP",
            "policy": "No High Severity DAST Issues Allowed",
            "violations": [
                {
                    "alert_name": alert.name,
                    "risk": alert.risk,
                    "instances": alert.instances
                }
                for alert in high_alerts
            ]
        })

        return Decision.DO_NOT_MERGE, sonar_risk, sbom_risk, zap_risk, 100.0, reasons

    # =========================
    # Medium ZAP threshold
    # =========================
    if data.zap.medium > policy.max_medium_dast:
        reasons.append({
            "type": "ZAP",
            "policy": "Medium DAST Issues Exceed Threshold",
            "count": data.zap.medium
        })

    # =========================
    # Weighted Risk
    # =========================
    combined_risk = (
        sonar_risk * 0.4 +
        sbom_risk * 0.3 +
        zap_risk * 0.3
    )

    if combined_risk < policy.risk_low:
        decision = Decision.MERGE
    elif combined_risk < policy.risk_medium:
        decision = Decision.REVIEW
    else:
        decision = Decision.DO_NOT_MERGE

    return decision, sonar_risk, sbom_risk, zap_risk, combined_risk, reasons