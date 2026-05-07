from models import Decision


def determine_decision(risk_score: float, violations: list):
    if violations:
        return Decision.DO_NOT_MERGE, "CRITICAL"

    if risk_score < 40:
        return Decision.MERGE, "LOW"

    if risk_score < 80:
        return Decision.REVIEW, "MEDIUM"

    return Decision.DO_NOT_MERGE, "HIGH"
