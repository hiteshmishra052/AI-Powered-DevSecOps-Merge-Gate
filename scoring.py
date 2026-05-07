from models import MergeRequest


RATING_PENALTY = {
    "A": 0,
    "B": 5,
    "C": 10,
    "D": 20,
    "E": 35
}


def calculate_risk_score(data: MergeRequest) -> float:
    score = 0

    issues = data.sonar.issues

    score += issues.blocker_bugs * 30
    score += issues.critical_bugs * 15
    score += issues.major_bugs * 5

    score += issues.blocker_code_smells * 8
    score += issues.critical_code_smells * 2
    score += issues.major_code_smells * 0.5

    score += max(0, 80 - data.sonar.coverage) * 1.5
    score += data.sonar.duplication * 1.2
    score += RATING_PENALTY.get(data.sonar.reliability_rating, 0)

    score += data.sbom.critical_vulnerabilities * 40
    score += data.sbom.high_vulnerabilities * 20
    score += data.sbom.medium_vulnerabilities * 10
    score += data.sbom.low_vulnerabilities * 3

    return round(score, 2)


def calculate_confidence(risk_score: float) -> float:
    confidence = max(0.0, 1 - (risk_score / 200))
    return round(confidence, 2)

