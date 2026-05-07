from pydantic import BaseModel
from typing import List, Dict, Any
from enum import Enum


class Decision(str, Enum):
    MERGE = "MERGE"
    REVIEW = "REVIEW"
    DO_NOT_MERGE = "DO_NOT_MERGE"


# -----------------------
# Sonar Models
# -----------------------

class SonarIssueDetail(BaseModel):
    rule_name: str
    type: str
    severity: str
    file_path: str
    description: str
    line: int | None = None

class Issues(BaseModel):
    blocker_bugs: int
    critical_bugs: int
    major_bugs: int
    blocker_vulnerabilities: int
    critical_vulnerabilities: int
    major_vulnerabilities: int
    blocker_code_smells: int
    critical_code_smells: int
    major_code_smells: int


class SonarReport(BaseModel):
    quality_gate_status: str
    coverage: float
    duplication: float
    reliability_rating: str
    security_rating: str
    issues: Issues
    issue_details: List[SonarIssueDetail] = []

# -----------------------
# SBOM Model
# -----------------------


class Vulnerability(BaseModel):
    component: str
    version: str
    fixed_version: str
    vulnerability_id: str
    severity: str


class SBOMReport(BaseModel):
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    vulnerabilities: List[Vulnerability]

# ==============================
# ZAP MODELS
# ==============================

class ZAPAlert(BaseModel):
    name: str
    risk: str
    instances: str


class ZAPReport(BaseModel):
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    alerts: List[ZAPAlert] = []


# -----------------------
# Enterprise Policy
# -----------------------

class EnterprisePolicy(BaseModel):
    min_coverage: float = 70.0
    max_duplication: float = 25.0
    max_critical_bugs: int = 5
    max_high_vulns: int = 5
    max_medium_dast: int = 3
    risk_low: float = 40
    risk_medium: float = 80


# -----------------------
# Merge Request
# -----------------------

class MergeRequest(BaseModel):
    sonar: SonarReport
    sbom: SBOMReport
    zap: ZAPReport 
    policy: EnterprisePolicy


# ==============================
# AI Advisory Models
# ==============================

class AIAdvisoryItem(BaseModel):
    category: str
    title: str
    severity: str
    occurrences: int
    merge_impact: str
    reasoning: str
    remediation: str
    confidence: float


class AIMergeDecision(BaseModel):
    suggested_decision: str
    overall_reasoning: str
    sonar_analysis: str
    sbom_analysis: str
    zap_analysis: str
    confidence: float


class AIAdvisory(BaseModel):
    invoked: bool
    items: List[AIAdvisoryItem] = []
    merge_suggestion: AIMergeDecision | None = None


# -----------------------
# Merge Response
# -----------------------

class MergeResponse(BaseModel):
    ai_advisory: AIAdvisory | None = None
    decision: str
    combined_risk: float
    sonar_risk: float
    sbom_risk: float
    zap_risk: float
    summary: Dict[str, Any]
    reasons: List[Dict[str, Any]]
    sonar_issues: List[SonarIssueDetail] = []
    sbom_vulnerabilities: List[Vulnerability] = []
    zap_alerts: List[ZAPAlert] = []
