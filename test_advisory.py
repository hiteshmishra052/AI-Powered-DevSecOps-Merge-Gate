import sys
import os
from models import MergeRequest, SonarReport, Issues, SBOMReport, ZAPReport, EnterprisePolicy, Decision
from ai_advisory_engine import generate_ai_advisory

def test():
    print("Testing AI Advisory Engine...")
    
    # Mock data
    sonar = SonarReport(
        quality_gate_status="OK",
        coverage=0,
        duplication=15.6,
        reliability_rating="A",
        security_rating="A",
        issues=Issues(
            blocker_bugs=0, critical_bugs=0, major_bugs=0,
            blocker_vulnerabilities=0, critical_vulnerabilities=0, major_vulnerabilities=0,
            blocker_code_smells=5, critical_code_smells=10, major_code_smells=20
        ),
        issue_details=[]
    )
    
    sbom = SBOMReport(
        critical_vulnerabilities=10,
        high_vulnerabilities=5,
        medium_vulnerabilities=0,
        low_vulnerabilities=0,
        vulnerabilities=[]
    )
    
    zap = ZAPReport(
        high=0, medium=5, low=0, info=0,
        alerts=[]
    )
    
    policy = EnterprisePolicy()
    
    request = MergeRequest(
        sonar=sonar,
        sbom=sbom,
        zap=zap,
        policy=policy
    )
    
    print("Pre-call check: Ready.")
    try:
        advisory = generate_ai_advisory(
            Decision.DO_NOT_MERGE, 
            sonar_risk=100.0, 
            sbom_risk=100.0, 
            zap_risk=50.0, 
            combined_risk=100.0, 
            request=request
        )
        print("Success! Advisory generated.")
        print(f"Items: {len(advisory.items)}")
        print(f"Decision: {advisory.merge_suggestion.suggested_decision}")
    except Exception as e:
        print(f"Caught top-level error: {e}")

if __name__ == "__main__":
    test()
