from fastapi import FastAPI, UploadFile, File, HTTPException
import shutil
import os
from ai_advisory_engine import generate_ai_advisory
from models import MergeResponse, EnterprisePolicy, MergeRequest, SonarIssueDetail
from parsers import parse_sonar_excel, parse_sbom_excel, parse_zap_html
from policy_engine import evaluate_merge

app = FastAPI(title="Enterprise DevSecOps Merge Gate")

@app.post("/analyze", response_model=MergeResponse)
async def analyze(
    sonar_file: UploadFile = File(...),
    sbom_file: UploadFile = File(...),
    zap_file: UploadFile = File(...)
):
    try:
        # Sanitize filenames to avoid directory traversal or missing folder errors
        sonar_filename = os.path.basename(sonar_file.filename)
        sbom_filename = os.path.basename(sbom_file.filename)
        zap_filename = os.path.basename(zap_file.filename)

        sonar_path = f"/tmp/{sonar_filename}"
        sbom_path = f"/tmp/{sbom_filename}"
        zap_path = f"/tmp/{zap_filename}"

        with open(sonar_path, "wb") as buffer:
            shutil.copyfileobj(sonar_file.file, buffer)

        with open(sbom_path, "wb") as buffer:
            shutil.copyfileobj(sbom_file.file, buffer)

        with open(zap_path, "wb") as buffer:
            shutil.copyfileobj(zap_file.file, buffer)

        sonar_data = parse_sonar_excel(sonar_path)
        sbom_data = parse_sbom_excel(sbom_path)
        zap_data = parse_zap_html(zap_path)

        policy = EnterprisePolicy()

        request = MergeRequest(
            sonar=sonar_data,
            sbom=sbom_data,
            zap=zap_data,
            policy=policy
        )

        decision, sonar_risk, sbom_risk, zap_risk, combined_risk, reasons = evaluate_merge(request)
        ai_advisory = generate_ai_advisory(decision, sonar_risk, sbom_risk, zap_risk, combined_risk, request)

        summary = {
            "sonar": {
                "coverage": sonar_data.coverage,
                "duplication": sonar_data.duplication,
                "critical_bugs": sonar_data.issues.critical_bugs
            },
            "sbom": {
                "critical": sbom_data.critical_vulnerabilities,
                "high": sbom_data.high_vulnerabilities,
                "medium": sbom_data.medium_vulnerabilities,
                "low": sbom_data.low_vulnerabilities
            },
            "zap": {
                "high": zap_data.high,
                "medium": zap_data.medium,
                "low": zap_data.low,
                "info": zap_data.info
            }
        }

        return MergeResponse(
            decision=decision,
            combined_risk=round(combined_risk, 2),
            sonar_risk=round(sonar_risk, 2),
            sbom_risk=round(sbom_risk, 2),
            zap_risk=round(zap_risk, 2),
            summary=summary,
            reasons=reasons,
            sonar_issues=sonar_data.issue_details,
            sbom_vulnerabilities=sbom_data.vulnerabilities,
            zap_alerts=zap_data.alerts,
            ai_advisory=ai_advisory
        )
    except Exception as e:
        import traceback
        error_msg = f"Analysis Error: {str(e)}\n{traceback.format_exc()}"
        print(error_msg)
        raise HTTPException(status_code=500, detail=error_msg)