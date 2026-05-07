import requests
import json
from models import MergeRequest, AIAdvisoryItem, AIAdvisory, AIMergeDecision

OLLAMA_URL = "http://192.168.7.57:11434/api/generate"
MODEL = "qwen2.5:3b"

def should_invoke_ai(decision, combined_risk, request: MergeRequest):
    return True # Force for now to fix visibility

def prepare_grouped_payload(request: MergeRequest):
    payload = []
    issues = request.sonar.issues
    
    # SONAR
    s_blockers = issues.blocker_bugs + issues.blocker_vulnerabilities + issues.blocker_code_smells
    if s_blockers > 0:
        payload.append({"category": "SONAR", "title": "Blocker Issues", "severity": "BLOCKER", "occurrences": s_blockers})
    
    s_criticals = issues.critical_bugs + issues.critical_vulnerabilities + issues.critical_code_smells
    if s_criticals > 0:
        payload.append({"category": "SONAR", "title": "Critical Issues", "severity": "CRITICAL", "occurrences": s_criticals})
    
    if request.sonar.coverage < 50:
        payload.append({"category": "SONAR", "title": f"Coverage Gap ({request.sonar.coverage}%)", "severity": "CRITICAL", "occurrences": 1})

    # SBOM
    if request.sbom.critical_vulnerabilities > 0:
        payload.append({"category": "SBOM", "title": "Critical Vulns", "severity": "CRITICAL", "occurrences": request.sbom.critical_vulnerabilities})
    if request.sbom.high_vulnerabilities > 0:
        payload.append({"category": "SBOM", "title": "High Vulns", "severity": "HIGH", "occurrences": request.sbom.high_vulnerabilities})

    # ZAP
    if request.zap.medium > 2:
        payload.append({"category": "ZAP", "title": "Medium DAST", "severity": "MEDIUM", "occurrences": request.zap.medium})

    return payload

def call_llm(grouped_payload, request: MergeRequest, combined_risk):
    prompt = f"""
Analyze these DevSecOps issues for a merge request. Combined Risk: {combined_risk}%.
    
ISSUES:
{json.dumps(grouped_payload)}

FORMAT:
{{
  "items": [
    {{
      "category": "...", "title": "...", "severity": "...", "occurrences": 1,
      "merge_impact": "BLOCK | REVIEW | IGNORE",
      "reasoning": "...", "remediation": "...", "confidence": 0.8
    }}
  ],
  "merge_suggestion": {{
    "suggested_decision": "DO_NOT_MERGE | REVIEW | MERGE",
    "overall_reasoning": "...",
    "sonar_analysis": "Summary of Sonar findings",
    "sbom_analysis": "Summary of SBOM findings",
    "zap_analysis": "Summary of ZAP findings"
  }}
}}
"""
    try:
        response = requests.post(OLLAMA_URL, json={"model": MODEL, "prompt": prompt, "stream": False}, timeout=120)
        response.raise_for_status()
        return json.loads(response.json().get("response", "{}"))
    except Exception as e:
        print(f"DEBUG: LLM Error: {e}")
        return {}

def generate_ai_advisory(decision, sonar_risk, sbom_risk, zap_risk, combined_risk, request: MergeRequest):
    grouped = prepare_grouped_payload(request)
    if not grouped: return AIAdvisory(invoked=False, items=[])
    
    ai_output = call_llm(grouped, request, combined_risk)
    
    items = []
    for i, item in enumerate(ai_output.get("items", [])):
        source = grouped[i] if i < len(grouped) else {}
        items.append(AIAdvisoryItem(
            category=item.get("category", source.get("category", "N/A")),
            title=item.get("title", source.get("title", "Insight")),
            severity=item.get("severity", source.get("severity", "MEDIUM")),
            occurrences=item.get("occurrences", source.get("occurrences", 1)),
            merge_impact=item.get("merge_impact", "REVIEW"),
            reasoning=item.get("reasoning", ""),
            remediation=item.get("remediation", ""),
            confidence=0.8
        ))
    
    ms = ai_output.get("merge_suggestion", {})
    return AIAdvisory(
        invoked=True,
        items=items,
        merge_suggestion=AIMergeDecision(
            suggested_decision=ms.get("suggested_decision", "REVIEW"),
            overall_reasoning=ms.get("overall_reasoning", "Analysis based on provided metrics."),
            sonar_analysis=ms.get("sonar_analysis", "N/A"),
            sbom_analysis=ms.get("sbom_analysis", "N/A"),
            zap_analysis=ms.get("zap_analysis", "N/A"),
            confidence=0.8
        )
    )