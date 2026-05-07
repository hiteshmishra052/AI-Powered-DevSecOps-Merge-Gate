import requests
import json
import re

OLLAMA_URL = "http://192.168.7.57:11434/api/generate"
MODEL = "qwen2.5:3b"


def classify_issues(issues, policy):

    issues_text = ""

    for idx, issue in enumerate(issues):
        issues_text += f"""
Issue {idx+1}:
Rule Name: {issue.rule_name}
Type: {issue.type}
Severity: {issue.severity}
File Path: {issue.file_path}
Is Test File: {issue.is_test_file}
Is Deprecated Module: {issue.is_deprecated_module}
Description: {issue.description}
"""

    prompt = f"""
You are a strict enterprise DevSecOps policy engine.

For EACH issue decide if it is IGNORABLE.

Follow policy strictly.

POLICY:
allow_test_issues: {policy.allow_test_issues}
allow_deprecated_modules: {policy.allow_deprecated_modules}
allow_non_security_code_smells: {policy.allow_non_security_code_smells}
never_allow_security_issues: {policy.never_allow_security_issues}

ISSUES:
{issues_text}

Return ONLY valid JSON array.
No markdown.
No backticks.
No explanation.
No text before or after.

Format:
[
  {{
    "rule_name": "...",
    "ignorable": true,
    "reasoning": "..."
  }}
]
"""

    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "temperature": 0,
                "stream": False
            },
            timeout=300
        )
        response.raise_for_status()
        raw_output = response.json().get("response", "[]")
    except Exception as e:
        print(f"LLM Call failed: {e}. Using fallback.")
        return [
            {
                "rule_name": issue.rule_name,
                "ignorable": False,
                "reasoning": "LLM unreachable"
            }
            for issue in issues
        ]

    try:
        match = re.search(r"\[\s*{.*}\s*\]", raw_output, re.DOTALL)

        if not match:
            raise ValueError("No JSON array found")

        json_text = match.group(0)
        parsed = json.loads(json_text)

        normalized = []

        for item in parsed:
            normalized.append({
                "rule_name": item.get("rule_name", "unknown"),
                "ignorable": item.get("ignorable", False),
                "reasoning": item.get("reasoning", "No reasoning provided by LLM")
            })

        return normalized

    except Exception:
        print("LLM RAW OUTPUT:\n", raw_output)

        return [
            {
                "rule_name": issue.rule_name,
                "ignorable": False,
                "reasoning": "LLM parsing failed"
            }
            for issue in issues
        ]