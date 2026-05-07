import pandas as pd
from models import SonarReport, Issues, SBOMReport, Vulnerability, ZAPReport, ZAPAlert, SonarIssueDetail
from bs4 import BeautifulSoup


def parse_sonar_excel(path: str) -> SonarReport:
    xls = pd.ExcelFile(path)

    print("Available sheets:", xls.sheet_names)

    # Explicitly read correct sheets
    if "Issues" not in xls.sheet_names:
        raise ValueError("Issues sheet not found in Sonar report")

    if "Metrics" not in xls.sheet_names:
        raise ValueError("Metrics sheet not found in Sonar report")

    issues_df = pd.read_excel(xls, "Issues")
    metrics_df = pd.read_excel(xls, "Metrics")

    # Normalize column names
    issues_df.columns = [c.lower() for c in issues_df.columns]
    metrics_df.columns = [c.lower() for c in metrics_df.columns]

    # Detect columns dynamically
    rule_col = next((c for c in issues_df.columns if "rule" in c), None)
    type_col = next((c for c in issues_df.columns if "type" in c), None)
    severity_col = next((c for c in issues_df.columns if "severity" in c), None)
    message_col = next((c for c in issues_df.columns if "message" in c), None)
    line_col = next((c for c in issues_df.columns if "line" in c), None)
    file_col = next((c for c in issues_df.columns if "file" in c), None)

    # ---- Metrics ----
    if "coverage" not in metrics_df.columns:
        raise ValueError(f"Coverage column not found. Found: {metrics_df.columns}")

    if "duplicated_lines_density" not in metrics_df.columns:
        raise ValueError(f"Duplication column not found. Found: {metrics_df.columns}")

    if "ncloc" not in metrics_df.columns:
        raise ValueError(f"NCLOC column not found. Found: {metrics_df.columns}")

    # Ensure numeric types
    metrics_df["coverage"] = pd.to_numeric(metrics_df["coverage"], errors="coerce").fillna(0)
    metrics_df["duplicated_lines_density"] = pd.to_numeric(metrics_df["duplicated_lines_density"], errors="coerce").fillna(0)
    metrics_df["ncloc"] = pd.to_numeric(metrics_df["ncloc"], errors="coerce").fillna(0)

    total_lines = metrics_df["ncloc"].sum()

    # Weighted project coverage
    if total_lines > 0:
        coverage = (
            (metrics_df["coverage"] * metrics_df["ncloc"]).sum()
            / total_lines
        )
    else:
        coverage = 0.0

    # Duplication can safely be averaged
    duplication = float(metrics_df["duplicated_lines_density"].mean())

    # ---- Issues ----
    def count(issue_type, severity):
        return len(
            issues_df[
                (issues_df["type"] == issue_type) &
                (issues_df["severity"] == severity)
            ]
        )

    issue_details = []

    for _, row in issues_df.iterrows():

        raw_file = str(row.get(file_col, ""))

        # remove project prefix like "Netraa_apm-service_uat:"
        if ":" in raw_file:
            file_path = raw_file.split(":", 1)[1]
        else:
            file_path = raw_file

        issue_details.append(
            SonarIssueDetail(
                rule_name=str(row.get(rule_col, "")),
                type=str(row.get(type_col, "")),
                severity=str(row.get(severity_col, "")),
                file_path=file_path,
                description=str(row.get(message_col, "")),
                line=int(row.get(line_col)) if row.get(line_col) else None
            )
        )

    return SonarReport(
        quality_gate_status="OK",
        coverage=coverage,
        duplication=duplication,
        reliability_rating="C",
        security_rating="B",
        issues=Issues(
            blocker_bugs=count("BUG", "BLOCKER"),
            critical_bugs=count("BUG", "CRITICAL"),
            major_bugs=count("BUG", "MAJOR"),
            blocker_vulnerabilities=count("VULNERABILITY", "BLOCKER"),
            critical_vulnerabilities=count("VULNERABILITY", "CRITICAL"),
            major_vulnerabilities=count("VULNERABILITY", "MAJOR"),
            blocker_code_smells=count("CODE_SMELL", "BLOCKER"),
            critical_code_smells=count("CODE_SMELL", "CRITICAL"),
            major_code_smells=count("CODE_SMELL", "MAJOR"),
        ),
        issue_details=issue_details
    )


def parse_sbom_excel(path: str) -> SBOMReport:
    xls = pd.ExcelFile(path)
    print("SBOM Sheets:", xls.sheet_names)

    # Prefer Vulnerability Details sheet
    if "Vulnerability Details" in xls.sheet_names:
        df = pd.read_excel(xls, "Vulnerability Details", header=2)
    else:
        df = pd.read_excel(xls, xls.sheet_names[0], header=2)

    # Normalize column names
    df.columns = [str(c).lower().strip() for c in df.columns]
    print("SBOM Columns:", df.columns)

    # Required columns detection (flexible)
    severity_col = next((c for c in df.columns if "severity" in c), None)
    version_col = next((c for c in df.columns if "version" == c), None)
    fixed_version_col = next((c for c in df.columns if "fixed version" in c), None)
    vuln_id_col = next((c for c in df.columns if "vulnerability id" in c), None)

    if severity_col is None:
        raise ValueError(f"Severity column not found. Columns: {df.columns}")

    vulnerabilities = []

    for _, row in df.iterrows():
        severity = str(row.get(severity_col, "")).upper().strip()

        if severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            vulnerabilities.append(
                Vulnerability(
                    component=str(row.get("component name", "")).strip(),
                    version=str(row.get(version_col, "")).strip(),
                    fixed_version=str(row.get(fixed_version_col, "")).strip(),
                    vulnerability_id=str(row.get(vuln_id_col, "")).strip(),
                    severity=severity,
                )
            )

    # Severity counts
    critical_count = len([v for v in vulnerabilities if v.severity == "CRITICAL"])
    high_count = len([v for v in vulnerabilities if v.severity == "HIGH"])
    medium_count = len([v for v in vulnerabilities if v.severity == "MEDIUM"])
    low_count = len([v for v in vulnerabilities if v.severity == "LOW"])

    return SBOMReport(
        critical_vulnerabilities=critical_count,
        high_vulnerabilities=high_count,
        medium_vulnerabilities=medium_count,
        low_vulnerabilities=low_count,
        vulnerabilities=vulnerabilities
    )


def parse_zap_html(path: str) -> ZAPReport:
    with open(path, "r", encoding="utf-8") as f:
        soup = BeautifulSoup(f, "html.parser")

    # =========================
    # Extract Risk Summary
    # =========================
    summary_table = soup.find("table", {"class": "summary"})
    rows = summary_table.find_all("tr")

    high = medium = low = info = 0

    for row in rows:
        cols = row.find_all("div")
        if len(cols) == 2:
            level = cols[0].text.strip().lower()
            count = int(cols[1].text.strip())

            if level == "high":
                high = count
            elif level == "medium":
                medium = count
            elif level == "low":
                low = count
            elif level == "informational":
                info = count

    # =========================
    # Extract Alert Details
    # =========================
    alerts_table = soup.find("table", {"class": "alerts"})
    alerts = []

    if alerts_table:
        rows = alerts_table.find_all("tr")[1:]
        for row in rows:
            cols = row.find_all("td")
            if len(cols) >= 3:
                alerts.append(
                    ZAPAlert(
                        name=cols[0].text.strip(),
                        risk=cols[1].text.strip(),
                        instances=cols[2].text.strip()
                    )
                )

    return ZAPReport(
        high=high,
        medium=medium,
        low=low,
        info=info,
        alerts=alerts
    )