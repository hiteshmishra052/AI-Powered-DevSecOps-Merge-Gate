from graphviz import Digraph


def generate_executive_clean():
    dot = Digraph("Enterprise DevSecOps Merge Gate")
    dot.attr(rankdir="TB", nodesep="0.8", ranksep="1.4", splines="spline")

    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fontname="Helvetica",
        fontsize="13",
        color="#1B2631",
        width="3"
    )

    # ================= INPUT =================
    with dot.subgraph(name="cluster_input") as c:
        c.attr(label="Input Layer", style="rounded,filled", color="#EAECEE")

        c.node("Developer", "Developer / CI Pipeline", fillcolor="#D6EAF8")
        c.node("API", "FastAPI Endpoint\n/analyze", fillcolor="#D6EAF8")

        c.edge("Developer", "API", label="Upload Reports")

    # ================= PARSING =================
    with dot.subgraph(name="cluster_processing") as c:
        c.attr(label="Report Processing Layer", style="rounded,filled", color="#F8F9F9")

        c.node("Sonar", "Parse Sonar Report\n(SAST)", fillcolor="#D6EAF8")
        c.node("SBOM", "Parse SBOM Report\n(SCA)", fillcolor="#D6EAF8")
        c.node("ZAP", "Parse ZAP Report\n(DAST)", fillcolor="#D6EAF8")

        c.node("MergeRequest", "Unified MergeRequest Model", fillcolor="#D6EAF8")

        c.edge("API", "Sonar")
        c.edge("API", "SBOM")
        c.edge("API", "ZAP")

        c.edge("Sonar", "MergeRequest")
        c.edge("SBOM", "MergeRequest")
        c.edge("ZAP", "MergeRequest")

    # ================= GOVERNANCE =================
    with dot.subgraph(name="cluster_governance") as c:
        c.attr(
            label="Enterprise Security Governance Engine",
            style="rounded,filled",
            color="#EBF5FB"
        )

        c.node("Policy", "Enterprise Policy Rules\n(Hard + Threshold)", fillcolor="#AED6F1")

        with c.subgraph() as s:
            s.attr(rank="same")
            s.node("SonarRisk", "SAST Risk Calculation", fillcolor="#D6EAF8")
            s.node("SBOMRisk", "SCA Risk Calculation", fillcolor="#D6EAF8")
            s.node("ZAPRisk", "DAST Risk Calculation", fillcolor="#D6EAF8")

        c.node("Weighted", "Weighted Risk Engine\n(40% / 30% / 30%)",
               fillcolor="#D6EAF8")

        c.node("Decision", "Governance Decision Engine\n(MERGE / REVIEW / BLOCK)",
               fillcolor="#A9DFBF",
               fontsize="14")

        c.edge("MergeRequest", "Policy")

        c.edge("Policy", "SonarRisk")
        c.edge("Policy", "SBOMRisk")
        c.edge("Policy", "ZAPRisk")

        c.edge("SonarRisk", "Weighted")
        c.edge("SBOMRisk", "Weighted")
        c.edge("ZAPRisk", "Weighted")

        c.edge("Weighted", "Decision")

    # ================= OUTPUT =================
    with dot.subgraph(name="cluster_output") as c:
        c.attr(label="Governance Output Layer", style="rounded,filled", color="#F2F4F4")

        c.node(
            "Response",
            "Executive JSON Response\n\n"
            "• decision\n"
            "• risk_level\n"
            "• sonar_risk\n"
            "• sbom_risk\n"
            "• zap_risk\n"
            "• combined_risk\n"
            "• summary\n"
            "• policy_violations",
            fillcolor="#A9DFBF",
            width="3.6"
        )

        c.edge("Decision", "Response")

    dot.render("Merge_Gate_Architecture", format="png", cleanup=True)
    dot.render("Merge_Gate_Architecture", format="pdf", cleanup=True)

    print("Generated:")
    print(" - Merge_Gate_Architecture.png")
    print(" - Merge_Gate_Architecture.pdf")


if __name__ == "__main__":
    generate_executive_clean()