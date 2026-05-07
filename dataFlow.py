from graphviz import Digraph


def generate_risk_calculation_diagram():
    dot = Digraph("Risk Calculation Flow")
    dot.attr(rankdir="TB", nodesep="0.6", ranksep="1.2")

    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fontname="Helvetica",
        fontsize="12",
        color="#1B2631"
    )

    # INPUT
    dot.node("Input", "MergeRequest\n(Sonar + SBOM + ZAP)",
             fillcolor="#D6EAF8")

    # SONAR
    dot.node("SonarRisk",
             "Sonar Risk\n\n"
             "blocker*30\n"
             "critical*15\n"
             "major*5\n"
             "+ coverage penalty\n"
             "+ duplication penalty\n"
             "+ rating penalty\n\n"
             "min(score,100)",
             fillcolor="#EBF5FB")

    # SBOM
    dot.node("SBOMRisk",
             "SBOM Risk\n\n"
             "critical*100\n"
             "high*40\n"
             "medium*10\n"
             "low*2\n\n"
             "min(score/5,100)",
             fillcolor="#EBF5FB")

    # ZAP
    dot.node("ZAPRisk",
             "ZAP Risk\n\n"
             "high*100\n"
             "medium*40\n"
             "low*10\n\n"
             "min(score/5,100)",
             fillcolor="#EBF5FB")

    # HARD RULE
    dot.node("HardRule",
             "Hard Rule Gate\n\n"
             "if CRITICAL SBOM → BLOCK\n"
             "if HIGH ZAP → BLOCK",
             fillcolor="#F5B7B1")

    # WEIGHTED
    dot.node("Weighted",
             "Combined Risk\n\n"
             "0.4*Sonar\n"
             "0.3*SBOM\n"
             "0.3*ZAP",
             fillcolor="#D6EAF8")

    # DECISION
    dot.node("Decision",
             "Decision Engine\n\n"
             "<40 → MERGE\n"
             "<80 → REVIEW\n"
             "else → DO_NOT_MERGE",
             fillcolor="#A9DFBF")

    # EDGES
    dot.edge("Input", "SonarRisk")
    dot.edge("Input", "SBOMRisk")
    dot.edge("Input", "ZAPRisk")

    dot.edge("SonarRisk", "HardRule")
    dot.edge("SBOMRisk", "HardRule")
    dot.edge("ZAPRisk", "HardRule")

    dot.edge("HardRule", "Weighted")
    dot.edge("Weighted", "Decision")

    dot.render("Merge_Gate_Risk_Calculation", format="png", cleanup=True)
    dot.render("Merge_Gate_Risk_Calculation", format="pdf", cleanup=True)

    print("Generated developer risk calculation diagram.")


if __name__ == "__main__":
    generate_risk_calculation_diagram()