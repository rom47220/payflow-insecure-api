#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output
"""

import json
from pathlib import Path
from typing import Any, Dict, List


# Criticité de l'actif
ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

# Sévérité de la vulnérabilité
SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

# Niveau d'exploitabilité
EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}


# Emplacement des fichiers
BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


# Chargement des vulnérabilités fictives
def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


# 1. Conversion du rapport Trivy au même format que le Mock
def parse_trivy_report(
        trivy_json_path: Path,
        default_asset: str = "payflow-insecure-api",
        default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:

    with trivy_json_path.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)

    vulnerabilities = []

    for result in data["Results"]:
        for vuln in result.get("Vulnerabilities") or []:

            cvss = vuln.get("CVSS", {})
            cvss_score = cvss.get("nvd", {}).get("V3Score")

            # Utiliser une autre source si le score NVD est absent
            if cvss_score is None:
                for source in cvss.values():
                    if source.get("V3Score") is not None:
                        cvss_score = source["V3Score"]
                        break

            vulnerabilities.append({
                "cve_id": vuln["VulnerabilityID"],
                "package": vuln["PkgName"],
                "installed_version": vuln["InstalledVersion"],
                "severity": vuln["Severity"],
                "cvss_score": cvss_score,
                "asset_name": default_asset,
                "asset_context": default_context,
                "exploitability": "NO_KNOWN_EXPLOIT"
            })

    return vulnerabilities


# 2. Calcul du score et attribution de la priorité
def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:

    context = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    severity = SEVERITY_SCORES[vuln["severity"]]
    exploit = EXPLOITABILITY_SCORES[vuln["exploitability"]]

    # Formule imposée par le sujet
    score = context * severity * exploit

    # Attribution de la priorité et du délai de correction
    if score >= 18:
        priority, sla, action = "P0", "< 24h", "Correction urgente"

    elif score >= 12:
        priority, sla, action = "P1", "7 jours", "Correction prioritaire"

    elif score >= 6:
        priority, sla, action = "P2", "30 jours", "Correction planifiée"

    elif score >= 2:
        priority, sla, action = "P3", "90 jours", "Maintenance"

    else:
        priority, sla, action = "P4", "Clôturé", "Justifier la clôture"

    # Ajout des résultats à la vulnérabilité
    vuln["score"] = score
    vuln["priority"] = priority
    vuln["sla"] = sla
    vuln["action"] = action

    return vuln


# 3. Génération du rapport Markdown
def generate_markdown_report(
        mock_results: List[Dict[str, Any]],
        trivy_results: List[Dict[str, Any]],
        output_path: Path,
) -> None:

    with output_path.open("w", encoding="utf-8") as f:

        f.write("# Rapport de priorisation P0-P4\n\n")

        # Tableau comparatif des priorités
        f.write("## Comparatif Mock et Trivy\n\n")
        f.write("| Priorité | Mock | Trivy |\n")
        f.write("|---|---|---|\n")

        for p in ["P0", "P1", "P2", "P3", "P4"]:

            mock = sum(v["priority"] == p for v in mock_results)
            trivy = sum(v["priority"] == p for v in trivy_results)

            f.write(f"| {p} | {mock} | {trivy} |\n")

        # Comparaison des informations disponibles
        f.write("\n## Métadonnées disponibles\n\n")
        f.write("| Donnée | Mock | Trivy |\n")
        f.write("|---|---|---|\n")
        f.write("| Contexte | Fourni | Supposé critique |\n")
        f.write("| CISA KEV | Fourni | Non renseigné |\n")
        f.write("| Reachability | Fournie | Inconnue |\n")

        f.write("\nLe CVSS seul ne suffit pas à déterminer le risque réel.\n")
        f.write("Pour Trivy, le contexte est fixé à 3 et ")
        f.write("l'exploitabilité à 1 par défaut.\n")

        # Classement détaillé des deux sources
        for name, results in [
            ("Mock", mock_results),
            ("Trivy", trivy_results)
        ]:

            f.write(f"\n## Classement {name}\n\n")
            f.write("| CVE | Package | CVSS | Score | Priorité | SLA | Action |\n")
            f.write("|---|---|---|---|---|---|---|\n")

            for v in results:

                cvss = v["cvss_score"]
                if cvss is None:
                    cvss = "N/D"

                f.write(
                    f"| {v['cve_id']} | {v['package']} | {cvss} "
                    f"| {v['score']} | {v['priority']} "
                    f"| {v['sla']} | {v['action']} |\n"
                )


# Exécution du programme
def main() -> None:

    # Traitement des données fictives
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]

    mock_results.sort(
        key=lambda r: (r["score"], r.get("cvss_score") or 0),
        reverse=True
    )

    # Traitement des données réelles Trivy
    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]

    trivy_results.sort(
        key=lambda r: (r["score"], r.get("cvss_score") or 0),
        reverse=True
    )

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)

    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()