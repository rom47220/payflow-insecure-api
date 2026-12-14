#!/usr/bin/env python3
"""Exemple C6 pour le parcours JSON. A lire avant adaptation dans le fork.

Les categories mock sont des entrees pedagogiques, pas des renseignements verifies.
Les champs manquants de Trivy sont presentes comme hypotheses, jamais comme preuves.
"""
import json
from collections import Counter
from pathlib import Path

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}
SEVERITY_SCORES = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 1}
EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3, "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1, "UNREACHABLE": 0,
}
BASE_DIR = Path(__file__).parent


def load_mock_vulnerabilities(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def parse_trivy_report(trivy_json_path, trivy_sarif_path=None,
                       default_asset="payflow-insecure-api",
                       default_context="INTERNET_FACING_CRITICAL"):
    if not trivy_json_path.exists():
        raise FileNotFoundError(
            "Exporter le scan initial Trivy au format JSON avant de lancer C6. "
            "Ce modele ne parse pas SARIF."
        )
    data = json.loads(trivy_json_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValueError("Rapport Trivy invalide : Results doit etre une liste.")
    normalized = []
    for result in data["Results"]:
        for finding in result.get("Vulnerabilities") or []:
            severity = finding.get("Severity", "UNKNOWN")
            if severity not in SEVERITY_SCORES:
                # Une severite inconnue ne doit pas devenir LOW/P4 silencieusement.
                raise ValueError(f"Severite a qualifier : {finding.get('VulnerabilityID')} {severity}")
            # Conserver la provenance des scores : les fournisseurs peuvent differer.
            cvss = {
                source: values["V3Score"]
                for source, values in (finding.get("CVSS") or {}).items()
                if values.get("V3Score") is not None
            }
            preferred_source = next((s for s in ("nvd", "ghsa") if s in cvss), None)
            if preferred_source is None and cvss:
                preferred_source = sorted(cvss)[0]
            normalized.append({
                "cve_id": finding["VulnerabilityID"],
                "package": finding["PkgName"],
                "installed_version": finding.get("InstalledVersion", "?"),
                "asset_name": default_asset,
                "asset_context": default_context,
                "severity": severity,
                "cvss_score": cvss.get(preferred_source),
                "cvss_source": preferred_source or "absent",
                "exploitability": "NO_KNOWN_EXPLOIT",
                "target": result.get("Target", "?"),
                "notes": "Contexte suppose pour le lab ; exploitabilite=1 par defaut, "
                         "KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit.",
            })
    return normalized


def evaluate_vulnerability(vuln):
    context = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    severity = SEVERITY_SCORES[vuln["severity"]]
    exploitability = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    score = context * severity * exploitability
    # Tester du plus grand au plus petit : un P0 satisfait aussi score >= 6.
    for threshold, priority, sla, action in [
        (18, "P0", "< 24 h", "Correction urgente / mitigation"),
        (12, "P1", "7 jours", "Correction prioritaire"),
        (6, "P2", "30 jours", "Planifier la correction"),
        (2, "P3", "90 jours", "Traiter dans le delai"),
        (0, "P4", "Cloture / Unreachable", "Justifier selon le bareme ; reevaluer si le code change"),
    ]:
        if score >= threshold:
            return {**vuln, "context_score": context, "severity_score": severity,
                    "exploitability_score": exploitability, "score": score,
                    "priority": priority, "sla": sla, "action": action}
    raise ValueError("Score negatif impossible avec les tables du sujet")


def generate_markdown_report(mock_results, trivy_results, output_path):
    def safe(value):
        return str(value if value is not None else "absent").replace("|", "\\|").replace("\n", " ")

    lines = ["# Rapport comparatif P0-P4", "",
             "Matrice du sujet final. Le mock est pedagogique ; les statuts KEV n'ont pas ete verifies ici.", "",
             "## Distribution", "", "| Priorite | Mock | Trivy reel |", "|---|---:|---:|"]
    mock_counts = Counter(v["priority"] for v in mock_results)
    trivy_counts = Counter(v["priority"] for v in trivy_results)
    for priority in ("P0", "P1", "P2", "P3", "P4"):
        lines.append(f"| {priority} | {mock_counts[priority]} | {trivy_counts[priority]} |")
    lines += ["", "## Metadonnees et limites", "",
              "| Donnee | Mock enrichi | Trivy brut / traitement applique |", "|---|---|---|",
              "| Contexte | Fourni | Hypothese Internet critique = 3 |",
              "| CISA KEV / PoC | Fourni a titre pedagogique | Non enrichi ; exploitabilite = 1 par defaut |",
              "| Reachability | Fourni | Inconnue, jamais assimilee a UNREACHABLE |",
              "| CVSS v3 | Fourni | Fournisseur conserve ; score parfois absent |", "",
              "Les classements reels sont provisoires. Ne pas deduire un risque faible d'une metadonnee absente.",
              "Le score 1 est P4 selon le bareme meme sans preuve UNREACHABLE.",
              "Chaque ligne Trivy est conservee par cible/package/version : les doublons entre manifestes sont possibles.", ""]
    for title, results in [("Classement Mock", mock_results), ("Classement Trivy reel", trivy_results)]:
        lines += [f"## {title}", "",
                  "| CVE | Package/version | Actif / cible | CVSS (source) | C x S x E | Score | Priorite | SLA | Action / justification |",
                  "|---|---|---|---|---|---:|---|---|---|"]
        ordered = sorted(results, key=lambda v: (v["score"], v.get("cvss_score") or 0), reverse=True)
        for v in ordered:
            columns = [v["cve_id"], f"{v['package']} {v.get('installed_version', '?')}",
                       f"{v['asset_name']} / {v.get('target', 'mock')}",
                       f"{v.get('cvss_score')} ({v.get('cvss_source', 'mock')})",
                       f"{v['context_score']} x {v['severity_score']} x {v['exploitability_score']}",
                       v["score"], v["priority"], v["sla"],
                       f"{v['action']} ; {v.get('notes', '')}"]
            lines.append("| " + " | ".join(safe(x) for x in columns) + " |")
        if not ordered:
            lines += ["", "Aucune alerte dans ce rapport : verifier la cible et la bonne execution du scan initial."]
        lines.append("")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    mock = [evaluate_vulnerability(v) for v in load_mock_vulnerabilities(BASE_DIR / "vuln_export.json")]
    real = [evaluate_vulnerability(v) for v in parse_trivy_report(BASE_DIR / "trivy_initial_report.json")]
    generate_markdown_report(mock, real, BASE_DIR / "report_p0_p4.md")
    print(f"Mock : {len(mock)} ; Trivy : {len(real)} ; rapport : {BASE_DIR / 'report_p0_p4.md'}")


if __name__ == "__main__":
    main()
