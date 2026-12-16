# Rapport de priorisation P0-P4

## Comparatif Mock et Trivy

| Priorité | Mock | Trivy |
|---|---|---|
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

## Métadonnées disponibles

| Donnée | Mock | Trivy |
|---|---|---|
| Contexte | Fourni | Supposé critique |
| CISA KEV | Fourni | Non renseigné |
| Reachability | Fournie | Inconnue |

Le CVSS seul ne suffit pas à déterminer le risque réel.
Pour Trivy, le contexte est fixé à 3 et l'exploitabilité à 1 par défaut.

## Classement Mock

| CVE | Package | CVSS | Score | Priorité | SLA | Action |
|---|---|---|---|---|---|---|
| CVE-2024-24762 | python-multipart | 9.1 | 27 | P0 | < 24h | Correction urgente |
| CVE-2024-47874 | starlette | 8.7 | 18 | P0 | < 24h | Correction urgente |
| CVE-2024-37891 | urllib3 | 9.0 | 12 | P1 | 7 jours | Correction prioritaire |
| CVE-2024-34064 | jinja2 | 7.5 | 12 | P1 | 7 jours | Correction prioritaire |
| CVE-2023-45803 | urllib3 | 7.1 | 8 | P2 | 30 jours | Correction planifiée |
| CVE-2024-35195 | requests | 7.4 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2024-22195 | jinja2 | 7.2 | 4 | P3 | 90 jours | Maintenance |
| CVE-2024-53981 | python-multipart | 5.3 | 4 | P3 | 90 jours | Maintenance |
| CVE-2023-43804 | urllib3 | 7.5 | 2 | P3 | 90 jours | Maintenance |
| CVE-2024-47081 | requests | 3.7 | 1 | P4 | Clôturé | Justifier la clôture |
| CVE-2024-3094 | xz-utils | 10.0 | 0 | P4 | Clôturé | Justifier la clôture |
| CVE-2023-35116 | jackson-databind | 9.8 | 0 | P4 | Clôturé | Justifier la clôture |

## Classement Trivy

| CVE | Package | CVSS | Score | Priorité | SLA | Action |
|---|---|---|---|---|---|---|
| CVE-2023-43804 | urllib3 | 8.1 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-97687 | urllib3 | 8.1 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2024-24762 | python-multipart | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2024-53981 | python-multipart | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-24486 | python-multipart | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-42561 | python-multipart | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-53539 | python-multipart | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2025-66418 | urllib3 | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2025-66471 | urllib3 | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-21441 | urllib3 | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-97689 | urllib3 | 7.5 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2026-44431 | urllib3 | 5.3 | 6 | P2 | 30 jours | Correction planifiée |
| CVE-2024-56201 | jinja2 | 8.8 | 3 | P3 | 90 jours | Maintenance |
| CVE-2025-27516 | jinja2 | 8.8 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-56326 | jinja2 | 7.8 | 3 | P3 | 90 jours | Maintenance |
| CVE-2025-71176 | pytest | 6.8 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-37891 | urllib3 | 6.5 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-22195 | jinja2 | 6.1 | 3 | P3 | 90 jours | Maintenance |
| CVE-2025-50181 | urllib3 | 6.1 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-35195 | requests | 5.6 | 3 | P3 | 90 jours | Maintenance |
| CVE-2026-25645 | requests | 5.5 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-34064 | jinja2 | 5.4 | 3 | P3 | 90 jours | Maintenance |
| CVE-2026-40347 | python-multipart | 5.3 | 3 | P3 | 90 jours | Maintenance |
| CVE-2026-53537 | python-multipart | 5.3 | 3 | P3 | 90 jours | Maintenance |
| CVE-2024-47081 | requests | 5.3 | 3 | P3 | 90 jours | Maintenance |
| CVE-2023-45803 | urllib3 | 4.2 | 3 | P3 | 90 jours | Maintenance |
| CVE-2026-53538 | python-multipart | 3.7 | 3 | P3 | 90 jours | Maintenance |
| CVE-2026-53540 | python-multipart | 3.7 | 3 | P3 | 90 jours | Maintenance |
