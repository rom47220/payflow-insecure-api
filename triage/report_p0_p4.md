# Rapport comparatif P0-P4

Matrice du sujet final. Le mock est pedagogique ; les statuts KEV n'ont pas ete verifies ici.

## Distribution

| Priorite | Mock | Trivy reel |
|---|---:|---:|
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

## Metadonnees et limites

| Donnee | Mock enrichi | Trivy brut / traitement applique |
|---|---|---|
| Contexte | Fourni | Hypothese Internet critique = 3 |
| CISA KEV / PoC | Fourni a titre pedagogique | Non enrichi ; exploitabilite = 1 par defaut |
| Reachability | Fourni | Inconnue, jamais assimilee a UNREACHABLE |
| CVSS v3 | Fourni | Fournisseur conserve ; score parfois absent |

Les classements reels sont provisoires. Ne pas deduire un risque faible d'une metadonnee absente.
Le score 1 est P4 selon le bareme meme sans preuve UNREACHABLE.
Chaque ligne Trivy est conservee par cible/package/version : les doublons entre manifestes sont possibles.

## Classement Mock

| CVE | Package/version | Actif / cible | CVSS (source) | C x S x E | Score | Priorite | SLA | Action / justification |
|---|---|---|---|---|---:|---|---|---|
| CVE-2024-24762 | python-multipart 0.0.6 | payflow-auth-gateway / mock | 9.1 (mock) | 3 x 3 x 3 | 27 | P0 | < 24 h | Correction urgente / mitigation ; Direct dependency — ReDoS on Content-Type header parsing on public auth endpoint. |
| CVE-2024-47874 | starlette 0.35.1 | payflow-insecure-api / mock | 8.7 (mock) | 3 x 2 x 3 | 18 | P0 | < 24 h | Correction urgente / mitigation ; Transitive dependency via fastapi==0.109.0 — Multipart DoS actively exploited. |
| CVE-2024-37891 | urllib3 1.26.16 | payflow-backoffice-intranet / mock | 9.0 (mock) | 2 x 3 x 2 | 12 | P1 | 7 jours | Correction prioritaire ; Proxy-Authorization header leak across redirects. |
| CVE-2024-34064 | jinja2 3.1.2 | payflow-insecure-api / mock | 7.5 (mock) | 3 x 2 x 2 | 12 | P1 | 7 jours | Correction prioritaire ; XSS via xmlattr filter when rendering merchant templates. |
| CVE-2023-45803 | urllib3 1.26.16 | payflow-backoffice-intranet / mock | 7.1 (mock) | 2 x 2 x 2 | 8 | P2 | 30 jours | Planifier la correction ; Request body not stripped on HTTP 303 redirect. |
| CVE-2024-35195 | requests 2.31.0 | payflow-insecure-api / mock | 7.4 (mock) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; TLS certificate verification bypass when reusing session with verify=False. |
| CVE-2024-22195 | jinja2 3.1.2 | payflow-billing-batch / mock | 7.2 (mock) | 1 x 2 x 2 | 4 | P3 | 90 jours | Traiter dans le delai ; Used only in offline nightly PDF invoice export batch. |
| CVE-2024-53981 | python-multipart 0.0.6 | payflow-backoffice-intranet / mock | 5.3 (mock) | 2 x 1 x 2 | 4 | P3 | 90 jours | Traiter dans le delai ; Excessive logging DoS on malformed multipart boundary. |
| CVE-2023-43804 | urllib3 1.26.16 | payflow-billing-batch / mock | 7.5 (mock) | 1 x 2 x 1 | 2 | P3 | 90 jours | Traiter dans le delai ; Cookie header not stripped on cross-origin redirect in internal batch script. |
| CVE-2024-47081 | requests 2.31.0 | payflow-billing-batch / mock | 3.7 (mock) | 1 x 1 x 1 | 1 | P4 | Cloture / Unreachable | Justifier selon le bareme ; reevaluer si le code change ; Netrc credential leak edge case — no .netrc file present in batch container. |
| CVE-2024-3094 | xz-utils 5.6.0 | payflow-insecure-api / mock | 10.0 (mock) | 3 x 3 x 0 | 0 | P4 | Cloture / Unreachable | Justifier selon le bareme ; reevaluer si le code change ; SSH backdoor library present in base OS image, but sshd is never installed or executed in container. |
| CVE-2023-35116 | jackson-databind 2.14.0 | payflow-backoffice-intranet / mock | 9.8 (mock) | 2 x 3 x 0 | 0 | P4 | Cloture / Unreachable | Justifier selon le bareme ; reevaluer si le code change ; Vulnerable deserialization gadget not reachable in application call graph. |

## Classement Trivy reel

| CVE | Package/version | Actif / cible | CVSS (source) | C x S x E | Score | Priorite | SLA | Action / justification |
|---|---|---|---|---|---:|---|---|---|
| CVE-2023-43804 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 8.1 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-97687 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 8.1 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-24762 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-53981 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 7.5 (ghsa) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-24486 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-42561 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 7.5 (ghsa) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-53539 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 7.5 (ghsa) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2025-66418 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2025-66471 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-21441 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-97689 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 7.5 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-44431 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 5.3 (nvd) | 3 x 2 x 1 | 6 | P2 | 30 jours | Planifier la correction ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-56201 | jinja2 3.1.2 | payflow-insecure-api / requirements.txt | 8.8 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2025-27516 | jinja2 3.1.2 | payflow-insecure-api / requirements.txt | 8.8 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-56326 | jinja2 3.1.2 | payflow-insecure-api / requirements.txt | 7.8 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2025-71176 | pytest 8.0.0 | payflow-insecure-api / requirements.txt | 6.8 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-37891 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 6.5 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-22195 | jinja2 3.1.2 | payflow-insecure-api / requirements.txt | 6.1 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2025-50181 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 6.1 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-35195 | requests 2.31.0 | payflow-insecure-api / requirements.txt | 5.6 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-25645 | requests 2.31.0 | payflow-insecure-api / requirements.txt | 5.5 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-34064 | jinja2 3.1.2 | payflow-insecure-api / requirements.txt | 5.4 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-40347 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 5.3 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-53537 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 5.3 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2024-47081 | requests 2.31.0 | payflow-insecure-api / requirements.txt | 5.3 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2023-45803 | urllib3 1.26.16 | payflow-insecure-api / requirements.txt | 4.2 (nvd) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-53538 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 3.7 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
| CVE-2026-53540 | python-multipart 0.0.6 | payflow-insecure-api / requirements.txt | 3.7 (ghsa) | 3 x 1 x 1 | 3 | P3 | 90 jours | Traiter dans le delai ; Contexte suppose pour le lab ; exploitabilite=1 par defaut, KEV et reachability non enrichis. Ce n'est pas une preuve d'absence d'exploit. |
