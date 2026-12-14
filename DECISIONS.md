# PayFlow — Décisions de sécurité

**Auteurs : Lucas DUMOULIN ; Romain DUMOULIN.**

## 1. Secrets et hygiène Git

Secrets externalisés par `os.getenv`. Exception Gitleaks limitée au détecteur Stripe, au chemin et à la ligne exacte de la fixture. Preuve locale isolée : PAT temporaire `Verified=True` (code 183), puis révoqué ; nouveau scan sans résultat vérifié (code 0). Aucune valeur publiée. `git-filter-repo` : suppression du `.env` historique et remplacement de sept valeurs. Clone neuf contrôlé : Gitleaks et TruffleHog sans alerte retenue ; rapport Trivy initial inchangé.

## 2. SAST et requalification

`merchant_id` (URL → SQL) : requête paramétrée ; `host` (entrée → shell) : suppression du subprocess au profit du JSON ; `config_yaml` (JSON → désérialisation) : `safe_load`, dictionnaire exigé, HTTP 400 si invalide. MD5 conservé pour l’ETag de cache public imposé par les tests, sans usage cryptographique : `nosemgrep` ciblant uniquement la règle MD5. Six tests réussis ; Semgrep `--error` : zéro alerte active sur 200 règles.

## 3. SCA et atteignabilité

Initial conservé : `triage/trivy_initial_report.json`, 28 alertes. FastAPI 0.109.0 → Starlette 0.35.1 transitive : CVE-2024-47874, DoS multipart. Aucun usage `Form`, `UploadFile` ou `request.form` identifié dans `app/` ; revue non exhaustive du framework, donc mise à jour sans exception. FastAPI 0.168.1 / Starlette 1.10.0 ; dépendances résolues figées. urllib3 était direct et requis par Requests. `pip check`, six tests et gate Trivy FS réussis : zéro HIGH/CRITICAL corrigible.

## 4. Conteneur et infrastructure

| Mesure | Avant | Après |
|---|---:|---:|
| Taille (octets) | 1801484966 | 296573860 |
| UID | 0 | 10001 |
| curl / wget / nc / vim | Présents | Absents |
| HIGH / CRITICAL corrigibles | 182 / 1 | 0 / 0 |

Multi-stage slim, `.dockerignore`, copie limitée à `app/` ; taille −83,5 %. Shell conservé ; Debian 13.8 → 12.15. API et SQLite validés en lecture seule avec `/tmp` temporaire, capacités retirées et `no-new-privileges`. Trivy analyse OS et Python. IaC : bucket privé/versionné avec logs ; SQL privé, TLS, sauvegardes et journalisation ; Kubernetes non-root, ressources bornées, sondes et NetworkPolicy. Checkov : 89 Kubernetes + 48 Terraform réussis, zéro ignoré. Terraform 1.9.8 `validate` réussi, Google 5.45.2 verrouillé. Aucun déploiement.

## 5. Triage automatisé

Score = contexte × sévérité × exploitabilité. P0 ≥18 : <24 h ; P1 ≥12 : 7 j ; P2 ≥6 : 30 j ; P3 ≥2 : 90 j ; P4 ≤1 : clôture selon barème. Mock pédagogique : 12 entrées, distribution P0→P4 **2/2/2/3/3** ; `UNREACHABLE` annule le score même à CVSS 10, exploitation active et exposition critique peuvent produire P0. Trivy initial : 28 entrées, **0/0/12/16/0** ; contexte 3 supposé, exploitabilité 1 provisoire, KEV/PoC et atteignabilité non enrichis. Inconnu ≠ inatteignable ; absence de P0 ≠ absence d’urgence. Python 3.12 : code 0. Détails : `triage/report_p0_p4.md`.
