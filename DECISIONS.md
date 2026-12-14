# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secrets et hygiène Git

- Les deux valeurs de `app/config.py` sont externalisées via `os.getenv`.
  L'allowlist Gitleaks conserve uniquement la fixture exacte de
  `tests/test_api.py`, pour le détecteur Stripe : chemin ET ligne exacts.
- Preuve live : PAT GitHub classique sans scopes, dans un dépôt local
  isolé non poussé. Avant suppression : détecteur Github, Verified=True,
  code 183. Après suppression du jeton dans GitHub : zéro résultat
  verified, code 0, aucune erreur réseau signalée.
- Rapports privés horodatés le 14/12/2026 à 15:37:39 et 15:38:06
  (heures locales affichées). Heure exacte de révocation non relevée.
  Aucune valeur de jeton publiée.
- Purge réalisée avec git-filter-repo : retrait du `.env` historique
  et remplacement de sept valeurs dans les fichiers et messages.
  Contrôles : Gitleaks à zéro alerte sur neuf commits depuis un clone
  neuf de GitHub ; TruffleHog local après purge à zéro verified, code 0 ;
  six tests réussis. Le blob Git du rapport Trivy initial est inchangé.

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
