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

---

## 2. SAST et requalification

- SQL : merchant_id vient de l'URL et atteint cursor.execute.
  La requête paramétrée sépare désormais les données du code SQL.
- Commande : host atteignait un shell via subprocess.check_output.
  Le simple echo est remplacé par une construction directe de la réponse JSON.
- YAML : config_yaml est chargé avec safe_load, contrôlé comme dictionnaire,
  avec HTTP 400 si le YAML est refusé ou invalide.
- Faux positif : /invoices/{invoice_id}/etag utilise MD5 uniquement pour
  un cache public, sans propriété de sécurité cryptographique.
  Le test impose la valeur MD5 exacte ; calcul et test sont conservés.
  Exception locale justifiée : nosemgrep ciblant
  python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5.
- Validation locale : six tests réussis ; Semgrep --error, 200 règles,
  zéro alerte active, code 0.

---

## 3. SCA et atteignabilité

- Rapport initial conservé : triage/trivy_initial_report.json, 28 alertes.
- Exemple initial : FastAPI 0.109.0 est déclaré directement et installe
  Starlette 0.35.1 transitivement. Le scan résolu confirme notamment
  CVE-2024-47874, liée au parsing multipart et à la consommation mémoire.
- Aucun usage Form, UploadFile ou request.form identifié dans app/ ;
  l'endpoint de configuration reçoit du JSON contenant du YAML.
  Cette revue ne prouve pas l'inatteignabilité de tous les chemins
  du framework : mise à jour retenue, sans exception CVE.
- FastAPI passe à 0.168.1 et Starlette à 1.10.0. Le manifeste final
  fige aussi explicitement les dépendances initialement transitives.
  urllib3 était déjà déclaré directement et requis par Requests.
- Validation : pip check réussi, six tests verts, gate Trivy des
  candidats à zéro HIGH/CRITICAL corrigible, code 0.

---

## 4. Durcissement du conteneur — avant/après

| Mesure | Avant | Après |
|---|---:|---:|
| Taille (octets) | 1801484966 | 296573860 |
| UID effectif | 0 | 10001 |
| Shell | Présent | Présent |
| curl / wget / nc / vim | Présents | Absents |
| HIGH / CRITICAL corrigibles | 182 / 1 | 0 / 0 |

- Réduction de taille de 83,5 %. Construction multi-stage,
  base slim, dépendances isolées et copie limitée à app/.
  .dockerignore exclut notamment Git, rapports et fichiers .env.
- Bases analysées : Debian 13.8 avant, 12.15 après.
  Le shell reste présent dans slim.
- API validée avec système de fichiers en lecture seule,
  /tmp en tmpfs, capacités retirées et no-new-privileges :
  /health OK et deux transactions renvoyées pour M-1001.
- Scan Trivy : paquets système et Python analysés ;
  filtre HIGH/CRITICAL avec correctif disponible, code 0.
- IaC : bucket privé, accès IAM uniformisé, versioning et logs ;
  Cloud SQL en réseau privé avec TLS, sauvegardes et journalisation.
  Kubernetes : non-root, permissions minimales, ressources bornées,
  sondes de santé et NetworkPolicy.
- Checkov : Kubernetes 89/89 et Terraform 48/48, zéro contrôle ignoré.
  Terraform 1.9.8 validate réussi avec Google 5.45.2 verrouillé.
  Validation statique uniquement : aucun déploiement.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
