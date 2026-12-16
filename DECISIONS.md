# PayFlow — Décisions de sécurité

Lucas et Romain Dumoulin · DevSecOps

### 1. Secrets et historique Git

Le binôme a testé localement un jeton GitHub temporaire sans privilège. TruffleHog l’a confirmé (`Verified=True`, code 183). Après révocation immédiate, le second scan a renvoyé 0 secret vérifié (code 0). La révocation protège aussi contre les copies déjà récupérées.

Après passage à `os.getenv`, `git-filter-repo` a retiré le fichier `.env` et les anciennes valeurs de `app/config.py` de l’historique. Dans `.gitleaks.toml`, seule la règle Stripe sur la ligne fictive exacte de `tests/test_api.py` est exemptée.

### 2. Faux positif Semgrep

Dans `app/main.py`, `GET /invoices/{invoice_id}/etag` calcule le MD5 de l’identifiant, du montant et de la devise. Le test impose cet ETag de cache, sans usage de sécurité. Le commentaire `nosemgrep` cible uniquement cette ligne et la règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.

### 3. Dépendance transitive et atteignabilité

FastAPI 0.109.0, dépendance directe, installait Starlette 0.35.1. La CVE-2024-47874 concerne le traitement multipart. La revue des routes n’a révélé aucun appel à `request.form()`, `Form` ou `UploadFile`. Aucun chemin identifié, sans garantie d’inaccessibilité. Starlette a été mise à jour en 1.10.0.

### 4. Docker — Mesures locales

| Mesure | Avant | Après |
|---|---:|---:|
| Taille disque | 1 820 Mo | 299 Mo |
| UID | 0 | 10001 |
| Shell | Présent | Présent (Slim) |
| curl, wget, nc, vim | Présents | Absents du PATH |
| Alertes HIGH et CRITICAL corrigeables | 185 | 0 |

### 5. Priorisation P0–P4

Le score multiplie contexte, sévérité et exploitabilité. Sur les 12 cas simulés, une alerte inaccessible vaut 0 (P4) même avec un CVSS de 10. Une exploitation active sur un actif critique peut atteindre 27 (P0).

Les 28 alertes Trivy initiales manquent de contexte, de statut CISA KEV et de données d’atteignabilité. Avec un contexte supposé de 3 et une exploitabilité de 1, le score plafonne à 9. Les 12 P2 et 16 P3 restent donc provisoires.
