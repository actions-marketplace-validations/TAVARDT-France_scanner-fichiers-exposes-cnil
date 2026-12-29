<p align="center">
  <a href="https://ag.tavardt.com/fr/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditeur de Fichiers Exposés & RGPD Art. 33 & CNIL

[![CI](https://github.com/TAVARDT-France/scanner-fichiers-exposes-cnil/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-France/scanner-fichiers-exposes-cnil/actions/workflows/ci.yml)
[![TAVARDT Diagnostic Web](https://img.shields.io/badge/TAVARDT-Diagnostic%20Web-1e00ff.svg)](https://tools.tavardt.com/fr/scanner-fichiers-exposes/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Article 33 du RGPD (notification de violation de données à la CNIL sous 72 heures) et hygiène de surface d’attaque ANSSI en France.

***

## 1. Routes Critiques & Filtrage Anti-Faux-Positifs

Contrairement aux scanners naïfs qui ne vérifient que HTTP 200, cet auditeur valide les signatures de contenu (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) et écarte les pages HTML soft-404.

***

## 2. Démarrage Rapide (CLI Sans Dépendance)

```bash
python scanner.py https://votre-site.fr
python scanner.py https://votre-site.fr --markdown --strict
```

```text
============================================================================
  TAVARDT : Scanner de Fichiers Exposés & RGPD Art. 33 & CNIL
============================================================================
  Cible: https://votre-site.fr
  Score:  [####################] 100/100 (Note A+)
  Statut: SÉCURISÉ (>= 80)
============================================================================
```

***

## 3. Automatisation GitHub Actions (CI/CD)

```yaml
name: Exposed Files Audit
on: [push, pull_request]

jobs:
  exposed-files:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-France/scanner-fichiers-exposes-cnil@v1
        with:
          target: https://votre-site.fr
          strict: "true"
          format: "markdown"
```

***

## 4. Tests Automatisés

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Foire Aux Questions (FAQ Juridique & Technique)

### 1. Comment cet outil aide-t-il à éviter une notification de violation à la CNIL (RGPD Art. 33) ?

L’article 33 du RGPD impose une notification à la CNIL sous 72 heures en cas de violation de données. Détecter les fichiers `.env`, `.git` ou `.sql` accessibles publiquement stoppe les fuites à la source.

### 2. Comment les faux positifs soft-404 (HTTP 200) sont-ils éliminés ?

Le scanner contrôle la signature réelle du contenu (et non le seul code HTTP 200) en écartant les réponses HTML génériques.

### 3. Que faire si un fichier `.env` ou `.aws/credentials` est exposé ?

Supprimez immédiatement l’accès public, bloquez les fichiers cachés côté serveur/WAF et renouvelez tous les secrets.

### 4. Peut-on bloquer un déploiement GitHub Actions en cas d’exposition ?

Oui, avec `strict: "true"` dans l’Action pour faire échouer le workflow.

### 5. Le scan présente-t-il un risque pour la production ?

Non, il effectue uniquement 12 requêtes HTTP GET en lecture seule.

***

## Liens Utiles

* **Scanner Web Gratuit:** https://tools.tavardt.com/fr/scanner-fichiers-exposes/
* **Portail Entreprise:** https://ag.tavardt.com/fr/
* **Contact Technique:** https://ag.tavardt.com/fr/contact/

***

## Licence

Distribué sous licence MIT. Voir [LICENSE](LICENSE).

© 2026 TAVARDT.
