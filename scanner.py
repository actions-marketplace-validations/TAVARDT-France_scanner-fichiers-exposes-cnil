#!/usr/bin/env python3
import json
import re
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/fr/scanner-fichiers-exposes/"
PORTAL_URL = "https://ag.tavardt.com/fr/"
STR = {
    "usage": "Utilisation : python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT : Scanner de Fichiers Exposés & {norm_short}",
    "target": "Cible",
    "score": "Score",
    "grade": "Note",
    "status": "Statut",
    "ok": "SÉCURISÉ (>= 80)",
    "fail": "CRITIQUE : EXPOSITION DE SECRETS (< 80)",
    "routes_lbl": "Routes Inspectées",
    "exposed_lbl": "Expositions Confirmées",
    "rec_ok": "Aucune exposition publique détectée sur les routes surveillées.",
    "rec_fail": "Supprimez immédiatement les fichiers exposés, renouvelez les secrets et bloquez l’accès via serveur web ou WAF.",
    "web_lbl": "Vérification complète en ligne",
    "support_lbl": "Support entreprise et réponse aux incidents",
    "md_title": "Audit de Fichiers Exposés & {norm_short}",
    "col_path": "Chemin",
    "col_sev": "Sévérité",
    "col_detail": "Description",
    "gen_by": "Généré par",
    "act_target": "URL de production ou staging à inspecter",
    "act_strict": "Faire échouer le workflow si un fichier sensible exposé est détecté",
    "act_fmt": "Format de sortie : scorecard, markdown ou json",
    "act_rep": "Rapport généré par l'audit",
    "r_h1": "Auditeur de Fichiers Exposés & {norm_short}",
    "r_s1": "1. Routes Critiques & Filtrage Anti-Faux-Positifs",
    "r_s1_p": "Contrairement aux scanners naïfs qui ne vérifient que HTTP 200, cet auditeur valide les signatures de contenu (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) et écarte les pages HTML soft-404.",
    "r_s2": "2. Démarrage Rapide (CLI Sans Dépendance)",
    "r_s3": "3. Automatisation GitHub Actions (CI/CD)",
    "r_s4": "4. Tests Automatisés",
    "r_s5": "5. Foire Aux Questions (FAQ Juridique & Technique)",
    "r_links": "Liens Utiles",
    "r_l_tool": "Scanner Web Gratuit",
    "r_l_portal": "Portail Entreprise",
    "r_l_contact": "Contact Technique",
    "r_lic": "Licence",
    "r_lic_p": "Distribué sous licence MIT. Voir [LICENSE](LICENSE).",
    "badge_lbl": "Diagnostic Web",
    "badge_url": "Diagnostic%20Web",
    "placeholder": "https://votre-site.fr",
    "sev_crit": "CRITIQUE",
    "sev_high": "ÉLEVÉ",
    "sev_med": "MOYEN",
    "paths": {
        "/.env": "Variables d’environnement et clés API",
        "/.env.local": "Variables d’environnement locales",
        "/.env.production": "Secrets d’environnement de production",
        "/.git/HEAD": "Métadonnées HEAD du dépôt Git",
        "/.git/config": "Configuration et dépôts distants Git",
        "/backup.sql": "Export SQL de base de données",
        "/dump.sql": "Fichier d’export de base de données",
        "/database.sql": "Sauvegarde brute du schéma SQL",
        "/docker-compose.yml": "Configuration d’orchestration de conteneurs",
        "/phpinfo.php": "Divulgation de l’environnement PHP",
        "/config.json": "Fichier de configuration applicative",
        "/.aws/credentials": "Clés d’accès fournisseur cloud"
    }
}
SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "env",
        "description": "Variables d’environnement et clés API"
    },
    {
        "path": "/.env.local",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "env",
        "description": "Variables d’environnement locales"
    },
    {
        "path": "/.env.production",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "env",
        "description": "Secrets d’environnement de production"
    },
    {
        "path": "/.git/HEAD",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "git_head",
        "description": "Métadonnées HEAD du dépôt Git"
    },
    {
        "path": "/.git/config",
        "severity": "CRITIQUE",
        "weight": 25,
        "kind": "git_cfg",
        "description": "Configuration et dépôts distants Git"
    },
    {
        "path": "/backup.sql",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "sql",
        "description": "Export SQL de base de données"
    },
    {
        "path": "/dump.sql",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "sql",
        "description": "Fichier d’export de base de données"
    },
    {
        "path": "/database.sql",
        "severity": "CRITIQUE",
        "weight": 30,
        "kind": "sql",
        "description": "Sauvegarde brute du schéma SQL"
    },
    {
        "path": "/docker-compose.yml",
        "severity": "ÉLEVÉ",
        "weight": 20,
        "kind": "yaml",
        "description": "Configuration d’orchestration de conteneurs"
    },
    {
        "path": "/phpinfo.php",
        "severity": "MOYEN",
        "weight": 15,
        "kind": "phpinfo",
        "description": "Divulgation de l’environnement PHP"
    },
    {
        "path": "/config.json",
        "severity": "ÉLEVÉ",
        "weight": 20,
        "kind": "json",
        "description": "Fichier de configuration applicative"
    },
    {
        "path": "/.aws/credentials",
        "severity": "CRITIQUE",
        "weight": 35,
        "kind": "aws",
        "description": "Clés d’accès fournisseur cloud"
    }
]


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def is_html_soft_404(body, content_type):
    ct = (content_type or "").lower()
    head = (body or "")[:500].lstrip().lower()
    if "text/html" in ct:
        return True
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return True
    return False


def matches_signature(kind, body, content_type=""):
    text = body or ""
    if kind == "phpinfo":
        return "php version" in text.lower() or "phpinfo()" in text.lower()
    if is_html_soft_404(text, content_type):
        return False
    if kind == "env":
        return bool(re.search(r"^[A-Z0-9_]{2,}\s*=\s*.+", text, re.M))
    if kind == "git_head":
        return text.lstrip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", text.strip()))
    if kind == "git_cfg":
        return "[core]" in text or "[remote " in text
    if kind == "sql":
        return bool(re.search(r"\b(CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)\b", text, re.I))
    if kind == "yaml":
        return "services:" in text or "version:" in text
    if kind == "json":
        try:
            parsed = json.loads(text)
            return isinstance(parsed, (dict, list))
        except Exception:
            return False
    if kind == "aws":
        return "aws_access_key_id" in text.lower() or "[default]" in text
    return False


def build_report(target, detected):
    penalty = sum(d["weight"] for d in detected)
    score = max(0, 100 - penalty)
    compliant = len(detected) == 0
    return {
        "target": target,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "inspected_routes": len(SENSITIVE_PATHS),
        "exposed_count": len(detected),
        "exposed_files": detected,
        "recommendation": STR["rec_ok"] if compliant else STR["rec_fail"],
    }


def scan_target(target_url, timeout=4):
    base = target_url.strip()
    if not urlparse(base).scheme:
        base = "https://" + base
    base = base.rstrip("/")

    detected = []
    for item in SENSITIVE_PATHS:
        url = base + item["path"]
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TAVARDT-ExposedFiles-Audit/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.getcode() == 200:
                    ct = resp.headers.get("Content-Type", "")
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                    if matches_signature(item["kind"], body, ct):
                        detected.append({
                            "path": item["path"],
                            "url": url,
                            "status_code": 200,
                            "severity": item["severity"],
                            "weight": item["weight"],
                            "description": item["description"],
                        })
        except Exception:
            pass
    return build_report(base, detected)


def format_markdown(report):
    lines = [
        f"### Audit de Fichiers Exposés & RGPD Art. 33 & CNIL: {report['target']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
    ]
    if report["exposed_files"]:
        lines.extend([
            f"| {STR['col_path']} | {STR['col_sev']} | {STR['col_detail']} |",
            "| :--- | :---: | :--- |",
        ])
        for d in report["exposed_files"]:
            lines.append(f"| `{d['path']}` | `{d['severity']}` | {d['description']} |")
    else:
        lines.append(STR["rec_ok"])
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-France/scanner-fichiers-exposes-cnil` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT : Scanner de Fichiers Exposés & RGPD Art. 33 & CNIL")
    print("============================================================================")
    print(f"  {STR['target']}: {report['target']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print(f"  {STR['routes_lbl']}: {report['inspected_routes']} | {STR['exposed_lbl']}: {report['exposed_count']}")
    print("----------------------------------------------------------------------------")
    if report["exposed_files"]:
        for d in report["exposed_files"]:
            print(f"  [{d['severity']}] {d['path']} (HTTP 200) - {d['description']}")
        print("----------------------------------------------------------------------------")
    print(f"  {report['recommendation']}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = scan_target(target)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
