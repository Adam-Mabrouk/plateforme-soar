#!/usr/bin/env python3
"""Crée le compte de Tracecat, enregistre ses secrets, importe et publie le workflow 3.

Relançable sans risque : le workflow n'est réimporté que si son fichier a changé.
"""
import hashlib
import importlib.util
import json
import pathlib
import secrets
import sys
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True
RACINE = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("n8n", RACINE / "scripts/configurer-n8n.py")
outils = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outils)
COMPTE = "analyste@soar.labo"
ACCES = RACINE / "deploy/wazuh/genere/montage/etc/soar_tracecat"


def envoyer(api, chemin, type_contenu, donnees):
    """Formulaire de connexion et envoi de fichier : pas du JSON."""
    req = urllib.request.Request(api.base + chemin, donnees, {"Content-Type": type_contenu}, method="POST")
    try:
        with api.client.open(req, timeout=60) as r:
            texte = r.read().decode()
    except urllib.error.HTTPError as e:
        raise SystemExit(f"ÉCHEC {chemin} : HTTP {e.code} {e.read().decode()[:600]}")
    return json.loads(texte) if texte else None


def connexion(env):
    t = outils.inc.Api(f"http://{env['GESTION_IP']}:8080/api")
    t.attendre("/info")
    code, _ = t.appel("POST", "/auth/register", {"email": COMPTE, "password": env["TRACECAT_ADMIN_PASSWORD"]},
                      attendu=(201, 400, 403))
    envoyer(t, "/auth/login", "application/x-www-form-urlencoded",
            urllib.parse.urlencode({"username": COMPTE, "password": env["TRACECAT_ADMIN_PASSWORD"]}).encode())
    t.espace = f"/workspaces/{t.appel('GET', '/workspaces')[1][0]['id']}"
    return t, code == 201


def main():
    env = outils.inc.lire_env()
    t, nouveau = connexion(env)
    print("OK    Tracecat : compte " + ("créé" if nouveau else "déjà présent"))

    valeurs = {"THEHIVE": env["THEHIVE_API_KEY"], "INDEXEUR": env["INDEXER_LECTURE_PASSWORD"],
               "WAZUH": env["WAZUH_SOAR_PASSWORD"]}
    corps = {"name": "soar", "type": "custom", "keys": [{"key": k, "value": v} for k, v in valeurs.items()]}
    ancien = next((s for s in t.appel("GET", f"{t.espace}/secrets")[1] if s["name"] == "soar"), None)
    t.appel("POST", f"{t.espace}/secrets" + (f"/{ancien['id']}" if ancien else ""), corps)
    print("OK    Tracecat : secrets enregistrés, chiffrés dans sa base")

    fichier = RACINE / "workflows/tracecat/3-compte-suspect.yml"
    contenu = fichier.read_bytes()
    marque = "Version " + hashlib.sha256(contenu).hexdigest()[:12]
    liste = t.appel("GET", f"{t.espace}/workflows?limit=100")[1]
    liste = [w for w in liste.get("items", liste) if w["title"].startswith("Workflow 3")] if liste else []
    actuel = next((w for w in liste if marque in (w["description"] or "")), None)
    if actuel is None or not ACCES.exists():
        for w in liste:
            t.appel("DELETE", f"{t.espace}/workflows/{w['id']}")
        limite = "soar" + secrets.token_hex(12)
        contenu = contenu.replace("l'analyste décide dans TheHive.".encode(), f"l'analyste décide dans TheHive. {marque}".encode(), 1)
        w = envoyer(t, f"{t.espace}/workflows", f"multipart/form-data; boundary={limite}",
                    f'--{limite}\r\nContent-Disposition: form-data; name="file"; filename="w.yml"\r\n'
                    f"Content-Type: application/yaml\r\n\r\n".encode() + contenu + f"\r\n--{limite}--\r\n".encode())
        r = t.appel("POST", f"{t.espace}/workflows/{w['id']}/commit")[1]
        if r["status"] != "success":
            raise SystemExit("ÉCHEC publication : " + json.dumps(r["errors"], ensure_ascii=False)[:1500])
        t.appel("PATCH", f"{t.espace}/workflows/{w['id']}/webhook", {"status": "online", "methods": ["POST"]})
        crochet = t.appel("GET", f"{t.espace}/workflows/{w['id']}/webhook")[1]
        cle = t.appel("POST", f"{t.espace}/workflows/{w['id']}/webhook/api-key")[1]["api_key"]
        # L'adresse contient un secret : elle reste hors d'ossec.conf, qui est versionné.
        chemin = urllib.parse.urlparse(crochet["url"]).path
        ACCES.write_text(json.dumps({"url": f"http://tracecat:8080{chemin}", "cle": cle}))
        ACCES.chmod(0o644)
        print("OK    Tracecat : workflow 3 importé et publié")
    else:
        print("OK    Tracecat : workflow 3 déjà à jour")
    outils.compose("wazuh", "exec", "-T", "wazuh.manager", "sh", "-c",
                   "umask 027; cat > /var/ossec/etc/soar_tracecat; chown root:wazuh /var/ossec/etc/soar_tracecat",
                   entree=ACCES.read_text())
    print("OK    Wazuh : adresse du workflow 3 transmise")


if __name__ == "__main__":
    main()
