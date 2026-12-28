#!/usr/bin/env python3
"""Crée les comptes de TheHive et Cortex, les relie et active les analyseurs.

Relançable sans risque. À relancer après l'ajout d'une clé dans .env.
"""
import base64
import http.cookiejar
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

ENV = pathlib.Path(__file__).resolve().parent.parent / ".env"
ORG = "SOAR"
ADMIN = "admin@thehive.local"
ANALYSTE = "analyste@soar.labo"
ROBOT = "workflows@soar.labo"

# Analyseur -> (variable de la clé, configuration propre)
ANALYSEURS = {
    "OTXQuery_2_0": ("OTX_API_KEY", {}),
    "VirusTotal_GetReport_3_1": ("VIRUSTOTAL_API_KEY", {"polling_interval": 20, "download_sample": False,
                                                        "download_sample_if_highlighted": False}),
    "AbuseIPDB_1_0": ("ABUSEIPDB_API_KEY", {"days": 30}),
    # Cortex ne pose les valeurs par défaut qu'à la création : sans elles, une mise à jour casse cet analyseur.
    "TestAnalyzer_1_0": (None, {"some_string": "laboratoire", "some_list": ["a", "b"], "some_number": 1,
                                "throw_error": False}),
}


def lire_env():
    paires = (l.split("=", 1) for l in ENV.read_text().splitlines() if "=" in l and not l.startswith("#"))
    return {k: v for k, v in paires}


def ecrire_env(nom, valeur):
    lignes = [f"{nom}={valeur}" if l.startswith(f"{nom}=") else l for l in ENV.read_text().splitlines()]
    ENV.write_text("\n".join(lignes) + "\n")


class Api:
    def __init__(self, base):
        self.base = base
        self.entetes = {}
        self.client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def basique(self, compte, mdp):
        self.entetes = {"Authorization": "Basic " + base64.b64encode(f"{compte}:{mdp}".encode()).decode()}

    def jeton(self, cle):
        self.entetes = {"Authorization": f"Bearer {cle}"}

    def appel(self, methode, chemin, corps=None, attendu=(200, 201, 204)):
        """Renvoie (code, contenu). Lève une erreur si le code n'est pas attendu."""
        donnees = None if corps is None else json.dumps(corps).encode()
        # Cortex refuse un type JSON annoncé sans contenu.
        type_json = {"Content-Type": "application/json"} if donnees else {}
        req = urllib.request.Request(self.base + chemin, donnees, method=methode,
                                     headers={**type_json, **self.entetes})
        try:
            with self.client.open(req, timeout=60) as r:
                code, texte = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            code, texte = e.code, e.read().decode()
        if attendu and code not in attendu:
            raise SystemExit(f"ÉCHEC {methode} {chemin} : HTTP {code} {texte[:300]}")
        try:
            return code, json.loads(texte)
        except ValueError:
            return code, texte

    def attendre(self, chemin):
        for _ in range(60):
            try:
                if self.appel("GET", chemin, attendu=None)[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(5)
        raise SystemExit(f"ÉCHEC {self.base} ne répond pas")


def cortex(env):
    c = Api(f"http://{env['GESTION_IP']}:9001/cortex")
    c.attendre("/api/status")
    c.appel("POST", "/api/maintenance/migrate", {})
    connexion = {"user": "admin", "password": env["CORTEX_ADMIN_PASSWORD"]}
    if c.appel("POST", "/api/login", connexion, attendu=None)[0] != 200:
        c.appel("POST", "/api/user", {"login": "admin", "name": "admin", "password": env["CORTEX_ADMIN_PASSWORD"],
                                      "roles": ["superadmin"], "organization": "cortex"})
        c.appel("POST", "/api/login", connexion)
    if c.appel("GET", f"/api/organization/{ORG}", attendu=(200, 404))[0] == 404:
        c.appel("POST", "/api/organization", {"name": ORG, "description": "Laboratoire SOAR", "status": "Active"})
    if c.appel("GET", "/api/user/soar", attendu=(200, 404))[0] == 404:
        c.appel("POST", "/api/user", {"login": "soar", "name": "Compte SOAR", "organization": ORG,
                                      "roles": ["read", "analyze", "orgadmin"]})
    cle = env["CORTEX_API_KEY"]
    if not cle:
        cle = c.appel("POST", "/api/user/soar/key/renew")[1]
        ecrire_env("CORTEX_API_KEY", cle)
    print("OK    Cortex : organisation et compte de service")

    c = Api(c.base)
    c.jeton(cle)
    actifs = {a["name"]: a["id"] for a in c.appel("GET", "/api/analyzer?range=all")[1]}
    for nom, (variable, config) in ANALYSEURS.items():
        if variable and not env.get(variable):
            print(f"--    {nom} : pas de clé ({variable}), non activé")
            continue
        corps = {"name": nom, "jobCache": 10, "jobTimeout": 5,
                 "configuration": {**config, **({"key": env[variable]} if variable else {}),
                                   "auto_extract_artifacts": False,
                                   "check_tlp": True, "max_tlp": 2, "check_pap": True, "max_pap": 2}}
        if nom in actifs:
            c.appel("PATCH", f"/api/analyzer/{actifs[nom]}", corps)
        else:
            c.appel("POST", f"/api/organization/analyzer/{nom}", corps)
        print(f"OK    {nom} activé")
    return cle


def thehive(env, cle_cortex):
    t = Api(f"http://{env['GESTION_IP']}:9000/thehive")
    t.attendre("/api/status")
    t.basique(ADMIN, env["THEHIVE_ADMIN_PASSWORD"])
    if t.appel("GET", "/api/v1/user/current", attendu=None)[0] != 200:
        # Premier démarrage : le mot de passe d'usine est public, on le remplace.
        t.basique(ADMIN, "secret")
        t.appel("POST", f"/api/v1/user/{ADMIN}/password/set", {"password": env["THEHIVE_ADMIN_PASSWORD"]})
        t.basique(ADMIN, env["THEHIVE_ADMIN_PASSWORD"])
    if t.appel("GET", f"/api/v1/organisation/{ORG}", attendu=(200, 404))[0] == 404:
        t.appel("POST", "/api/v1/organisation", {"name": ORG, "description": "Laboratoire SOAR"})
    for login, nom, profil, genre in ((ANALYSTE, "Analyste SOC", "org-admin", "Normal"),
                                      (ROBOT, "Workflows SOAR", "analyst", "Service")):
        if t.appel("GET", f"/api/v1/user/{login}", attendu=(200, 404))[0] == 404:
            t.appel("POST", "/api/v1/user", {"login": login, "name": nom, "organisation": ORG,
                                             "profile": profil, "type": genre})
    t.appel("POST", f"/api/v1/user/{ANALYSTE}/password/set", {"password": env["THEHIVE_ANALYSTE_PASSWORD"]})
    if not env["THEHIVE_API_KEY"]:
        ecrire_env("THEHIVE_API_KEY", t.appel("POST", f"/api/v1/user/{ROBOT}/key/renew")[1])
    print("OK    TheHive : organisation, analyste et compte de service")

    t.appel("PUT", "/api/v1/admin/config/cortex", {
        "statusCheckInterval": "1 minute", "refreshDelay": "5 seconds", "maxRetryOnError": 3, "jobTimeout": "1 hour",
        "servers": [{"name": "cortex", "url": "http://cortex:9001/cortex",
                     "auth": {"type": "bearer", "key": cle_cortex},
                     "wsConfig": {"proxy": {"state": "disabled", "protocol": "http", "auth": {}},
                                  "ssl": {"loose": {"acceptAnyCertificate": False}, "trustManager": {}}},
                     "filterOrganization": "all", "includedTheHiveOrganisations": ["*"],
                     "excludedTheHiveOrganisations": []}]})
    print("OK    Cortex relié à TheHive")


if __name__ == "__main__":
    environnement = lire_env()
    if not environnement.get("CORTEX_SECRET"):
        sys.exit("Lance d'abord scripts/init-incidents.sh.")
    thehive(environnement, cortex(environnement))
