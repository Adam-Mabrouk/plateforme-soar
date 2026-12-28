#!/usr/bin/env python3
"""Contrôle de la tâche 2 : un dossier avec son observable, analysé par Cortex, puis clos."""
import importlib.util
import pathlib
import sys
import time

sys.dont_write_bytecode = True
ici = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("incidents", ici / "configurer-incidents.py")
inc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inc)
env = inc.lire_env()

t = inc.Api(f"http://{env['GESTION_IP']}:9000/thehive")
t.jeton(env["THEHIVE_API_KEY"])
cas = t.appel("POST", "/api/v1/case", {"title": "Contrôle de la tâche 2", "severity": 1, "tags": ["controle"],
                                       "description": "Créé par scripts/verifier-incidents.py"})[1]
print(f"OK    dossier n° {cas['number']} créé par l'API avec le compte de service")
# 8.8.8.8 : adresse publique connue, sans rapport avec le laboratoire.
obs = t.appel("POST", f"/api/v1/case/{cas['_id']}/observable",
              {"dataType": "ip", "data": "8.8.8.8", "tlp": 1, "pap": 1, "tags": ["controle"]})[1][0]
print("OK    observable ajouté")

echecs = 0
if env.get("OTX_API_KEY"):
    # OTX répond pour une IP même avec une clé fausse : on contrôle donc la clé elle-même.
    otx = inc.Api("https://otx.alienvault.com")
    otx.entetes = {"X-OTX-API-KEY": env["OTX_API_KEY"]}
    code, _ = otx.appel("GET", "/api/v1/users/me", attendu=None)
    if code == 200:
        print("OK    clé OTX acceptée")
    else:
        echecs += 1
        print(f"ÉCHEC clé OTX refusée : HTTP {code}. Relance -Action Cles.")
for nom, (variable, _) in inc.ANALYSEURS.items():
    if variable and not env.get(variable):
        print(f"--    {nom} : NON TESTÉ, pas de clé")
        continue
    job = t.appel("POST", "/api/connector/cortex/job",
                  {"cortexId": "cortex", "analyzerId": nom, "artifactId": obs["_id"]})[1]
    ident = job.get("_id") or job["id"]
    for _ in range(40):
        job = t.appel("GET", f"/api/connector/cortex/job/{ident}")[1]
        if job["status"] not in ("Waiting", "InProgress"):
            break
        time.sleep(3)
    resume = [f"{x['namespace']}:{x['predicate']}={x['value']}"
              for x in ((job.get("report") or {}).get("summary") or {}).get("taxonomies", [])]
    if job["status"] == "Success":
        print(f"OK    {nom} : {', '.join(resume) or 'rapport reçu'}")
    else:
        echecs += 1
        print(f"ÉCHEC {nom} : {job['status']} {str((job.get('report') or {}).get('errorMessage'))[:300]}")

t.appel("PATCH", f"/api/v1/case/{cas['_id']}", {"status": "Other", "summary": "Contrôle terminé"})
print("OK    dossier clos")
raise SystemExit(1 if echecs else 0)
