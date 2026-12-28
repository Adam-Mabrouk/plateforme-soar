#!/usr/bin/env python3
"""Exporte les traces d'un scénario : alertes Wazuh, exécutions n8n et Tracecat, dossiers TheHive.

Usage : exporter-traces.py <dossier de sortie> <début, en secondes depuis 1970> [--attendre-decision]
--attendre-decision : attend d'abord que les workflows en pause aient reçu leur réponse, ou que le délai soit passé.
Les mots de passe, clés et jetons sont remplacés par « *** ».
"""
import importlib.util
import json
import pathlib
import re
import sys
import time
import urllib.parse

sys.dont_write_bytecode = True
ici = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("n8n", ici / "configurer-n8n.py")
outils = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outils)
spec = importlib.util.spec_from_file_location("tracecat", ici / "configurer-tracecat.py")
tracecat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tracecat)
env = outils.inc.lire_env()
SECRETS = [v for k, v in env.items() if re.search(r"PASSWORD|SECRET|KEY|TOKEN", k) and len(v) >= 8]


def masquer(texte):
    for s in SECRETS:
        texte = texte.replace(s, "***")
    texte = re.sub(r"signature=[\w%-]+", "signature=***", texte)
    texte = re.sub(r"(XSRF-TOKEN=)[^;\"\\\s]+", r"\1***", texte)
    texte = re.sub(r"eyJ[\w-]{10,}\.[\w-]+\.[\w-]+", "***", texte)
    return re.sub(r'(?i)(basic|bearer) [\w.+/=-]{12,}', r"\1 ***", texte)


def deplier(donnees):
    """n8n enregistre une exécution sous forme de tableau de références : on la rend lisible."""
    t = json.loads(donnees)

    def ref(v, vus):
        if not isinstance(v, str) or not v.isdigit():
            return v
        if v in vus:
            return "(référence circulaire)"
        return valeur(t[int(v)], vus | {v})

    def valeur(o, vus):
        if isinstance(o, dict):
            return {k: ref(v, vus) for k, v in o.items()}
        if isinstance(o, list):
            return [ref(v, vus) for v in o]
        return o
    return valeur(t[0], frozenset())


def ecrire(dossier, nom, objet):
    (dossier / nom).write_text(masquer(json.dumps(objet, indent=2, ensure_ascii=False)) + "\n")


def connexion_n8n():
    n = outils.inc.Api(f"http://{env['GESTION_IP']}:5678")
    n.appel("POST", "/rest/login", {"emailOrLdapLoginId": outils.PROPRIETAIRE, "password": env["N8N_OWNER_PASSWORD"]})
    return n


def lister(n, debut):
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(debut))
    lignes = n.appel("GET", "/rest/executions?limit=50")[1]["data"]["results"]
    return [x for x in lignes if (x["startedAt"] or "9") >= iso]


def connexion_tracecat():
    """Rien si le workflow 3 n'est pas encore installé."""
    return tracecat.connexion(env)[0] if (ici.parent / "deploy/wazuh/genere/montage/etc/soar_tracecat").exists() else None


def lister_tracecat(t, debut):
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(debut))
    lignes = t.appel("GET", f"{t.espace}/workflow-executions?limit=50")[1] if t else []
    return [x for x in lignes if x["start_time"] >= iso]


def detail_tracecat(t, x):
    return t.appel("GET", f"{t.espace}/workflow-executions/{urllib.parse.quote(x['id'], safe='')}/compact")[1]


def attendre_decision(debut):
    n, t, annonce = connexion_n8n(), connexion_tracecat(), False
    for _ in range(480):   # 40 minutes au plus, les workflows n'en attendent que 30
        etats = [x["status"] for x in lister(n, debut)]
        suivis = lister_tracecat(t, debut)
        actifs = [x for x in suivis if x["status"] == "RUNNING"]
        if etats + suivis and not actifs and all(x not in ("new", "running", "waiting") for x in etats):
            return
        if not annonce and ("waiting" in etats or any(
                e["action_ref"] == "attendre_decision" for x in actifs for e in detail_tracecat(t, x)["events"])):
            tache = "Décider de la quarantaine" if "waiting" in etats else "Verrouiller le compte … ?"
            print(f"Le workflow attend ta décision : ouvre le dossier dans TheHive, tâche « {tache} ».", flush=True)
            annonce = True
        time.sleep(5)
    raise SystemExit("Le workflow n'a pas fini après 40 minutes.")


def main():
    attendre = "--attendre-decision" in sys.argv
    if len(sys.argv) != 3 + attendre:
        sys.exit(__doc__)
    sortie, debut = pathlib.Path(sys.argv[1]), int(sys.argv[2])
    sortie.mkdir(parents=True, exist_ok=True)

    if attendre:
        attendre_decision(debut)
    alertes = outils.exiger("lecture des alertes", outils.curl(
        "wazuh.indexer", "POST", "https://wazuh.indexer:9200/wazuh-alerts-*/_search",
        {"size": 500, "sort": [{"timestamp": "asc"}],
         "query": {"range": {"timestamp": {"gte": debut * 1000, "format": "epoch_millis"}}}},
        compte=f"soar_n8n:{env['INDEXER_LECTURE_PASSWORD']}",
        ca="/usr/share/wazuh-indexer/config/certs/root-ca.pem"))["hits"]["hits"]
    ecrire(sortie, "alertes-wazuh.json", [a["_source"] for a in alertes])

    n = connexion_n8n()
    for _ in range(40):   # la dernière alerte peut encore être en cours de traitement
        executions = lister(n, debut)
        if all(x["status"] not in ("new", "running") for x in executions):
            break
        time.sleep(3)
    for x in executions:
        d = n.appel("GET", f"/rest/executions/{x['id']}")[1]["data"]
        r = deplier(d["data"])["resultData"]
        ecrire(sortie, f"n8n-execution-{x['id']}.json", {
            "id": x["id"], "workflow": x.get("workflowName"), "statut": x["status"], "debut": x["startedAt"],
            "fin": x["stoppedAt"], "erreur": r.get("error"),
            "noeuds": {nom: [{"duree_ms": p.get("executionTime"), "erreur": p.get("error"),
                              "sorties": [[i.get("json") for i in s or []] for s in ((p.get("data") or {}).get("main") or [])]}
                             for p in passages] for nom, passages in r["runData"].items()}})

    tc = connexion_tracecat()
    suivis = lister_tracecat(tc, debut)
    for i, x in enumerate(suivis, 1):
        d = detail_tracecat(tc, x)
        ecrire(sortie, f"tracecat-execution-{i}.json", {
            "id": x["id"], "workflow": "3-compte-suspect", "statut": d["status"], "debut": d["start_time"], "fin": d["close_time"],
            "actions": [{k: e.get(k) for k in ("action_ref", "action_name", "status", "start_time", "close_time", "action_result", "action_error")}
                        for e in d["events"]]})

    t = outils.inc.Api(f"http://{env['GESTION_IP']}:9000/thehive")
    t.jeton(env["THEHIVE_API_KEY"])

    def requete(*etapes):
        return t.appel("POST", "/api/v1/query", {"query": list(etapes)})[1]
    dossiers = requete({"_name": "listCase"}, {"_name": "filter", "_gt": {"_field": "_createdAt", "_value": debut * 1000}})
    for c in dossiers:
        lui = {"_name": "getCase", "idOrName": c["_id"]}
        ecrire(sortie, f"thehive-dossier-{c['number']}.json", {
            "dossier": c, **{k: requete(lui, {"_name": k}) for k in ("comments", "tasks", "observables")},
            "journaux_des_taches": requete(lui, {"_name": "tasks"}, {"_name": "logs"})})   # dont le motif d'une décision
    revues = requete({"_name": "listAlert"}, {"_name": "filter", "_gt": {"_field": "_createdAt", "_value": debut * 1000}})
    if revues:
        ecrire(sortie, "thehive-alertes.json", revues)
    print(f"{len(alertes)} alertes Wazuh, {len(executions)} exécutions n8n, {len(suivis)} exécutions Tracecat, {len(dossiers)} dossiers et {len(revues)} alertes TheHive")
    for c in dossiers:
        print(f"Dossier n° {c['number']} : {c['title']}, gravité {c['severity']}, statut {c['status']}")


if __name__ == "__main__":
    main()
