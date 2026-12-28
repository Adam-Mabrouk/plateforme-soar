#!/usr/bin/env python3
"""Crée les comptes limités de n8n, importe ses identifiants et publie les workflows.

Relançable sans risque : tout ce qui existe est mis à jour.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
RACINE = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("incidents", RACINE / "scripts/configurer-incidents.py")
inc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inc)
PROPRIETAIRE = "analyste@soar.labo"


def compose(pile, *args, entree=None):
    r = subprocess.run(["docker", "compose", "--env-file", ".env", "-f", f"deploy/{pile}/docker-compose.yml", *args],
                       cwd=RACINE, input=entree, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"ÉCHEC docker compose {pile} {args[0]} : {(r.stderr or r.stdout)[-600:]}")
    return r.stdout


def curl(service, methode, url, corps=None, compte=None, jeton=None, ca=None):
    """Appelle une API interne depuis son propre conteneur. Les secrets passent par l'entrée standard."""
    conf = [f'request = "{methode}"', f'url = "{url}"', "silent", 'write-out = "\\n%{http_code}"',
            'header = "Content-Type: application/json"', f'cacert = "{ca}"' if ca else "insecure"]
    if compte:
        conf.append(f'user = "{compte}"')
    if jeton:
        conf.append(f'header = "Authorization: Bearer {jeton}"')
    if corps is not None:
        conf.append("data = " + json.dumps(json.dumps(corps)))
    texte, code = compose("wazuh", "exec", "-T", service, "curl", "-K", "-", entree="\n".join(conf)).rsplit("\n", 1)
    return int(code), json.loads(texte or "{}")


def exiger(quoi, reponse, codes=(200, 201)):
    if reponse[0] not in codes:
        raise SystemExit(f"ÉCHEC {quoi} : HTTP {reponse[0]} {str(reponse[1])[:300]}")
    return reponse[1]


def compte_indexeur(env):
    """Lecture des alertes, rien d'autre."""
    base = "https://wazuh.indexer:9200/_plugins/_security/api"
    commun = {"compte": f"admin:{env['INDEXER_PASSWORD']}",
              "ca": "/usr/share/wazuh-indexer/config/certs/root-ca.pem"}
    for chemin, corps in (
        ("roles/soar_lecture", {"index_permissions": [{"index_patterns": ["wazuh-alerts-*"],
                                                       "allowed_actions": ["read"]}]}),
        ("internalusers/soar_n8n", {"password": env["INDEXER_LECTURE_PASSWORD"]}),
        ("rolesmapping/soar_lecture", {"users": ["soar_n8n"]}),
    ):
        exiger(chemin, curl("wazuh.indexer", "PUT", f"{base}/{chemin}", corps, **commun))
    print("OK    indexeur : compte soar_n8n, lecture des alertes seulement")


def compte_wazuh(env):
    """Lancer une réponse active sur un agent, rien d'autre."""
    base = "https://localhost:55000"
    jeton = exiger("connexion à l'API Wazuh", curl("wazuh.manager", "POST", f"{base}/security/user/authenticate",
                   compte=f"wazuh-wui:{env['WAZUH_API_PASSWORD']}"))["data"]["token"]

    def api(methode, chemin, corps=None):
        return exiger(chemin, curl("wazuh.manager", methode, f"{base}/security/{chemin}", corps, jeton=jeton))

    def chercher(genre, critere):
        lignes = api("GET", f"{genre}?limit=500")["data"]["affected_items"]
        return next((x["id"] for x in lignes if critere(x)), None)

    def assurer(genre, critere, corps):
        ident = chercher(genre, critere)
        if ident is None:
            rep = api("POST", genre, corps)
            ident = chercher(genre, critere)
            if ident is None:
                raise SystemExit(f"ÉCHEC création dans {genre} : {str(rep)[:300]}")
        return ident

    droit = {"actions": ["active-response:command"], "resources": ["agent:id:*"], "effect": "allow"}
    u = assurer("users", lambda x: x["username"] == "soar-n8n",
                {"username": "soar-n8n", "password": env["WAZUH_SOAR_PASSWORD"]})
    r = assurer("roles", lambda x: x["name"] == "soar_reponse", {"name": "soar_reponse"})
    # Wazuh refuse deux politiques au contenu identique : on reprend donc celle qui existe déjà.
    p = assurer("policies", lambda x: x["policy"] == droit, {"name": "soar_reponse_active", "policy": droit})
    api("POST", f"roles/{r}/policies?policy_ids={p}")
    api("POST", f"users/{u}/roles?role_ids={r}")
    if chercher("roles", lambda x: x["id"] == r and p in x["policies"] and u in x["users"]) is None:
        raise SystemExit("ÉCHEC le compte soar-n8n n'a pas reçu ses droits")
    print("OK    API Wazuh : compte soar-n8n, réponses actives seulement")


def n8n(env):
    api = inc.Api(f"http://{env['GESTION_IP']}:5678")
    api.attendre("/healthz/readiness")
    code, _ = api.appel("POST", "/rest/owner/setup", {"email": PROPRIETAIRE, "firstName": "Analyste",
                        "lastName": "SOC", "password": env["N8N_OWNER_PASSWORD"]}, attendu=(200, 400))
    print("OK    n8n : compte propriétaire " + ("créé" if code == 200 else "déjà présent"))

    entete, basique = "httpHeaderAuth", "httpBasicAuth"
    identifiants = [
        ("soarWebhook00001", "SOAR - jeton des webhooks", entete,
         {"name": "X-SOAR-Token", "value": env["SOAR_WEBHOOK_TOKEN"]}),
        ("soarTheHive00001", "SOAR - TheHive", entete,
         {"name": "Authorization", "value": f"Bearer {env['THEHIVE_API_KEY']}"}),
        ("soarCortex000001", "SOAR - Cortex", entete,
         {"name": "Authorization", "value": f"Bearer {env['CORTEX_API_KEY']}"}),
        ("soarWazuhApi0001", "SOAR - API Wazuh", basique,
         {"user": "soar-n8n", "password": env["WAZUH_SOAR_PASSWORD"]}),
        ("soarIndexeur0001", "SOAR - indexeur Wazuh", basique,
         {"user": "soar_n8n", "password": env["INDEXER_LECTURE_PASSWORD"]}),
    ]
    contenu = json.dumps([{"id": i, "name": n, "type": t, "data": d} for i, n, t, d in identifiants])
    # n8n chiffre ces identifiants à l'import. Le fichier en clair ne quitte pas la mémoire du conteneur.
    compose("n8n", "exec", "-T", "n8n", "sh", "-c",
            "umask 077; cat > /dev/shm/c.json; n8n import:credentials --input=/dev/shm/c.json; r=$?; "
            "rm -f /dev/shm/c.json; exit $r", entree=contenu)
    print(f"OK    n8n : {len(identifiants)} identifiants importés")

    fichiers = sorted((RACINE / "workflows/n8n").glob("*.json"))
    if not fichiers:
        raise SystemExit("ÉCHEC aucun workflow dans workflows/n8n")
    for f in fichiers:
        w = json.loads(f.read_text())
        compose("n8n", "exec", "-T", "n8n", "sh", "-c",
                f"cat > /tmp/w.json && n8n import:workflow --input=/tmp/w.json && n8n publish:workflow --id={w['id']}",
                entree=f.read_text())
        print(f"OK    n8n : « {w['name']} » importé et publié")
    # Les webhooks publiés en ligne de commande ne sont pris en compte qu'au démarrage.
    compose("n8n", "restart", "n8n")
    api.attendre("/healthz/readiness")


if __name__ == "__main__":
    e = inc.lire_env()
    for v in ("THEHIVE_API_KEY", "CORTEX_API_KEY", "N8N_ENCRYPTION_KEY"):
        if not e.get(v):
            sys.exit(f"{v} est vide : lance d'abord les étapes précédentes.")
    compte_indexeur(e)
    compte_wazuh(e)
    n8n(e)
