#!/usr/bin/env python3
"""Remplace les mots de passe des comptes analyste de TheHive et de n8n. Rien n'est affiché.

Les nouvelles valeurs sont écrites dans .env, sous THEHIVE_ANALYSTE_PASSWORD et N8N_OWNER_PASSWORD.
"""
import importlib.util
import pathlib
import secrets
import sys

sys.dont_write_bytecode = True
ici = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("incidents", ici / "configurer-incidents.py")
inc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inc)
env = inc.lire_env()

nouveau = "Th1." + secrets.token_hex(14)
t = inc.Api(f"http://{env['GESTION_IP']}:9000/thehive")
t.basique(inc.ADMIN, env["THEHIVE_ADMIN_PASSWORD"])
t.appel("POST", f"/api/v1/user/{inc.ANALYSTE}/password/set", {"password": nouveau})
inc.ecrire_env("THEHIVE_ANALYSTE_PASSWORD", nouveau)
print("OK    TheHive : mot de passe de l'analyste remplacé")

nouveau = "Sn1" + secrets.token_hex(14)
n = inc.Api(f"http://{env['GESTION_IP']}:5678")
n.appel("POST", "/rest/login", {"emailOrLdapLoginId": inc.ANALYSTE, "password": env["N8N_OWNER_PASSWORD"]})
n.appel("PATCH", "/rest/me/password", {"currentPassword": env["N8N_OWNER_PASSWORD"], "newPassword": nouveau})
inc.ecrire_env("N8N_OWNER_PASSWORD", nouveau)
print("OK    n8n : mot de passe du propriétaire remplacé")
