#!/usr/bin/env python3
"""Envoie au workflow 1 une alerte SIMULÉE, pour tester l'enrichissement avec une IP publique.

L'IP du laboratoire est privée, donc sans réputation. Le dossier créé porte « ALERTE SIMULÉE ».
Usage : rejouer-alerte.py <IP publique> [5763|40112]
"""
import importlib.util
import ipaddress
import pathlib
import sys
import time

sys.dont_write_bytecode = True
ici = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("incidents", ici / "configurer-incidents.py")
inc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inc)

if len(sys.argv) < 2:
    sys.exit(__doc__)
ip = str(ipaddress.IPv4Address(sys.argv[1]))
regle = sys.argv[2] if len(sys.argv) > 2 else "5763"
textes = {"5763": (10, "sshd: brute force trying to get access to the system. Authentication failed."),
          "40112": (12, "Multiple authentication failures followed by a success.")}
niveau, texte = textes[regle]
env = inc.lire_env()
api = inc.Api(f"http://{env['GESTION_IP']}:5678")
api.entetes = {"X-SOAR-Token": env["SOAR_WEBHOOK_TOKEN"]}
code, _ = api.appel("POST", "/webhook/ssh-force-brute", {
    "soar_simulation": True, "id": f"simulee-{int(time.time())}",
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000%z"),
    "rule": {"id": regle, "level": niveau, "description": texte},
    "agent": {"id": "001", "name": "victime"}, "data": {"srcip": ip, "dstuser": "stagiaire"}})
print(f"Alerte simulée envoyée pour {ip}, règle {regle} : HTTP {code}")
