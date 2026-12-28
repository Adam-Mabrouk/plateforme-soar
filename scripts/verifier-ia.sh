#!/usr/bin/env bash
# L'IA est-elle joignable ? L'essai part du conteneur qui l'appelle, avec le nom utilisé par le workflow 3 :
# Ollama refuse (403) les noms qui ne finissent pas par .internal, .local ou .localhost.
exec docker exec soar-tracecat-executor-1 python -c \
  "import urllib.request as u; u.urlopen('http://ollama.internal:11434/api/version', timeout=5)"
