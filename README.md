# PyHunter — CyberOps

## Présentation

PyHunter est un outil de Threat Hunting et d'analyse d'incidents développé en Python dans un cadre académique.

## Fonctionnalités

- Analyse des captures réseau PCAP.
- Analyse des journaux Linux auth.log.
- Lecture des journaux Windows EVTX et XML.
- Détection Port Scan.
- Détection Brute Force SSH et RDP.
- Détection d'un brute force suivi d'une connexion réussie (compte probablement compromis).
- Détection DNS suspect par entropie de Shannon.
- Règles de détection configurables en YAML.
- Enrichissement des IOC avec VirusTotal.
- Cache local et fonctionnement hors ligne.
- Classification MITRE ATT&CK et phase de la Cyber Kill Chain.
- Chronologie de l'incident et procédure de réponse (confinement, éradication, récupération).
- Génération des rapports HTML et JSON.
- Options en ligne de commande et sources manquantes ignorées proprement.

## Installation

Python 3.11 est nécessaire.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Génération des données synthétiques

```powershell
.\.venv\Scripts\python.exe generate_data.py
.\.venv\Scripts\python.exe generate_rdp_data.py
```

## Initialisation du cache de démonstration

```powershell
New-Item -ItemType Directory -Path cache -Force
if (-not (Test-Path .\cache\virustotal.json)) { Copy-Item .\data\cti_demo.json .\cache\virustotal.json }
```

## Exécution

```powershell
.\.venv\Scripts\python.exe main.py
```

Options disponibles (`main.py --help`) :

| Option | Rôle |
|---|---|
| `-c`, `--config` | fichier de configuration (défaut : `config.yaml`) |
| `--pcap`, `--auth-log`, `--evtx` | fichiers à analyser à la place de ceux de la configuration |
| `--rules` | fichier de règles YAML |
| `-o`, `--output-dir` | dossier des rapports |
| `--online` | interroge VirusTotal (clé dans la variable `VT_API_KEY`) |

Exemple : analyser votre propre journal EVTX.

```powershell
.\.venv\Scripts\python.exe main.py --evtx chemin\vers\journal.evtx -o reports\evtx
```

En mode en ligne, chaque IOC n'est consulté qu'une fois par exécution et les appels respectent la limite gratuite de VirusTotal (4 requêtes par minute, réglable avec `rate_limit_seconds`).

## Consultation du rapport

```powershell
Start-Process .\reports\report.html
```

## Tests automatisés

```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```

## Résultats obtenus

- 71 événements analysés.
- 7 alertes de sécurité.
- 1 alerte critique (brute force SSH suivi d'une connexion réussie).
- 3 alertes de sévérité élevée.
- 3 alertes de sévérité moyenne.
- 5 règles de détection.
- 23 tests automatisés réussis.

## Limites

Les scénarios d'attaque utilisent des données synthétiques. La détection RDP est validée sur des événements XML synthétiques ; aucun fichier EVTX binaire n'est fourni dans le dépôt.

Les résultats synthétiques de réputation ne représentent pas de véritables évaluations VirusTotal.

## Sécurité

Ce projet est destiné exclusivement à un environnement académique et de laboratoire. Aucune attaque réelle n'est exécutée. Les clés API ne doivent jamais être publiées.

## Technologies

Python 3.11, Scapy, PyYAML, Requests, Jinja2, Python-evtx, Pytest et VirusTotal.
