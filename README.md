# Détection d'attaques réseau (SYN flood) par Machine Learning

Projet de détection d'intrusion basé sur la capture de trafic avec Wireshark/tshark, l'entraînement de modèles scikit-learn et un déploiement avec Flask.

**Auteure :** Betty Seck, LRSI3-1, UCAO

## 1. Objectif

- Collecter du trafic réseau réel (normal et attaque) avec Wireshark/tshark.
- Construire un jeu de données de 10 000 échantillons, exporté sous Excel.
- Entraîner, tester et évaluer plusieurs modèles de classification.
- Déployer le meilleur modèle dans une application Flask.

## 2. Architecture

Trois machines virtuelles VMware sur le même réseau (192.168.223.0/24) :

| Machine | Système | IP | Rôle |
| --- | --- | --- | --- |
| betty-VMware-Virtual-Platform | Ubuntu | 192.168.223.133 | Client : capture tshark, entraînement, application Flask |
| cli-nas01 | Ubuntu Server | 192.168.223.142 | Serveur web Apache2 (cible) |
| kali | Kali Linux | 192.168.223.153 | Machine attaquante |

## 3. Collecte des données

**Trafic normal (label 0)**

```bash
tshark -i ens33 -f "host 192.168.223.142 and port 80" -w normal.pcap
for i in $(seq 1 2500); do curl -s -o /dev/null http://192.168.223.142/; done
```

**Trafic d'attaque (label 1)**, depuis Kali :

```bash
nmap -sS -p 1-1000 192.168.223.142
sudo hping3 -S -p 80 --flood -c 5000 192.168.223.142
```

Capture côté client :

```bash
tshark -i ens33 -f "host 192.168.223.142 and host 192.168.223.153" -w attaque.pcap
```

Les fichiers pcap sont convertis en CSV avec tshark, puis une colonne `label` est ajoutée (0 ou 1).

## 4. Jeu de données

Le jeu fusionné (55 000 lignes) est déséquilibré. On tire au hasard 5 000 paquets normaux (`random_state=42`) pour les associer aux 5 000 paquets d'attaque.

- `dataset_balanced.csv` : 10 000 échantillons, 5 000 par classe
- `dataset.xlsx` : même jeu au format Excel

Variables utilisées : `ip.proto`, `frame.len`, `tcp.srcport`, `tcp.dstport`, `tcp.flags`, `tcp.len`, `tcp.window_size_value`.

Variables retirées : `ip.src`, `ip.dst` (le modèle apprendrait l'adresse, pas le comportement) et `frame.time_relative` (dépend de la durée de chaque capture).

## 5. Entraînement et évaluation

Séparation stratifiée 80 % (8 000) entraînement / 20 % (2 000) test, `random_state=42`.

| Modèle | Accuracy | Précision | Rappel | F1-score |
| --- | --- | --- | --- | --- |
| Random Forest | 1.00 | 1.00 | 1.00 | 1.00 |
| Decision Tree | 1.00 | 1.00 | 1.00 | 1.00 |
| Logistic Regression | 1.00 | 1.00 | 1.00 | 1.00 |

Le Random Forest est retenu. Variables les plus importantes : `frame.len` (0,602), `tcp.flags` (0,150) et `tcp.window_size_value` (0,144).

**Limites :** un seul type d'attaque, un environnement de laboratoire, une analyse paquet par paquet et une seule séparation 80/20 sans validation croisée. Les scores parfaits ne garantissent pas la même performance en conditions réelles.

## 6. Structure du dépôt

```
.
├── app.py                 # application Flask
├── templates/index.html   # formulaire de saisie
├── model.pkl              # Random Forest
├── columns.pkl            # ordre des variables
├── flags_encoder.pkl      # encodeur des drapeaux TCP
├── train_vscode.py        # script d'entraînement
├── dataset_balanced.csv
├── dataset.xlsx
├── requirements.txt
└── docs/captures/         # captures d'écran du TP
```

## 7. Lancer l'application

```bash
git clone https://github.com/seckbetty/detection-trafic-reseau.git
cd detection-trafic-reseau
python3 -m venv mlenv
source mlenv/bin/activate
pip install -r requirements.txt
python app.py
```

L'application écoute sur `0.0.0.0:5000` (par exemple http://192.168.223.133:5000).

- `GET /` : formulaire de saisie des sept variables
- `POST /predict` : renvoie un JSON avec `label`, `prediction` et `probabilites`

**Exemple (paquet SYN d'attaque) :** `ip.proto=6, frame.len=60, tcp.srcport=43960, tcp.dstport=80, tcp.flags=0x0002, tcp.len=0, tcp.window_size_value=64240`

Réponse : `{"label":"Attaque","prediction":1,"probabilites":[0.28,0.72]}`

## 8. Captures d'écran

Les captures du TP se trouvent dans `docs/captures/`.

<!-- Ajouter les images avec : ![Description](docs/captures/nom_fichier.png) -->

## 9. Remarques de sécurité

- Le serveur de développement Flask (mode debug) ne convient pas à la production : utiliser gunicorn derrière un proxy inverse.
- Ne jamais publier de jeton d'accès GitHub (PAT) : il se traite comme un mot de passe.

## 10. Perspectives

- Caractéristiques par flux ou par fenêtre temporelle
- Autres attaques (scan de ports, UDP flood, brute force SSH) en classification multi-classes
- Validation croisée et test sur du trafic jamais vu
- Conteneurisation avec Docker
### Entraînement et évaluation

![Chargement du jeu de données](docs/captures/ml_chargement_dataset.jpg)

![Rapport Random Forest](docs/captures/ml_rapport_random_forest.jpg)

![Rapport Decision Tree](docs/captures/ml_rapport_decision_tree.jpg)

![Matrices de confusion](docs/captures/ml_matrices_confusion.jpg)

![Comparaison des modèles](docs/captures/ml_comparaison_modeles.jpg)

![Importance des variables](docs/captures/ml_importance_graphique.jpg)

![Sauvegarde du modèle](docs/captures/ml_importance_sauvegarde_modele.jpg)
