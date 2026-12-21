"""
Entraînement et évaluation de modèles pour la détection de SYN flood.

Usage :
    python train_vscode.py          # entraîne et évalue (ne modifie aucun fichier .pkl)
    python train_vscode.py --save   # sauvegarde aussi model.pkl, columns.pkl, flags_encoder.pkl
"""
import sys

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier

# 1. Chargement du jeu équilibré (10 000 échantillons, 5 000 par classe)
df = pd.read_csv("dataset_balanced.csv")
print("Taille du jeu :", df.shape)
print(df["label"].value_counts())

# 2. Préparation : suppression des colonnes qui biaisent le modèle
df = df.drop(columns=["ip.src", "ip.dst", "frame.time_relative"], errors="ignore")

# Les drapeaux TCP (valeurs hexadécimales) sont transformés en entiers
flags_encoder = LabelEncoder()
df["tcp.flags"] = flags_encoder.fit_transform(df["tcp.flags"].astype(str))

features = [
    "ip.proto",
    "frame.len",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.len",
    "tcp.window_size_value",
]
X = df[features]
y = df["label"]

# 3. Séparation 80 % entraînement / 20 % test (stratifiée)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print("Entraînement :", len(X_train), "| Test :", len(X_test))

# 4. Trois modèles comparés
models = {
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "Logistic Regression": LogisticRegression(max_iter=1000),
}

results = []
trained = {}
for name, model in models.items():
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    trained[name] = model
    results.append(
        {
            "Modèle": name,
            "Accuracy": accuracy_score(y_test, pred),
            "Précision": precision_score(y_test, pred),
            "Rappel": recall_score(y_test, pred),
            "F1-score": f1_score(y_test, pred),
        }
    )
    print("\n=== " + name + " ===")
    print(classification_report(y_test, pred, target_names=["Normal", "Attaque"]))
    print("Matrice de confusion :")
    print(confusion_matrix(y_test, pred))

print("\nComparaison des modèles :")
print(pd.DataFrame(results).round(3).to_string(index=False))

# 5. Importance des variables (Random Forest)
rf = trained["Random Forest"]
importances = pd.Series(rf.feature_importances_, index=features).sort_values(ascending=False)
print("\nImportance des variables (Random Forest) :")
print(importances.round(3))

# 6. Sauvegarde du modèle retenu (seulement avec --save)
if "--save" in sys.argv:
    joblib.dump(rf, "model.pkl")
    joblib.dump(features, "columns.pkl")
    joblib.dump(flags_encoder, "flags_encoder.pkl")
    print("\nFichiers sauvegardés : model.pkl, columns.pkl, flags_encoder.pkl")
else:
    print("\n(Aucun fichier sauvegardé. Utiliser --save pour écraser les .pkl.)")
