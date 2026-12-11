from flask import Flask, request, jsonify, render_template
import joblib
import pandas as pd

app = Flask(__name__)
model = joblib.load("model.pkl")
columns = joblib.load("columns.pkl")
flags_encoder = joblib.load("flags_encoder.pkl")

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()
    try:
        flags_val = flags_encoder.transform([str(data["tcp.flags"])])[0]
    except ValueError:
        flags_val = -1  # valeur jamais vue à l'entraînement

    row = {
        "ip.proto": data["ip.proto"],
        "frame.len": data["frame.len"],
        "tcp.srcport": data["tcp.srcport"],
        "tcp.dstport": data["tcp.dstport"],
        "tcp.flags": flags_val,
        "tcp.len": data["tcp.len"],
        "tcp.window_size_value": data["tcp.window_size_value"],
    }
    X = pd.DataFrame([row])[columns]
    pred = model.predict(X)[0]
    proba = model.predict_proba(X)[0].tolist()
    return jsonify({
        "prediction": int(pred),
        "label": "Attaque" if pred == 1 else "Normal",
        "probabilites": proba
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
