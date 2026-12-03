
import joblib
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = (
    BASE_DIR / "models" / "isolation_forest.joblib"
)

model = joblib.load(MODEL_PATH)

FEATURES = [
    "failedAttempts",
    "loginHour",
    "isNewDevice",
    "isNewIP",
    "requestsPerMinute",
    "isUnusualLocation"
]

# Adaptive authentication thresholds
MEDIUM_RISK_THRESHOLD = 30
HIGH_RISK_THRESHOLD = 60


def predict_risk(data):

    features = pd.DataFrame(
        [data],
        columns=FEATURES
    )

    prediction = int(model.predict(features)[0])

    anomaly_score = float(
        model.decision_function(features)[0]
    )

    risk_score = round(
        max(0, min(100, 50 - anomaly_score * 200)),
        2
    )

    # Adaptive risk classification
    if risk_score >= HIGH_RISK_THRESHOLD:
        risk_level = "HIGH"
        recommendation = "BLOCK"

    elif risk_score >= MEDIUM_RISK_THRESHOLD:
        risk_level = "MEDIUM"
        recommendation = "REQUIRE_MFA"

    else:
        risk_level = "LOW"
        recommendation = "ALLOW"

    return {
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "isAnomaly": prediction == -1,
        "anomalyScore": round(anomaly_score, 6),
        "recommendation": recommendation,
        "algorithm": "Isolation Forest"
    }
