
import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.metrics import confusion_matrix

BASE_DIR = Path(__file__).resolve().parent

dataset = pd.read_csv(
    BASE_DIR / "datasets" / "login_dataset.csv"
)

features = [
    "failedAttempts",
    "loginHour",
    "isNewDevice",
    "isNewIP",
    "requestsPerMinute",
    "isUnusualLocation"
]

X = dataset[features]
y = dataset["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

model = IsolationForest(
    n_estimators=200,
    contamination=0.10,
    random_state=42,
    n_jobs=-1
)

print("Training Isolation Forest model...")

model.fit(X_train)

predictions = model.predict(X_test)

# Isolation Forest:
#  1 = normal
# -1 = anomaly

predictions = (predictions == -1).astype(int)

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Normal", "Anomaly"]
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

model_dir = BASE_DIR / "models"
model_dir.mkdir(exist_ok=True)

model_path = model_dir / "isolation_forest.joblib"

joblib.dump(model, model_path)

print("\nAI model trained successfully!")
print("Model saved to:", model_path)
