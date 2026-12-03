
import numpy as np
import pandas as pd
from pathlib import Path

rng = np.random.default_rng(42)

BASE_DIR = Path(__file__).resolve().parent
DATASET_DIR = BASE_DIR / "datasets"
DATASET_DIR.mkdir(exist_ok=True)

normal_count = 9000
anomaly_count = 1000

# Simulated normal login behavior
normal = pd.DataFrame({
    "failedAttempts": rng.integers(0, 3, normal_count),
    "loginHour": rng.integers(7, 23, normal_count),
    "isNewDevice": rng.binomial(1, 0.08, normal_count),
    "isNewIP": rng.binomial(1, 0.10, normal_count),
    "requestsPerMinute": rng.integers(1, 5, normal_count),
    "isUnusualLocation": rng.binomial(1, 0.02, normal_count),
    "label": 0
})

# Simulated suspicious login behavior
anomalies = pd.DataFrame({
    "failedAttempts": rng.integers(3, 25, anomaly_count),
    "loginHour": rng.integers(0, 24, anomaly_count),
    "isNewDevice": rng.binomial(1, 0.75, anomaly_count),
    "isNewIP": rng.binomial(1, 0.80, anomaly_count),
    "requestsPerMinute": rng.integers(5, 60, anomaly_count),
    "isUnusualLocation": rng.binomial(1, 0.65, anomaly_count),
    "label": 1
})

dataset = pd.concat(
    [normal, anomalies],
    ignore_index=True
)

dataset = dataset.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

file_path = DATASET_DIR / "login_dataset.csv"

dataset.to_csv(file_path, index=False)

print("Dataset generated successfully!")
print("Total records:", len(dataset))
print("Normal records:", normal_count)
print("Anomaly records:", anomaly_count)
print("Saved to:", file_path)

print("\nDataset preview:")
print(dataset.head())
