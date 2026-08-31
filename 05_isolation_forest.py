import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler

# =========================
# 1. Column names
# =========================

columns = [
    "id",
    "dur",
    "proto",
    "service",
    "state",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "stcpb",
    "dtcpb",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_srv_src",
    "ct_state_ttl",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "ct_src_ltm",
    "ct_srv_dst",
    "is_sm_ips_ports",
    "attack_cat",
    "label"
]

# =========================
# 2. Load data
# =========================

# Correct:
# Training dataset -> training
# Testing dataset  -> testing

train_df = pd.read_csv(
    "data/UNSW_NB15_training-set.csv",
    sep="\t",
    header=None,
    names=columns
)

test_df = pd.read_csv(
    "data/UNSW_NB15_testing-set.csv",
    sep="\t",
    header=None,
    names=columns
)

print("Training shape:", train_df.shape)
print("Testing shape:", test_df.shape)

# =========================
# 3. Separate target
# =========================

y_train = train_df["label"]
y_test = test_df["label"]

X_train = train_df.drop(
    columns=["id", "label", "attack_cat"]
)

X_test = test_df.drop(
    columns=["id", "label", "attack_cat"]
)

# =========================
# 4. One-Hot Encoding
# =========================

categorical_columns = [
    "proto",
    "service",
    "state"
]

X_train = pd.get_dummies(
    X_train,
    columns=categorical_columns,
    dtype=int
)

X_test = pd.get_dummies(
    X_test,
    columns=categorical_columns,
    dtype=int
)

# Make both datasets use the same features
X_train, X_test = X_train.align(
    X_test,
    join="left",
    axis=1,
    fill_value=0
)

# =========================
# 5. Scaling
# =========================

numeric_columns = X_train.select_dtypes(
    include=["int64", "float64"]
).columns

scaler = StandardScaler()

# Fit scaler ONLY on training data
X_train[numeric_columns] = scaler.fit_transform(
    X_train[numeric_columns]
)

# Apply same scaler to testing data
X_test[numeric_columns] = scaler.transform(
    X_test[numeric_columns]
)

# =========================
# 6. Isolation Forest
# =========================

print("\n===== TRAINING ISOLATION FOREST =====")

model = IsolationForest(
    n_estimators=100,
    contamination=0.20,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train)

print("Model training completed!")

# =========================
# 7. Predictions
# =========================

predictions = model.predict(X_test)

# Isolation Forest:
#  1  = Normal
# -1  = Anomaly

# Convert:
# Normal  -> 0
# Anomaly -> 1

y_pred = np.where(
    predictions == -1,
    1,
    0
)

# =========================
# 8. Evaluation
# =========================

accuracy = accuracy_score(
    y_test,
    y_pred
)

precision = precision_score(
    y_test,
    y_pred,
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    zero_division=0
)

print("\n===== ISOLATION FOREST RESULTS =====")

print(f"Accuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1-Score : {f1:.4f}")

# =========================
# 9. Confusion Matrix
# =========================

print("\n===== CONFUSION MATRIX =====")

cm = confusion_matrix(
    y_test,
    y_pred
)

print(cm)

# =========================
# 10. Classification Report
# =========================

print("\n===== CLASSIFICATION REPORT =====")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=[
            "Normal",
            "Attack"
        ],
        zero_division=0
    )
)

# =========================
# 11. Prediction Distribution
# =========================

print("\n===== PREDICTION DISTRIBUTION =====")

print(
    pd.Series(y_pred).value_counts()
)

# =========================
# 12. Actual Distribution
# =========================

print("\n===== ACTUAL TEST DISTRIBUTION =====")

print(
    y_test.value_counts()
)