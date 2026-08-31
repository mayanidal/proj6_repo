import joblib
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
    "label",
]


# =========================
# 2. Load training data
# =========================

train_df = pd.read_csv(
    "data/UNSW_NB15_training-set.csv",
    sep="\t",
    header=None,
    names=columns,
)

test_df = pd.read_csv(
    "data/UNSW_NB15_testing-set.csv",
    sep="\t",
    header=None,
    names=columns,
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
    "state",
]

X_train = pd.get_dummies(
    X_train,
    columns=categorical_columns,
    dtype=int,
)

X_test = pd.get_dummies(
    X_test,
    columns=categorical_columns,
    dtype=int,
)


# =========================
# 5. Align features
# =========================

X_train, X_test = X_train.align(
    X_test,
    join="left",
    axis=1,
    fill_value=0,
)


# =========================
# 6. Scaling
# =========================

numeric_columns = X_train.select_dtypes(
    include=["int64", "float64"]
).columns

scaler = StandardScaler()

X_train[numeric_columns] = scaler.fit_transform(
    X_train[numeric_columns]
)

X_test[numeric_columns] = scaler.transform(
    X_test[numeric_columns]
)


# =========================
# 7. Final Isolation Forest
# =========================

print("\n===== TRAINING FINAL ISOLATION FOREST =====")

best_contamination = 0.50

model = IsolationForest(
    n_estimators=100,
    contamination=best_contamination,
    random_state=42,
    n_jobs=-1,
)

model.fit(X_train)

print("Final model training completed!")


# =========================
# 8. Predictions
# =========================

predictions = model.predict(X_test)

# Isolation Forest:
#  1  = Normal
# -1  = Anomaly
#
# Convert:
# Normal  -> 0
# Anomaly -> 1

y_pred = np.where(
    predictions == -1,
    1,
    0,
)


# =========================
# 9. Anomaly scores
# =========================

anomaly_scores = model.decision_function(X_test)


# =========================
# 10. Evaluation
# =========================

accuracy = accuracy_score(
    y_test,
    y_pred,
)

precision = precision_score(
    y_test,
    y_pred,
    zero_division=0,
)

recall = recall_score(
    y_test,
    y_pred,
    zero_division=0,
)

f1 = f1_score(
    y_test,
    y_pred,
    zero_division=0,
)


print("\n===== FINAL MODEL RESULTS =====")

print(f"Accuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1-Score : {f1:.4f}")


# =========================
# 11. Confusion Matrix
# =========================

print("\n===== CONFUSION MATRIX =====")

print(
    confusion_matrix(
        y_test,
        y_pred,
    )
)


# =========================
# 12. Classification Report
# =========================

print("\n===== CLASSIFICATION REPORT =====")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=[
            "Normal",
            "Attack",
        ],
        zero_division=0,
    )
)


# =========================
# 13. Prediction Distribution
# =========================

print("\n===== PREDICTION DISTRIBUTION =====")

print(
    pd.Series(y_pred).value_counts()
)


# =========================
# 14. Anomaly Score Summary
# =========================

print("\n===== ANOMALY SCORE SUMMARY =====")

print(
    pd.Series(anomaly_scores).describe()
)


# =========================
# 15. Save model
# =========================

joblib.dump(
    model,
    "models/isolation_forest.joblib",
)

joblib.dump(
    scaler,
    "models/scaler.joblib",
)

joblib.dump(
    list(X_train.columns),
    "models/feature_columns.joblib",
)

print("\n===== MODEL SAVING =====")

print("Saved:")
print("models/isolation_forest.joblib")
print("models/scaler.joblib")
print("models/feature_columns.joblib")

print("\n===== FINAL MODEL COMPLETED SUCCESSFULLY =====")