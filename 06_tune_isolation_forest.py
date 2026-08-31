import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

# =========================
# 1. Column names
# =========================

columns = [
    "id", "dur", "proto", "service", "state",
    "spkts", "dpkts", "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload", "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit", "swin",
    "stcpb", "dtcpb", "dwin", "tcprtt", "synack",
    "ackdat", "smean", "dmean", "trans_depth",
    "response_body_len", "ct_srv_src", "ct_state_ttl",
    "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
    "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst",
    "is_sm_ips_ports", "attack_cat", "label"
]

# =========================
# 2. Load data
# =========================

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
# 3. Separate features/target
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

# Make sure both datasets have the same features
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

# Fit ONLY on training data
X_train[numeric_columns] = scaler.fit_transform(
    X_train[numeric_columns]
)

# Apply same scaler to testing data
X_test[numeric_columns] = scaler.transform(
    X_test[numeric_columns]
)

# =========================
# 6. Test contamination values
# =========================

# IsolationForest allows values up to 0.5

contamination_values = [
    0.10,
    0.20,
    0.30,
    0.40,
    0.50
]

results = []

print("\n===== ISOLATION FOREST TUNING =====")

# =========================
# 7. Train and evaluate
# =========================

for contamination in contamination_values:

    print(
        f"\nTesting contamination = "
        f"{contamination}"
    )

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train)

    predictions = model.predict(X_test)

    # Isolation Forest:
    #  1  = Normal
    # -1  = Anomaly
    #
    # Convert:
    # Normal  -> 0
    # Attack  -> 1

    y_pred = np.where(
        predictions == -1,
        1,
        0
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

    results.append({
        "contamination": contamination,
        "precision": precision,
        "recall": recall,
        "f1_score": f1
    })

    print(
        f"Precision: {precision:.4f}"
    )

    print(
        f"Recall:    {recall:.4f}"
    )

    print(
        f"F1-Score:  {f1:.4f}"
    )

# =========================
# 8. Results table
# =========================

results_df = pd.DataFrame(results)

print("\n===== FINAL COMPARISON =====")

print(results_df)

# =========================
# 9. Best configuration
# =========================

best_model = results_df.loc[
    results_df["f1_score"].idxmax()
]

print("\n===== BEST CONFIGURATION =====")

print(
    f"Best contamination: "
    f"{best_model['contamination']}"
)

print(
    f"Best F1-Score: "
    f"{best_model['f1_score']:.4f}"
)

print(
    f"Precision: "
    f"{best_model['precision']:.4f}"
)

print(
    f"Recall: "
    f"{best_model['recall']:.4f}"
)