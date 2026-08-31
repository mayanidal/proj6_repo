import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

# =========================
# 1. Load dataset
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

df = pd.read_csv(
    "data/UNSW_NB15_testing-set.csv",
    sep="\t",
    header=None,
    names=columns
)

# =========================
# 2. Create rule score
# =========================

df["rule_score"] = 0

df.loc[
    df["rate"] > df["rate"].quantile(0.95),
    "rule_score"
] += 1

df.loc[
    df["spkts"] > df["spkts"].quantile(0.95),
    "rule_score"
] += 1

df.loc[
    df["dpkts"] > df["dpkts"].quantile(0.95),
    "rule_score"
] += 1

df.loc[
    df["sbytes"] > df["sbytes"].quantile(0.95),
    "rule_score"
] += 1

df.loc[
    df["dbytes"] > df["dbytes"].quantile(0.95),
    "rule_score"
] += 1

df.loc[
    df["state"].isin(["INT", "CON"]),
    "rule_score"
] += 1

# =========================
# 3. Binary prediction
# =========================

y_true = df["label"]
y_pred = (df["rule_score"] >= 2).astype(int)

# =========================
# 4. Metrics
# =========================

accuracy = accuracy_score(y_true, y_pred)
precision = precision_score(y_true, y_pred)
recall = recall_score(y_true, y_pred)
f1 = f1_score(y_true, y_pred)

print("===== RULE-BASED MODEL EVALUATION =====")

print(f"\nAccuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1-Score : {f1:.4f}")

print("\n===== CONFUSION MATRIX =====")
print(confusion_matrix(y_true, y_pred))

print("\n===== CLASSIFICATION REPORT =====")
print(
    classification_report(
        y_true,
        y_pred,
        target_names=["Normal", "Attack"]
    )
)