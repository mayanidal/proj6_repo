import pandas as pd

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
# 2. Load training dataset
# =========================

df = pd.read_csv(
    "data/UNSW_NB15_testing-set.csv",
    sep="\t",
    header=None,
    names=columns
)

print("Dataset shape:", df.shape)

# =========================
# 3. Rule-based detection
# =========================

df["rule_score"] = 0

# Rule 1: Very high network rate
df.loc[df["rate"] > df["rate"].quantile(0.95), "rule_score"] += 1

# Rule 2: High source packets
df.loc[df["spkts"] > df["spkts"].quantile(0.95), "rule_score"] += 1

# Rule 3: High destination packets
df.loc[df["dpkts"] > df["dpkts"].quantile(0.95), "rule_score"] += 1

# Rule 4: High source bytes
df.loc[df["sbytes"] > df["sbytes"].quantile(0.95), "rule_score"] += 1

# Rule 5: High destination bytes
df.loc[df["dbytes"] > df["dbytes"].quantile(0.95), "rule_score"] += 1

# Rule 6: Suspicious connection state
df.loc[df["state"].isin(["INT", "CON"]), "rule_score"] += 1

# =========================
# 4. Convert score to threat level
# =========================

def classify_threat(score):

    if score >= 5:
        return "Critical"

    elif score >= 4:
        return "High"

    elif score >= 2:
        return "Medium"

    elif score == 1:
        return "Low"

    else:
        return "Normal"


df["threat_level"] = df["rule_score"].apply(classify_threat)

# =========================
# 5. Results
# =========================

print("\n===== RULE-BASED RESULTS =====")

print("\nThreat Level Distribution:")
print(df["threat_level"].value_counts())

print("\nRule Score Distribution:")
print(df["rule_score"].value_counts())

print("\nSample Results:")
print(
    df[
        [
            "proto",
            "service",
            "state",
            "rate",
            "spkts",
            "dpkts",
            "rule_score",
            "threat_level",
            "attack_cat",
            "label"
        ]
    ].head(20)
)

# =========================
# 6. Detection performance
# =========================

df["rule_prediction"] = (df["rule_score"] >= 2).astype(int)

print("\n===== RULE DETECTION PERFORMANCE =====")

print(
    pd.crosstab(
        df["label"],
        df["rule_prediction"],
        rownames=["Actual"],
        colnames=["Predicted"]
    )
)

print("\nRule-based detection completed successfully!")