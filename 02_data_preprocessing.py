import pandas as pd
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
# 2. Load datasets
# =========================

train_df = pd.read_csv(
    "data/UNSW_NB15_testing-set.csv",
    sep="\t",
    header=None,
    names=columns
)

test_df = pd.read_csv(
    "data/UNSW_NB15_training-set.csv",
    sep="\t",
    header=None,
    names=columns
)

print("Original training shape:", train_df.shape)
print("Original testing shape:", test_df.shape)

# =========================
# 3. Remove ID
# =========================

train_df = train_df.drop(columns=["id"])
test_df = test_df.drop(columns=["id"])

# =========================
# 4. Separate target
# =========================

y_train = train_df["label"]
y_test = test_df["label"]

# Remove target and attack category
X_train = train_df.drop(columns=["label", "attack_cat"])
X_test = test_df.drop(columns=["label", "attack_cat"])

# =========================
# 5. One-Hot Encoding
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

# Make sure both datasets have exactly the same columns
X_train, X_test = X_train.align(
    X_test,
    join="left",
    axis=1,
    fill_value=0
)

# =========================
# 6. Select numeric columns
# =========================

numeric_columns = X_train.select_dtypes(
    include=["int64", "float64"]
).columns

# =========================
# 7. Scaling
# =========================

scaler = StandardScaler()

X_train[numeric_columns] = scaler.fit_transform(
    X_train[numeric_columns]
)

X_test[numeric_columns] = scaler.transform(
    X_test[numeric_columns]
)

# =========================
# 8. Results
# =========================

print("\n===== PREPROCESSING RESULTS =====")

print("X_train shape:", X_train.shape)
print("X_test shape:", X_test.shape)

print("\nY_train distribution:")
print(y_train.value_counts())

print("\nY_test distribution:")
print(y_test.value_counts())

print("\nFinal feature count:", X_train.shape[1])

print("\nPreprocessing completed successfully!")