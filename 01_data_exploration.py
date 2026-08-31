import pandas as pd

# UNSW-NB15 column names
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

# IMPORTANT:
# The downloaded files contain the datasets with the names reversed.
# The file called testing-set contains the larger training dataset.
train_path = "data/UNSW_NB15_testing-set.csv"
test_path = "data/UNSW_NB15_training-set.csv"

# Read CSV files without assuming the first row is the header
train_df = pd.read_csv(
    train_path,
    sep="\t",
    header=None,
    names=columns
)

test_df = pd.read_csv(
    test_path,
    sep="\t",
    header=None,
    names=columns
)

print("===== TRAINING DATA =====")
print("Shape:", train_df.shape)
print(train_df.head())

print("\n===== TESTING DATA =====")
print("Shape:", test_df.shape)
print(test_df.head())

print("\n===== COLUMNS =====")
print(train_df.columns.tolist())

print("\n===== DATA TYPES =====")
print(train_df.dtypes)

print("\n===== MISSING VALUES =====")
print(train_df.isnull().sum())

print("\n===== TARGET DISTRIBUTION =====")
print(train_df["label"].value_counts())

print("\n===== ATTACK TYPES =====")
print(train_df["attack_cat"].value_counts())