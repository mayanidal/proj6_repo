import pandas as pd

CATEGORICAL_COLUMNS = [
    "proto",
    "service",
    "state",
]


def engineer_features(
    data: dict,
    feature_columns: list[str],
    scaler,
):
    """
    Apply the same feature engineering steps used
    during model training.
    """

    df = pd.DataFrame([data])

    # One-hot encode categorical features
    df = pd.get_dummies(
        df,
        columns=CATEGORICAL_COLUMNS,
        dtype=int,
    )

    # Match the exact training feature order
    df = df.reindex(
        columns=feature_columns,
        fill_value=0,
    )

    # Scale using the saved training scaler
    df_scaled = scaler.transform(df)

    return pd.DataFrame(
        df_scaled,
        columns=feature_columns,
    )