def calculate_risk(anomaly_score, is_anomaly):
    """
    Convert Isolation Forest output into
    an application-level risk classification.
    """

    # Normal behavior
    if not is_anomaly:
        return "Normal"

    # Isolation Forest anomaly scores:
    # Lower scores indicate stronger anomalies.

    if anomaly_score < -0.20:
        return "Critical"

    elif anomaly_score < -0.10:
        return "High"

    elif anomaly_score < -0.05:
        return "Medium"

    else:
        return "Low"