function AlertPanel({ alert }) {
  if (!alert) {
    return (
      <section className="alert-panel">
        <h2>Security Alerts</h2>

        <div className="no-alert">
          <span>🟢</span>
          <p>No active security alerts</p>
        </div>
      </section>
    )
  }

  const threat = alert.threat

  return (
    <section
      className={`alert-panel ${threat.risk_level.toLowerCase()}`}
    >
      <div className="alert-header">
        <h2>🚨 Security Alert</h2>

        <span className="alert-status">
          {threat.risk_level}
        </span>
      </div>

      <div className="alert-content">

        <div className="alert-item">
          <span>Classification</span>
          <strong>
            {threat.classification}
          </strong>
        </div>

        <div className="alert-item">
          <span>Anomaly Score</span>
          <strong>
            {threat.anomaly_score}
          </strong>
        </div>

        <div className="alert-item">
          <span>Risk Level</span>
          <strong>
            {threat.risk_level}
          </strong>
        </div>

        <div className="alert-item">
          <span>Status</span>
          <strong>
            {threat.is_anomaly
              ? 'ANOMALY DETECTED'
              : 'NORMAL'}
          </strong>
        </div>

      </div>

      {threat.crewai_report && (
        <div className="alert-report">
          <h3>🤖 AI Security Analysis</h3>

          <p>
            {threat.crewai_report}
          </p>
        </div>
      )}

    </section>
  )
}

export default AlertPanel