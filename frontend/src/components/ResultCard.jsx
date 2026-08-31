function ResultCard({ result }) {
  const riskClass = result.risk_level?.toLowerCase() || 'low'

  return (
    <div className={`result-card ${riskClass}`}>

      <div className="result-header">
        <div>
          <h2>Detection Result</h2>
          <p>AI-powered network traffic analysis</p>
        </div>

        <div className={`risk-badge ${riskClass}`}>
          {result.risk_level}
        </div>
      </div>

      <div className="result-grid">

        <div className="result-item">
          <span>Classification</span>
          <strong>{result.classification}</strong>
        </div>

        <div className="result-item">
          <span>Anomaly Score</span>
          <strong>{result.anomaly_score}</strong>
        </div>

        <div className="result-item">
          <span>Risk Level</span>
          <strong>{result.risk_level}</strong>
        </div>

        <div className="result-item">
          <span>Anomaly Detected</span>
          <strong className={result.is_anomaly ? 'danger-text' : 'safe-text'}>
            {result.is_anomaly ? 'YES' : 'NO'}
          </strong>
        </div>

      </div>

      {result.crewai_report && (
        <div className="crewai-report">
          <h3>🤖 AI Security Analysis</h3>

          <div className="report-content">
            {result.crewai_report}
          </div>
        </div>
      )}

    </div>
  )
}

export default ResultCard
