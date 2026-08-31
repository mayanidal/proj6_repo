function LiveThreatFeed({ alert }) {

  if (!alert) {
    return (
      <div className="live-feed">
        <h2>Live Threat Feed</h2>
        <p>Waiting for new threats...</p>
      </div>
    )
  }

  const threat = alert.threat

  return (
    <div className="live-feed alert">

      <h2>🔴 LIVE THREAT DETECTED</h2>

      <p>
        <strong>
          {threat.classification}
        </strong>
      </p>

      <p>
        Anomaly Score: {threat.anomaly_score}
      </p>

      <p>
        Risk Level: {threat.risk_level}
      </p>

    </div>
  )
}

export default LiveThreatFeed