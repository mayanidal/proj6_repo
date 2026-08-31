function ThreatTable({ threats }) {

  return (
    <div className="table-card">

      <h2>Recent Threats</h2>

      {threats.length === 0 ? (
        <p>No threats detected yet.</p>
      ) : (
        <div className="threat-table">

          <div className="table-header">
            <span>Classification</span>
            <span>Score</span>
            <span>Risk</span>
            <span>Status</span>
          </div>

          {threats
            .slice()
            .reverse()
            .map((threat, index) => (

              <div
                className="table-row"
                key={index}
              >

                <span>
                  {threat.classification}
                </span>

                <span>
                  {threat.anomaly_score}
                </span>

                <span>
                  {threat.risk_level}
                </span>

                <span>
                  {threat.is_anomaly
                    ? 'ANOMALY'
                    : 'NORMAL'}
                </span>

              </div>

            ))}

        </div>
      )}

    </div>
  )
}

export default ThreatTable