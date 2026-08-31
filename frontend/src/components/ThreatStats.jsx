import { useEffect, useState } from 'react'

const API_URL = 'http://127.0.0.1:8000'

function ThreatStats() {
  const [stats, setStats] = useState({
    total_analyses: 0,
    suspicious_threats: 0,
    risk_counts: {
      Low: 0,
      Medium: 0,
      High: 0,
      Critical: 0,
    },
  })

  async function loadStats() {
    try {
      const response = await fetch(
        `${API_URL}/api/threats/stats`
      )

      if (!response.ok) {
        throw new Error('Failed to load statistics')
      }

      const data = await response.json()

      setStats(data)

    } catch (error) {
      console.error('Stats error:', error)
    }
  }

  useEffect(() => {
    loadStats()

    const interval = setInterval(
      loadStats,
      3000
    )

    return () => clearInterval(interval)
  }, [])

  return (
    <section className="stats-section">

      <h2>Threat Intelligence Overview</h2>

      <div className="stats-grid">

        <div className="stat-card">
          <span>Total Analyses</span>
          <strong>{stats.total_analyses}</strong>
        </div>

        <div className="stat-card">
          <span>Suspicious Activities</span>
          <strong>{stats.suspicious_threats}</strong>
        </div>

        <div className="stat-card">
          <span>High Risk</span>
          <strong>{stats.risk_counts.High}</strong>
        </div>

        <div className="stat-card">
          <span>Critical</span>
          <strong>{stats.risk_counts.Critical}</strong>
        </div>

      </div>

    </section>
  )
}

export default ThreatStats