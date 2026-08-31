import { useEffect, useState } from 'react'
import './App.css'

import AlertPanel from './components/AlertPanel'
import LiveThreatFeed from './components/LiveThreatFeed'
import ResultCard from './components/ResultCard'
import ThreatForm from './components/ThreatForm'
import ThreatStats from './components/ThreatStats'
import ThreatTable from './components/ThreatTable'

const API_URL = 'http://127.0.0.1:8000'
const WS_URL = 'ws://127.0.0.1:8000/ws/threats'

function App() {
  const [result, setResult] = useState(null)
  const [alert, setAlert] = useState(null)
  const [threats, setThreats] = useState([])

  // =========================
  // Load Threat History
  // =========================

  async function loadThreats() {
    try {
      const response = await fetch(
        `${API_URL}/api/threats`
      )

      if (!response.ok) {
        throw new Error('Failed to load threats')
      }

      const data = await response.json()

      setThreats(data.threats || [])
    } catch (error) {
      console.error(
        'Threat history error:',
        error
      )
    }
  }

  // =========================
  // Initial Load
  // =========================

  useEffect(() => {
    loadThreats()
  }, [])

  // =========================
  // WebSocket
  // =========================

  useEffect(() => {
    const ws = new WebSocket(WS_URL)

    ws.onopen = () => {
      console.log('WebSocket connected')
    }

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data)

        console.log(
          'WebSocket message:',
          data
        )

        if (data.type === 'THREAT_DETECTED') {
          // Show the new alert immediately
          setAlert(data)

          // Reload history from backend.
          // This prevents duplicate threats.
          loadThreats()
        }
      } catch (error) {
        console.error(
          'WebSocket message error:',
          error
        )
      }
    }

    ws.onerror = (error) => {
      console.error(
        'WebSocket error:',
        error
      )
    }

    ws.onclose = () => {
      console.log(
        'WebSocket disconnected'
      )
    }

    return () => {
      ws.close()
    }
  }, [])

  // =========================
  // Render Dashboard
  // =========================

  return (
    <div className="app">

      {/* Header */}
      <header className="header">
        <h1>
          Threat Intelligence Dashboard
        </h1>

        <p>
          AI-Powered Network Threat Detection
        </p>
      </header>

      <main className="container">

        {/* Statistics */}
        <ThreatStats />

        {/* Live Threat Feed */}
        <LiveThreatFeed
          alert={alert}
        />

        {/* Security Alert */}
        <AlertPanel
          alert={alert}
        />

        {/* Detection Form */}
        <ThreatForm
          onResult={(newResult) => {
            setResult(newResult)
            loadThreats()
          }}
        />

        {/* Detection Result */}
        {result && (
          <ResultCard
            result={result}
          />
        )}

        {/* Threat History */}
        <ThreatTable
          threats={threats}
        />

      </main>
    </div>
  )
}

export default App
