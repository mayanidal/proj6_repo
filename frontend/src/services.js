const API_URL = 'http://127.0.0.1:8000'

export async function detectThreat(data) {
  const response = await fetch(`${API_URL}/api/detect`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'accept': 'application/json',
    },
    body: JSON.stringify(data),
  })

  if (!response.ok) {
    throw new Error(`API Error: ${response.status}`)
  }

  return await response.json()
}


export async function getThreats() {
  const response = await fetch(`${API_URL}/api/threats`)

  if (!response.ok) {
    throw new Error(`API Error: ${response.status}`)
  }

  return await response.json()
}


export async function getThreatStats() {
  const response = await fetch(`${API_URL}/api/threats/stats`)

  if (!response.ok) {
    throw new Error(`API Error: ${response.status}`)
  }

  return await response.json()
}


export function connectThreatWebSocket(onMessage) {
  const websocket = new WebSocket(
    'ws://127.0.0.1:8000/ws/threats'
  )

  websocket.onmessage = (event) => {
    const data = JSON.parse(event.data)
    onMessage(data)
  }

  websocket.onerror = (error) => {
    console.error('WebSocket error:', error)
  }

  return websocket
}