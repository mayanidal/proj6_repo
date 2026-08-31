import joblib
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.agents.threat_agents import analyze_threat
from services.feature_engineering import engineer_features
from services.risk_service import calculate_risk

# =========================================================
# FastAPI Application
# =========================================================

app = FastAPI(
    title="Threat Intelligence API",
    description="AI-powered network threat detection using Isolation Forest",
    version="1.0.0",
)

# =========================================================
# CORS
# =========================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =========================================================
# Load trained artifacts
# =========================================================

model = joblib.load(
    "models/isolation_forest.joblib"
)

scaler = joblib.load(
    "models/scaler.joblib"
)

feature_columns = joblib.load(
    "models/feature_columns.joblib"
)

# =========================================================
# Threat History
# =========================================================

threat_history = []

# =========================================================
# WebSocket Connection Manager
# =========================================================


class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        disconnected = []

        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except (RuntimeError, WebSocketDisconnect):
                disconnected.append(connection)

        for connection in disconnected:
            self.disconnect(connection)


manager = ConnectionManager()

# =========================================================
# Request Schema
# =========================================================


class ThreatRequest(BaseModel):
    dur: float

    proto: str
    service: str
    state: str

    spkts: int
    dpkts: int

    sbytes: int
    dbytes: int

    rate: float

    sttl: int
    dttl: int

    sload: float
    dload: float

    sloss: int
    dloss: int

    sinpkt: float
    dinpkt: float

    sjit: float
    djit: float

    swin: int

    stcpb: int
    dtcpb: int

    dwin: int

    tcprtt: float
    synack: float
    ackdat: float

    smean: int
    dmean: int

    trans_depth: int
    response_body_len: int

    ct_srv_src: int
    ct_state_ttl: int

    ct_dst_ltm: int
    ct_src_dport_ltm: int
    ct_dst_sport_ltm: int
    ct_dst_src_ltm: int

    is_ftp_login: int
    ct_ftp_cmd: int
    ct_flw_http_mthd: int

    ct_src_ltm: int
    ct_srv_dst: int

    is_sm_ips_ports: int


# =========================================================
# Response Schema
# =========================================================


class ThreatResponse(BaseModel):
    classification: str
    anomaly_score: float
    risk_level: str
    is_anomaly: bool
    crewai_report: str | None = None


# =========================================================
# Root Endpoint
# =========================================================

@app.get("/")
def root():
    return {
        "message": "Threat Intelligence API is running",
        "status": "online",
    }


# =========================================================
# WebSocket Endpoint
# =========================================================

@app.websocket("/ws/threats")
async def websocket_threats(websocket: WebSocket):
    await manager.connect(websocket)

    try:
        while True:
            await websocket.receive_text()

    except WebSocketDisconnect:
        manager.disconnect(websocket)

    except RuntimeError:
        manager.disconnect(websocket)


# =========================================================
# Detection Endpoint
# =========================================================

@app.post(
    "/api/detect",
    response_model=ThreatResponse,
)
async def detect_threat(event: ThreatRequest):

    # -----------------------------------------------------
    # Convert request to dictionary
    # -----------------------------------------------------

    data = event.model_dump()

    # -----------------------------------------------------
    # Feature Engineering
    # -----------------------------------------------------

    df_scaled = engineer_features(
        data,
        feature_columns,
        scaler,
    )

    # -----------------------------------------------------
    # Isolation Forest Prediction
    # -----------------------------------------------------

    prediction = model.predict(df_scaled)[0]

    is_anomaly = prediction == -1

    if is_anomaly:
        classification = "Suspicious Activity"
    else:
        classification = "Normal Activity"

    # -----------------------------------------------------
    # Anomaly Score
    # -----------------------------------------------------

    anomaly_score = model.decision_function(
        df_scaled
    )[0]

    # -----------------------------------------------------
    # Risk Level
    # -----------------------------------------------------

    risk_level = calculate_risk(
        float(anomaly_score),
        bool(is_anomaly),
    )

    # -----------------------------------------------------
    # CrewAI Analysis
    # -----------------------------------------------------

    crewai_report = None

    if is_anomaly:

        threat_data = {
            "classification": classification,
            "anomaly_score": float(anomaly_score),
            "risk_level": risk_level,
            "features": data,
        }

        try:
            # CrewAI is asynchronous
            crewai_report = await analyze_threat(
                threat_data
            )

        except RuntimeError as error:
            crewai_report = (
                "CrewAI analysis failed: "
                + str(error)
            )

    # -----------------------------------------------------
    # Create Result
    # -----------------------------------------------------

    threat_result = {
        "classification": classification,
        "anomaly_score": round(
            float(anomaly_score),
            4,
        ),
        "risk_level": risk_level,
        "is_anomaly": bool(is_anomaly),
        "crewai_report": crewai_report,
    }

    # -----------------------------------------------------
    # Store Result
    # -----------------------------------------------------

    threat_history.append(threat_result)

    # -----------------------------------------------------
    # WebSocket Real-Time Alert
    # -----------------------------------------------------

    if is_anomaly:

        await manager.broadcast(
            {
                "type": "THREAT_DETECTED",
                "message": "New suspicious activity detected",
                "threat": threat_result,
            }
        )

    return threat_result


# =========================================================
# Threat History
# =========================================================

@app.get("/api/threats")
def get_threats():
    return {
        "threats": threat_history,
    }


# =========================================================
# Threat Statistics
# =========================================================

@app.get("/api/threats/stats")
def get_threat_stats():

    total_analyses = len(threat_history)

    suspicious_threats = sum(
        1
        for threat in threat_history
        if threat["is_anomaly"]
    )

    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    }

    for threat in threat_history:

        risk_level = threat["risk_level"]

        if risk_level in risk_counts:
            risk_counts[risk_level] += 1

    return {
        "total_analyses": total_analyses,
        "suspicious_threats": suspicious_threats,
        "risk_counts": risk_counts,
    }
