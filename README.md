# Threat Intelligence Dashboard

AI-powered network threat detection system using Machine Learning, FastAPI, React, WebSocket, and CrewAI.

## Features

* Network traffic anomaly detection using **Isolation Forest**
* Risk assessment: Low, Medium, High, Critical
* AI-powered threat analysis using **CrewAI**
* Real-time threat alerts using **WebSocket**
* Threat history and statistics
* Interactive React dashboard

## Technologies

* Python
* FastAPI
* Scikit-learn
* Isolation Forest
* CrewAI
* React + Vite
* WebSocket
* Ruff

## Dataset

The project uses the **UNSW-NB15** network intrusion detection dataset.

## Project Structure

```text
proj6_repo/
├── backend/
├── frontend/
├── models/
├── services/
├── 01_data_exploration.py
├── 02_data_preprocessing.py
├── 03_rule_based_detection.py
├── 04_evaluate_rules.py
├── 05_isolation_forest.py
├── 06_tune_isolation_forest.py
├── 07_train_final_model.py
├── main.py
├── requirements.txt
└── README.md
```

## Run Backend

```bash
cd ~/Desktop/practical/project6/proj6_repo
source venv/bin/activate
uvicorn main:app --reload
```

Backend:

```text
http://127.0.0.1:8000
```

## Run Frontend

Open another terminal:

```bash
cd ~/Desktop/practical/project6/proj6_repo/frontend
npm install
npm run dev
```

Frontend:

```text
http://localhost:5173
```

## API

```text
GET  /
POST /api/detect
GET  /api/threats
GET  /api/threats/stats
WS   /ws/threats
```

## Code Quality

Run Ruff:

```bash
ruff check .
```

Expected:

```text
All checks passed!
```
