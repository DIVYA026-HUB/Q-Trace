from fastapi import FastAPI, HTTPException, Request, BackgroundTasks, responses, WebSocket, WebSocketDisconnect
import pandas as pd
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict
import datetime
import random
import asyncio
import json
import os
from contextlib import asynccontextmanager

from database import init_db, SessionLocal, User, Event, Alert, clear_db
from engine.alert_engine import AlertEngine
from models.classical import ClassicalDetector
from models.quantum import QuantumDetector
from pipeline.data_loader import CERTDataLoader

# WebSocket Connection Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

manager = ConnectionManager()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup actions: Initialize DB and start analysis pulse
    init_db()
    # clear_db() # Uncomment if a fresh start is needed on each run
    task = asyncio.create_task(periodic_analysis())
    yield
    # Shutdown actions
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

app = FastAPI(title="Q-Trace Backend", lifespan=lifespan)

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- GLOBAL STATE ---
CURRENT_MODE = "real_time" # Default mode: Real-Time Analysis
FILE_POINTERS = {"logon": 0, "device": 0} # Track line counts for Real-Time Analysis
handles = {} # File handles for real-time processing
lastReport = {
    "active_threats": 0,
    "total_anomalies": 0,
    "users_online": 0,
    "qsvm_confidence": 94.8,
    "historical_analysis": {
        "status": "no_data",
        "metrics": {"total_logons": 0, "total_usb_connects": 0},
        "anomalies": []
    },
    "quantum_metrics": {
        "qubit_count": 5,
        "fidelity": 0.962,
    }
}

alert_engine = AlertEngine()
classical_detector = ClassicalDetector()
quantum_detector = QuantumDetector()
data_loader = CERTDataLoader(data_dir="data")


async def periodic_analysis():
    """Background task to simulate high-speed real-time processing (20 rows/sec)."""
    global handles, FILE_POINTERS
    data_paths = {
        "logon": os.path.join("data", "logon.csv"),
        "device": os.path.join("data", "device.csv"),
        "file": os.path.join("data", "file.csv"),
        "email": os.path.join("data", "email.csv")
    }
    
    while True:
        if CURRENT_MODE == "real_time":
            db = SessionLocal()
            try:
                # Target: 20 rows per second total across all sources
                # We'll do 20 iteration cycles per second (0.05s skip)
                # In each cycle, we take 1 row from one of the active files
                
                keys = ["logon", "device", "file", "email"]
                # Rotate through keys to ensure mixed flow
                for key in keys:
                    if CURRENT_MODE != "real_time": break
                    
                    path = data_paths.get(key)
                    if not path: continue

                    if os.path.exists(path):
                        if key not in handles or handles[key].closed:
                            try:
                                handles[key] = open(path, "r", encoding="utf-8")
                                handles[key].readline() # Skip header
                                FILE_POINTERS[key] = 0 # Reset pointer when opening new file
                            except Exception as e:
                                print(f"Error opening {key}: {e}")
                                continue
                        
                        line = handles[key].readline()
                        if line:
                            FILE_POINTERS[key] += 1
                            
                            # Parse CSV line: id,date,user,pc,activity
                            parts = [p.strip('"') for p in line.strip().split(",")]
                            if len(parts) < 5: continue 
                            
                            row = {
                                "user": parts[2], 
                                "activity": parts[4],
                                "id": parts[0],
                                "pc": parts[3],
                                "source_file": key
                            }
                            
                            # Ensure user exists in DB
                            user = db.query(User).filter(User.id == row["user"]).first()
                            if not user:
                                user = User(id=row["user"], username=row["user"], department="IT", role="Engineer", risk_score=0)
                                db.add(user)
                                db.commit()

                            # Process through Hybrid Pipeline
                            event = data_loader.preprocess_event(row)
                            if not event: continue
                            
                            c_risk = classical_detector.predict_risk(event)
                            q_risk = quantum_detector.predict_risk(event)
                            final_risk = (c_risk * 0.4) + (q_risk * 0.6)
                            
                            # Alert Engine Threshold 60
                            if final_risk >= 60:
                                threat_type = random.choice([
                                    "data_exfiltration", "zero_day_exploit", 
                                    "unauthorized_access", "lateral_movement", "persistence_mechanism"
                                ])
                                reason = alert_engine.get_structured_reason(event["user"], threat_type, event)
                                
                                alert = alert_engine.process_detection(
                                    user_id=event["user"],
                                    threat_type=threat_type,
                                    risk_score=final_risk,
                                    reason=reason
                                )
                                
                                if alert:
                                    user = db.query(User).filter(User.id == event["user"]).first()
                                    await manager.broadcast({
                                        "type": "new_alert",
                                        "alert": {
                                            "id": alert.id,
                                            "user_id": alert.user_id,
                                            "department": user.department if user else "N/A",
                                            "role": user.role if user else "N/A",
                                            "threat_type": alert.threat_type,
                                            "risk_score": alert.risk_score,
                                            "reason": alert.reason,
                                            "timestamp": alert.timestamp.isoformat()
                                        }
                                    })
                            
                            # Store event for history
                            is_anomaly = final_risk > 50
                            db_event = Event(user_id=event["user"], event_type=event["activity"], 
                                           details=json.dumps(event), is_anomaly=is_anomaly)
                            db.add(db_event)
                            db.commit()
                            # Update live metrics
                            lastReport["active_threats"] = db.query(Alert).count()
                            lastReport["total_anomalies"] = db.query(Event).filter(Event.is_anomaly == True).count()
                            lastReport["users_online"] = db.query(User).count()
                            
                            # Throttle to achieve ~20 rows/sec total
                            # 1 row every 0.05 seconds = 20 rows/sec
                            await asyncio.sleep(0.05)
                        else:
                            # Reached end of this file, seek to beginning for continuous loop (presentation mode)
                            handles[key].seek(0)
                            handles[key].readline() # Skip header again
                            FILE_POINTERS[key] = 0
                            continue
                
                # If all files empty or no work, sleep briefly before checking again
                await asyncio.sleep(0.1)
                    
            except Exception as e:
                print(f"Streaming Error: {e}")
                await asyncio.sleep(2)
            finally:
                db.close()
        else:
            # Dataset mode - clean up handles if any
            if handles:
                for h in handles.values(): h.close()
                handles = {}
            await asyncio.sleep(2)

# Schemas
class ModeRequest(BaseModel):
    mode: str

# Routes
@app.get("/")
async def read_root():
    return responses.FileResponse("frontend/index.html")

@app.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text() # Keep alive
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.post("/upload")
async def upload_dataset(request: Request):
    form = await request.form()
    files = form.getlist("files")
    if not files:
         raise HTTPException(status_code=400, detail="No files uploaded")
    
    global CURRENT_MODE, lastReport
    CURRENT_MODE = "dataset"
    os.makedirs("data", exist_ok=True)
    results = []
    
    # Clear existing data for a fresh analysis
    clear_db()
    init_db()

    for file in files:
        contents = await file.read()
        # Save as logon.csv to ensure global compatibility with the pipeline
        save_path = os.path.join("data", "logon.csv")
        with open(save_path, "wb") as f:
            f.write(contents)
        
        # Trigger immediate processing of the uploaded file
        try:
            # Use global loader and reload it to clear cache
            global data_loader
            raw_data = data_loader.reload() 
            
            # raw_data is a dict of DataFrames: {"logon": df, ...}
            logon_df = raw_data.get('logon', pd.DataFrame())
            device_df = raw_data.get('device', pd.DataFrame())
            
            logons = logon_df[logon_df['activity'].str.lower() == 'logon'] if not logon_df.empty else pd.DataFrame()
            usbs = device_df[device_df['activity'].str.lower() == 'connect'] if not device_df.empty else pd.DataFrame()
            
            # Simple anomaly simulation for the dataset
            anomalies = []
            if len(logon_df) > 50: # Trigger if we have enough data
                # Use the analyzer which is already built in loader
                analysis = data_loader.analyze_historical_trends()
                anomalies = analysis.get("anomalies", [])
                
                # PERSIST TOP USERS to DB for the sidebar
                db_session = SessionLocal()
                for u_data in analysis.get("top_users", []):
                    u_id = u_data["id"]
                    # Add dummy metadata if new
                    existing = db_session.query(User).filter(User.id == u_id).first()
                    if not existing:
                        new_u = User(
                            id=u_id, 
                            username=u_id, 
                            department=random.choice(["IT", "Finance", "R&D", "Ops"]),
                            role="Employee",
                            risk_score=u_data["risk_score"]
                        )
                        db_session.add(new_u)
                    else:
                        existing.risk_score = u_data["risk_score"]
                
                # PERSIST ALERTS from anomalies
                for ano in anomalies:
                    # Dataset anomalies often affect multiple users, we pick the first one or a representative
                    target_user = ano.get("users", ["Unknown"])[0]
                    new_alert = Alert(
                        user_id=target_user,
                        threat_type=ano["type"],
                        risk_score=85, # Default high for anomalies
                        reason=ano["reason"],
                        status="Open",
                        timestamp=datetime.datetime.utcnow()
                    )
                    db_session.add(new_alert)

                db_session.commit()
                db_session.close()
            
            # Update the global report state
            lastReport["historical_analysis"] = {
                "status": "complete",
                "metrics": {
                    "total_logons": len(logons),
                    "total_usb_connects": len(usbs)
                },
                "anomalies": anomalies,
                "top_users": analysis.get("top_users", [])
            }
            lastReport["total_anomalies"] = len(anomalies)
            lastReport["active_threats"] = 0
            lastReport["users_online"] = logon_df['user'].nunique() if 'user' in logon_df.columns else 0
            
            results.append({"filename": file.filename, "status": "analyzed", "count": len(logon_df)})
        except Exception as e:
            print(f"Analysis Error: {e}")
            results.append({"filename": file.filename, "status": "error", "message": str(e)})
            
    return {"results": results, "mode": CURRENT_MODE}

@app.get("/mode")
def get_mode():
    return {"mode": CURRENT_MODE}

@app.post("/mode")
def set_mode(req: ModeRequest):
    global CURRENT_MODE, lastReport
    if req.mode not in ["dataset", "real_time"]:
        raise HTTPException(status_code=400, detail="Invalid mode")
    CURRENT_MODE = req.mode
    
    if CURRENT_MODE == "dataset":
        # Reset everything for a clean start
        clear_db()
        init_db()
        lastReport = {
            "active_threats": 0,
            "total_anomalies": 0,
            "users_online": 0,
            "qsvm_confidence": 94.8,
            "historical_analysis": {
                "status": "no_data",
                "metrics": {"total_logons": 0, "total_usb_connects": 0},
                "anomalies": []
            },
            "quantum_metrics": {
                "qubit_count": 5,
                "fidelity": 0.962,
                "kernel_separability": 0.86,
                "quantum_advantage_score": 0.71,
                "entanglement_depth": 3
            }
        }
    else:
        # Switching TO real_time: Reset pointers to start from row 1
        for h in handles.values(): h.close()
        handles = {}
        for k in FILE_POINTERS: FILE_POINTERS[k] = 0

    return {"status": "success", "mode": CURRENT_MODE}

@app.get("/users")
def get_users():
    db = SessionLocal()
    users = db.query(User).order_by(User.risk_score.desc()).limit(10).all()
    user_list = []
    for u in users:
        user_list.append({
            "id": u.id,
            "username": u.username,
            "department": u.department,
            "role": u.role,
            "risk_score": u.risk_score
        })
    db.close()
    return user_list

@app.get("/alerts")
def get_alerts():
    db = SessionLocal()
    alerts = db.query(Alert, User).join(User, Alert.user_id == User.id).filter(Alert.status == "Open").order_by(Alert.timestamp.desc()).all()
    
    alert_list = []
    for alert, user in alerts:
        alert_list.append({
            "id": alert.id,
            "user_id": alert.user_id,
            "department": user.department,
            "role": user.role,
            "threat_type": alert.threat_type,
            "risk_score": alert.risk_score,
            "reason": alert.reason,
            "timestamp": alert.timestamp.isoformat(),
            "status": alert.status
        })
    db.close()
    return alert_list

@app.post("/alerts/{alert_id}/{action}")
def alert_action(alert_id: int, action: str):
    db = SessionLocal()
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert:
        if action == "isolate":
            alert.status = "Isolated"
        elif action == "block_host":
            alert.status = "Host Blocked"
        elif action == "revoke":
            alert.status = "Session Revoked"
        elif action == "block_ports":
            alert.status = "Ports Blocked"
        db.commit()
    db.close()
    return {"status": "success", "action": action, "id": alert_id}

@app.get("/forensics/{user_id}")
def get_forensics(user_id: str):
    db = SessionLocal()
    events = db.query(Event).filter(Event.user_id == user_id).order_by(Event.timestamp.desc()).limit(50).all()
    db.close()
    return events

@app.get("/reports")
def get_reports():
    db = SessionLocal()
    now = datetime.datetime.utcnow()
    one_hour_ago = now - datetime.timedelta(hours=1)
    
    active_threats = db.query(Alert).filter(Alert.status == "Open", Alert.timestamp >= one_hour_ago).count()
    total_anomalies = db.query(Event).filter(Event.is_anomaly == True).count()
    
    # Mock some distribution for the charts
    threat_distribution = {
        "Data Exfiltration": random.randint(5, 20),
        "Zero-Day": random.randint(2, 10),
        "Unauthorized Access": random.randint(10, 30),
        "Lateral Movement": random.randint(3, 15)
    }
    
    historical = data_loader.analyze_historical_trends() if CURRENT_MODE == "dataset" else None
    
    report = {
        "active_threats": active_threats,
        "users_online": db.query(User).count() if CURRENT_MODE == "real_time" else (historical.get("metrics", {}).get("unique_users", 0) if historical else 0),
        "qsvm_confidence": round(94 + random.uniform(-1.5, 1.5), 1),
        "total_anomalies": total_anomalies if total_anomalies > 0 else (len(historical.get("anomalies", [])) if historical else 0),
        "quantum_metrics": quantum_detector.get_quantum_metrics(),
        "historical_analysis": historical,
        "threat_distribution": threat_distribution
    }
    db.close()
    return report

if __name__ == "__main__":
    import uvicorn
    clear_db()
    init_db()
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
