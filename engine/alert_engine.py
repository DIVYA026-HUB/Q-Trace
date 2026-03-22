import time
from datetime import datetime, timedelta
from database import SessionLocal, Alert, User

class AlertEngine:
    def __init__(self, risk_threshold=60, dedup_window=30, rate_limit=3):
        # User requested 60 threshold
        self.risk_threshold = risk_threshold
        # User requested 30s deduplication
        self.dedup_window = dedup_window 
        # User requested 3 alerts per second
        self.rate_limit = rate_limit 
        self.last_alert_time = {} # (user_id, threat_type) -> datetime
        self.recent_alerts_timestamps = [] # list of datetimes for rate limiting

    def process_detection(self, user_id, threat_type, risk_score, reason):
        """
        Processes a potential threat detection with strict rules.
        Returns the Alert object if triggered, else None.
        """
        # 1. Strict Threshold Check (Risk >= 60)
        if risk_score < self.risk_threshold:
            return None

        now = datetime.utcnow()
        
        # 2. Rate Limiting (max 3/sec)
        self.recent_alerts_timestamps = [t for t in self.recent_alerts_timestamps if (now - t).total_seconds() < 1]
        if len(self.recent_alerts_timestamps) >= self.rate_limit:
            # Dropped due to rate limiting
            return None 

        # 3. Deduplication (same user + same type within 30s)
        last_time = self.last_alert_time.get((user_id, threat_type))
        if last_time and (now - last_time).total_seconds() < self.dedup_window:
            # Dropped due to deduplication
            return None 

        # 4. Trigger Alert and Store in SQLite
        db = SessionLocal()
        try:
            # Ensure user exists or create placeholder
            user = db.query(User).filter(User.id == user_id).first()
            if not user:
                # Basic placeholder for new users detected in stream
                import random
                depts = ["HR", "IT", "Finance", "Legal", "Engineering", "Sales"]
                roles = ["Admin", "Analyst", "Engineer", "Manager", "Intern"]
                user = User(id=user_id, username=f"User_{user_id[-4:]}", 
                           department=random.choice(depts), role=random.choice(roles))
                db.add(user)

            new_alert = Alert(
                user_id=user_id,
                threat_type=threat_type,
                risk_score=risk_score,
                reason=reason,
                timestamp=now
            )
            db.add(new_alert)
            
            # Aggregate risk back to user record
            if user:
                user.risk_score = max(user.risk_score or 0.0, risk_score)
            
            db.commit()
            db.refresh(new_alert)
            
            # Update local tracking for dedup and rate limiting
            self.last_alert_time[(user_id, threat_type)] = now
            self.recent_alerts_timestamps.append(now)
            
            return new_alert
        finally:
            db.close()

    def get_structured_reason(self, user_id, threat_type, details):
        """Maps threat types to explainable reasons as requested."""
        mapping = {
            "data_exfiltration": "Massive file access and external email spike detected",
            "privilege_escalation": "Unauthorized execution of restricted administrative commands",
            "logon_anomaly": "Unusual login time or location pattern",
            "zero_day_exploit": "Detected unknown syscall sequence or shellcode signature",
            "unauthorized_access": "Attempted access to sensitive directory without permission",
            "lateral_movement": "Connection attempts to sensitive production segments",
            "persistence_mechanism": "System startup modification or hidden service creation"
        }
        return mapping.get(threat_type, "Anomalous behavioral patterns detected via Hybrid Q-C Analysis")
