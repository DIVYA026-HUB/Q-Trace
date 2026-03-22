import random
import datetime
from database import SessionLocal, Event, User

class SimulationEngine:
    def __init__(self):
        self.departments = ["HR", "IT", "Finance", "R&D", "Sales"]
        self.roles = ["Admin", "Analyst", "Engineer", "Manager", "HR Specialist"]
        self.users = []

    def seed_users(self, count=10):
        db = SessionLocal()
        for i in range(count):
            uid = f"USR_{100 + i}"
            existing = db.query(User).filter(User.id == uid).first()
            if not existing:
                user = User(
                    id=uid,
                    username=f"user_{uid}",
                    department=random.choice(self.departments),
                    role=random.choice(self.roles)
                )
                db.add(user)
        db.commit()
        db.close()

    def generate_event(self, user_id=None, is_attack=False):
        db = SessionLocal()
        if not user_id:
            users = db.query(User).all()
            user = random.choice(users)
        else:
            user = db.query(User).filter(User.id == user_id).first()

        event_type = random.choice(["logon", "device", "file", "email"])
        
        if is_attack:
            if event_type == "file":
                details = f"Accessed {random.randint(500, 2000)} sensitive files"
            elif event_type == "email":
                details = f"Sent {random.randint(100, 500)} emails to external domain"
            else:
                details = "Unusual administrative session initiated"
            risk_hint = random.randint(70, 95)
        else:
            details = "Normal activity"
            risk_hint = random.randint(5, 25)

        # Extract data before closing session to avoid "not bound to session" errors
        u_id = user.id
        u_dept = user.department
        u_role = user.role
        
        event = Event(
            user_id=u_id,
            event_type=event_type,
            details=details,
            is_anomaly=is_attack,
            timestamp=datetime.datetime.utcnow()
        )
        db.add(event)
        db.commit()
        db.refresh(event)
        db.close()
        
        return {
            "user_id": u_id,
            "department": u_dept,
            "role": u_role,
            "event_type": event_type,
            "details": details,
            "risk_hint": risk_hint
        }
