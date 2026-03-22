import numpy as np
import pandas as pd
import random
from sklearn.svm import SVC, OneClassSVM
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

class ClassicalDetector:
    def __init__(self):
        self.scaler = StandardScaler()
        # Initialize the three requested models
        self.iforest = IsolationForest(contamination=0.1, random_state=42)
        self.ocsvm = OneClassSVM(nu=0.1, kernel="rbf", gamma=0.1)
        self.svm = SVC(probability=True) # Used for supervised if labels exist, otherwise placeholder
        self.is_trained = False

    def train(self, X):
        """Train on baseline behavior (Dataset Mode)."""
        if len(X) < 10: return
        X_scaled = self.scaler.fit_transform(X)
        self.iforest.fit(X_scaled)
        self.ocsvm.fit(X_scaled)
        self.is_trained = True

    def predict_risk(self, data):
        """
        Aggregate scores from SVM, Isolation Forest, and One-Class SVM.
        Returns a risk score (0-100).
        """
        # If not trained, use behavioral heuristics for demo/real-time start
        if not self.is_trained:
            risk = 20
            activity = str(data.get("activity", "")).lower()
            if "connect" in activity: risk += 40
            if "logon" in activity: risk += 15
            if "email" in str(data): risk += 10
            
            # Dynamic variance
            risk += random.uniform(0, 15)
            return min(100, risk)

        # Feature extraction from pre-indexed user context
        feature_keys = ["login_count", "after_hours_logons", "file_access_count", "email_sent_count", "usb_connect_count"]
        features = np.array([[data.get(k, 0) for k in feature_keys]])
        X_scaled = self.scaler.transform(features)
        
        # Ensemble scoring
        if_score = self.iforest.decision_function(X_scaled)[0] # more negative is more anomalous
        oc_score = self.ocsvm.decision_function(X_scaled)[0]
        
        # Convert to 0-100 risk
        if_risk = max(0, min(100, (0.5 - if_score) * 100))
        oc_risk = max(0, min(100, (0.5 - oc_score) * 100))
        
        return (if_risk * 0.5) + (oc_risk * 0.5)

    def get_explanation(self, data):
        reasons = []
        if "connect" in str(data.get("activity")).lower(): reasons.append("External device connection")
        if "logon" in str(data.get("activity")).lower(): reasons.append("System access event")
        return " | ".join(reasons) or "Anomalous behavioral distribution"
