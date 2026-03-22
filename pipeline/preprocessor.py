import pandas as pd
import os

class DataPipeline:
    def __init__(self, data_dir="data"):
        self.data_dir = data_dir

    def load_cert_data(self):
        # Placeholder for loading CERT dataset
        # In a real scenario, we'd read logon.csv, etc.
        # For now, we'll simulate features
        pass

    def preprocess_user_features(self, events):
        # Aggregates events into feature vectors for ML
        # E.g. [logon_count, file_access_count, email_count, device_count]
        features = {}
        for event in events:
            uid = event.user_id
            if uid not in features:
                features[uid] = [0, 0, 0, 0] # logon, file, email, device
            
            if event.event_type == "logon": features[uid][0] += 1
            elif event.event_type == "file": features[uid][1] += 1
            elif event.event_type == "email": features[uid][2] += 1
            elif event.event_type == "device": features[uid][3] += 1
        
        return features
