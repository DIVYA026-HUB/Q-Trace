import pandas as pd
import os

class CERTDataLoader:
    def __init__(self, data_dir="data"):
        self.data_dir = data_dir
        self._cache = {}
        self._user_feature_cache = {}
        self._streaming_iterators = {}
        self._current_file_key = "logon"

    def get_next_streaming_row(self):
        """Streams rows one by one from logon.csv and device.csv for Real-Time Analysis."""
        keys = ["logon", "device"]
        
        # Initialize iterators if not present
        for key in keys:
            if key not in self._streaming_iterators:
                path = os.path.join(self.data_dir, f"{key}.csv")
                if os.path.exists(path):
                    # Using chunksize=1 creates an iterator of DataFrames
                    self._streaming_iterators[key] = pd.read_csv(path, chunksize=1)
                else:
                    self._streaming_iterators[key] = iter([])

        # Try to get next row from current file
        try:
            chunk = next(self._streaming_iterators[self._current_file_key])
            row = chunk.iloc[0].to_dict()
            row["source_file"] = self._current_file_key
            
            # Switch file key for next time to mix events
            self._current_file_key = "device" if self._current_file_key == "logon" else "logon"
            return row
        except StopIteration:
            # If one file ends, reset it or try the other
            print(f"Stream for {self._current_file_key} reached end. Resetting...")
            path = os.path.join(self.data_dir, f"{self._current_file_key}.csv")
            self._streaming_iterators[self._current_file_key] = pd.read_csv(path, chunksize=1)
            # Switch and try again once
            self._current_file_key = "device" if self._current_file_key == "logon" else "logon"
            return self.get_next_streaming_row()
        except Exception as e:
            print(f"Streaming error: {e}")
            return None

    def reload(self):
        """Clears cache and reloads all data from disk."""
        self._cache = {}
        self._user_feature_cache = {}
        return self.load_all()

    def load_all(self):
        # Loads logon, device, file, email
        files = {
            "logon": "logon.csv",
            "device": "device.csv",
            "file": "file.csv",
            "email": "email.csv"
        }
        loaded_new = False
        for key, filename in files.items():
            if key in self._cache and not self._cache[key].empty:
                continue
            
            path = os.path.join(self.data_dir, filename)
            if os.path.exists(path):
                # Optimization for large CERT files
                df = pd.read_csv(path)
                if 'date' in df.columns:
                    # CERT r4.2 standard format: MM/DD/YYYY HH:MM:SS
                    df['date'] = pd.to_datetime(df['date'], format='%m/%d/%Y %H:%M:%S', errors='coerce')
                self._cache[key] = df
                loaded_new = True
            else:
                self._cache[key] = pd.DataFrame()
        
        if loaded_new:
            self._pre_index_features()
            
        return self._cache

    def _pre_index_features(self):
        """Calculates all features for all users in one pass to avoid slow lookups."""
        print("Pre-indexing user features for performance...")
        data = self._cache
        self._user_feature_cache = {}
        
        # Get all unique users
        users = set()
        for df in data.values():
            if not df.empty and 'user' in df.columns:
                users.update(df['user'].unique())
        
        # Pre-calculate metrics
        logon_counts = data["logon"].groupby("user").size().to_dict() if not data["logon"].empty else {}
        after_hours = {}
        if not data["logon"].empty and 'date' in data["logon"].columns:
            ah_df = data["logon"][data["logon"]['date'].dt.hour.isin([23, 0, 1, 2, 3, 4])]
            after_hours = ah_df.groupby("user").size().to_dict()
            
        file_counts = data["file"].groupby("user").size().to_dict() if not data["file"].empty else {}
        email_counts = data["email"].groupby("user").size().to_dict() if not data["email"].empty else {}
        usb_counts = {}
        if not data["device"].empty:
            usb_df = data["device"][data["device"]['activity'] == 'Connect']
            usb_counts = usb_df.groupby("user").size().to_dict()
            
        for user_id in users:
            self._user_feature_cache[user_id] = {
                "login_count": logon_counts.get(user_id, 0),
                "after_hours_logons": after_hours.get(user_id, 0),
                "file_access_count": file_counts.get(user_id, 0),
                "email_sent_count": email_counts.get(user_id, 0),
                "external_email_count": 0, # Simplified
                "usb_connect_count": usb_counts.get(user_id, 0),
                "unique_pc_count": 1 # Simplified for speed
            }
        print(f"Pre-indexed {len(users)} users.")

    def extract_user_features(self, user_id):
        """Extracts per-user behavioral features for ML models (using cache)."""
        if not hasattr(self, '_user_feature_cache'):
            self.load_all()
        
        return self._user_feature_cache.get(user_id, {
                "login_count": 0, "after_hours_logons": 0, "file_access_count": 0, 
                "email_sent_count": 0, "external_email_count": 0, "usb_connect_count": 0, "unique_pc_count": 0
            })

    def preprocess_event(self, row):
        """Converts a raw CSV row into a structured event with pre-extracted user context."""
        user_id = row.get("user")
        if not user_id: return None
        
        context = self.extract_user_features(user_id)
        
        # Merge raw row with context features
        event = {**row, **context}
        return event

    def analyze_historical_trends(self):
        """Analyzes historical trends for Dataset Mode."""
        data = self.load_all()
        results = {"status": "success", "metrics": {}, "anomalies": []}
        
        if data["logon"].empty and data["device"].empty:
            return {"status": "no_data", "summary": "No historical data found for analysis."}
        
        # Aggregated Login Analysis
        results["metrics"]["total_logons"] = len(data["logon"])
        results["metrics"]["unique_users"] = data["logon"]["user"].nunique() if not data["logon"].empty else 0
        
        # Identify top risk users based on simple heuristics for Dataset Mode
        if not data["logon"].empty:
            logon_counts = data["logon"].groupby("user").size()
            user_risk_scores = (logon_counts / logon_counts.max() * 100).to_dict()
            
            upper_limit = logon_counts.mean() + 2 * logon_counts.std()
            busy_users = logon_counts[logon_counts > upper_limit].index.tolist()
            
            results["top_users"] = []
            for user_id in busy_users[:10]:
                results["top_users"].append({
                    "id": user_id,
                    "risk_score": round(user_risk_scores.get(user_id, 0), 1),
                    "reason": "Anomalous logon frequency"
                })

            # 1. LOGON SPIKES (2-sigma)
            if busy_users:
                results["anomalies"].append({
                    "type": "logon_spike",
                    "users": busy_users[:5],
                    "reason": f"Activity exceeds 2-sigma threshold ({int(upper_limit)} events)"
                })

            # 2. AFTER-HOURS ACTIVITY
            if 'date' in data["logon"].columns:
                # CERT format is MM/DD/YYYY HH:MM:SS (which pandas should have parsed)
                # But let's check hour directly if it's already a datetime object
                ah_df = data["logon"][data["logon"]['date'].dt.hour.isin([23, 0, 1, 2, 3, 4])]
                if not ah_df.empty:
                    top_ah_users = ah_df.groupby("user").size().sort_values(ascending=False).head(3).index.tolist()
                    results["anomalies"].append({
                        "type": "unauthorized_access",
                        "users": top_ah_users,
                        "reason": f"Detected {len(ah_df)} suspicious logons during non-business hours (11PM-5AM)"
                    })

            # 3. LATERAL MOVEMENT (Multi-PC)
            pc_counts = data["logon"].groupby("user")["pc"].nunique()
            multi_pc_users = pc_counts[pc_counts > 3].index.tolist()
            if multi_pc_users:
                results["anomalies"].append({
                    "type": "lateral_movement",
                    "users": multi_pc_users[:3],
                    "reason": f"User accessing {int(pc_counts.loc[multi_pc_users[0]])} different workstations in a single session"
                })

        results["summary"] = f"Processed {results['metrics'].get('total_logons')} events across {results['metrics'].get('unique_users')} users."
        return results
