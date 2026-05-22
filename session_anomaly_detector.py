import asyncio
import logging
from datetime import datetime
from typing import Dict, Any

# Configure structured logging for Incident Response (IR) triage
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] SECURITY_EVENT: %(message)s"
)

class AIApiSecurityMonitor:
    def __init__(self):
        # In-memory database tracking the last known state of active sessions
        # Real-world equivalent: Redis cache
        self.session_registry: Dict[str, Dict[str, Any]] = {}
        
        # Hard security thresholds for anomaly detection
        self.MAX_TOKEN_VELOCITY = 4000  # Max tokens allowed per minute per user
        self.MAX_ALLOWED_SPEED_KMH = 900.0  # Appox. commercial flight speed limit

    def _calculate_velocity(self, lat1: float, lon1: float, lat2: float, lon2: float, time_diff_sec: float) -> float:
        """
        Calculates travel speed between two API request coordinates using an optimized 
        Haversine approximation to flag 'Impossible Travel' indicators.
        """
        import math
        if time_diff_sec <= 0:
            return 0.0
            
        R = 6371.0 # Earth's radius in kilometers
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        
        a = math.sin(dlat/2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon/2)**2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
        distance = R * c
        
        speed_kmh = (distance / time_diff_sec) * 3600
        return speed_kmh

    async def inspect_request(self, request_metadata: Dict[str, Any]) -> bool:
        """
        Evaluates session metadata in real-time. 
        Returns False if a potential Session Hijack or exfiltration anomaly is detected.
        """
        session_token = request_metadata["session_token"]
        user_id = request_metadata["user_id"]
        current_time = datetime.fromisoformat(request_metadata["timestamp"])
        current_lat = request_metadata["geo_lat"]
        current_lon = request_metadata["geo_lon"]
        requested_tokens = request_metadata["token_count"]

        # If this is a clean, new session registration
        if session_token not in self.session_registry:
            self.session_registry[session_token] = {
                "user_id": user_id,
                "last_seen": current_time,
                "last_lat": current_lat,
                "last_lon": current_lon,
                "minute_token_bucket": requested_tokens,
                "bucket_start_time": current_time
            }
            return True

        session = self.session_registry[session_token]
        
        # --- TEST 1: IMPOSSIBLE TRAVEL DETECTION (Session Hijacking) ---
        time_difference = (current_time - session["last_seen"]).total_seconds()
        travel_speed = self._calculate_velocity(
            session["last_lat"], session["last_lon"], 
            current_lat, current_lon, 
            time_difference
        )

        if travel_speed > self.MAX_ALLOWED_SPEED_KMH:
            logging.error(
                f"[CRITICAL_ALERT] IMPOSSIBLE TRAVEL DETECTED | User: {user_id} | "
                f"Session: {session_token} | Speed: {travel_speed:.2f} km/h. "
                f"Action Required: Terminate Session Token immediately."
            )
            return False

        # --- TEST 2: DATA EXFILTRATION DETECTION (Token Velocity Anomaly) ---
        token_time_window = (current_time - session["bucket_start_time"]).total_seconds()
        
        if token_time_window < 60:
            session["minute_token_bucket"] += requested_tokens
        else:
            # Reset bucket window after 1 minute
            session["minute_token_bucket"] = requested_tokens
            session["bucket_start_time"] = current_time

        if session["minute_token_bucket"] > self.MAX_TOKEN_VELOCITY:
            logging.warning(
                f"[HIGH_ALERT] TOKEN VELOCITY VIOLATION | User: {user_id} | "
                f"Volume: {session['minute_token_bucket']} tokens/min | "
                f"Action Required: Triggering Rate Limiting and Payload Inspection."
            )
            return False

        # Update valid telemetry tracking states
        session["last_seen"] = current_time
        session["last_lat"] = current_lat
        session["last_lon"] = current_lon
        return True

async def main():
    monitor = AIApiSecurityMonitor()
    
    print("\n--- Starting Active Zero-Trust API Stream Monitoring System ---\n")
    
    # Mock Event Pipeline simulating user requests
    events = [
        {
            "session_token": "token_abc123_hcc",
            "user_id": "user_cuong_sec",
            "timestamp": "2026-05-21T10:00:00",
            "geo_lat": 29.7604, "geo_lon": -95.3698,  # Houston, TX
            "token_count": 500
        },
        {
            "session_token": "token_abc123_hcc",
            "user_id": "user_cuong_sec",
            "timestamp": "2026-05-21T10:00:15",
            "geo_lat": 29.7604, "geo_lon": -95.3698,  # Same Location ( Houston, TX )
            "token_count": 3800  # Token Spike Attempt (Exfiltration vector)
        },
        {
            "session_token": "token_abc123_hcc",
            "user_id": "user_cuong_sec",
            "timestamp": "2026-05-21T10:05:00",
            "geo_lat": 48.8566, "geo_lon": 2.3522,   # Paris, France (Impossible Travel vector)
            "token_count": 200
        }
    ]

    for event in events:
        await asyncio.sleep(0.5)  # Simulate real-world event stream delay
        is_safe = await monitor.inspect_request(event)
        if not is_safe:
            print(f"--> [BLOCK] Dropped Request packet for security compliance.\n")
        else:
            print(f"--> [PASS] Request authorized.\n")

if __name__ == "__main__":
    asyncio.run(main())
