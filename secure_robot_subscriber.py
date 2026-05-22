import time
import logging

# Configure structured logging for Edge Device Incident Response (IR)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] EDGE_ROBOT_SEC: %(message)s"
)

class SecureRobotEdgeAgent:
    def __init__(self, node_name: str):
        self.node_name = node_name
        self.is_sros2_enforced = True
        logging.info(f"Initializing Hardened Node [{self.node_name}]")
        logging.info("Enforcing mTLS and DDS Cryptographic Security Plugins...")

    def process_incoming_topic(self, payload: dict) -> bool:
        """
        Interceptors raw topic payloads (e.g., from YOLO cameras or navigation maps)
        and performs security validation checks before executing robot actions.
        """
        topic = payload.get("topic")
        sender_node = payload.get("sender_node")
        is_encrypted = payload.get("encrypted", False)
        signature_valid = payload.get("signature_valid", False)
        telemetry_data = payload.get("data", {})

        print(f"[*] Parsing message from [{sender_node}] on topic [{topic}]...")

        # --- SECURITY CHECK 1: CRYPTOGRAPHIC AUTHENTICATION ---
        if not is_encrypted or not signature_valid:
            logging.error(
                f"[SECURITY_ALERT] UNTRUSTED NODE PACKET DETECTED! | "
                f"Source: {sender_node} | Topic: {topic} | "
                f"Reason: Missing mTLS handshake or invalid cryptographic signature. "
                f"Action: DROPPING PACKET to prevent local injection/MitM attack."
            )
            return False

        # --- SECURITY CHECK 2: BOUNDARY SANITIZATION (Anti-Spoofing) ---
        # If an attacker compromises a camera sensor and attempts to inject bad telemetry coordinates
        if "target_coordinates" in telemetry_data:
            coords = telemetry_data["target_coordinates"]
            if abs(coords.get("x", 0)) > 100 or abs(coords.get("y", 0)) > 100:
                logging.warning(
                    f"[ANOMALY_ALERT] OUT-OF-BOUNDS NAVIGATION DETECTED! | "
                    f"Coordinates: {coords} injected from {sender_node}. "
                    f"Action: Rejecting target destination to mitigate hardware crash risk."
                )
                return False

        logging.info(f"[SUCCESS] Payload verified for topic [{topic}]. Executing safe runtime routine.")
        return True

def main():
    print("\n--- Running Hardened ROS2 Sensor Pipeline Simulator ---\n")
    agent = SecureRobotEdgeAgent("sentinel_clean_core_node")

    # Mock DDS Network traffic simulating normal, unauthenticated, and poisoned packets
    dds_network_bus = [
        {
            "topic": "/camera/edge_yolo_objects",
            "sender_node": "front_depth_camera_node",
            "encrypted": True,
            "signature_valid": True,
            "data": {"detected_object": "obstacle", "confidence": 0.94}
        },
        {
            "topic": "/navigation/cmd_vel",
            "sender_node": "untrusted_hacker_node",
            "encrypted": False,  # Clear sign of a local network insertion attempt
            "signature_valid": False,
            "data": {"linear_velocity": 5.0}
        },
        {
            "topic": "/navigation/target_pose",
            "sender_node": "compromised_sensor_node",
            "encrypted": True,
            "signature_valid": True,
            "data": {"target_coordinates": {"x": 9999.0, "y": -9999.0}} # Out-of-bounds anomaly exploit
        }
    ]

    for packet in dds_network_bus:
        time.sleep(0.5)
        authorized = agent.process_incoming_topic(packet)
        if authorized:
            print("--> Node Execution: [ALLOWED]\n")
        else:
            print("--> Node Execution: [BLOCKED/CONTAINED]\n")

if __name__ == "__main__":
    main()
