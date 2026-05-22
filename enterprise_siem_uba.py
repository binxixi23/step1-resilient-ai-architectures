import json
import random
import logging
from datetime import datetime

# Cấu hình log định dạng JSON chuẩn để các cụm SIEM (Splunk/Elastic) tự động thu thập và parse dữ liệu
logging.basicConfig(level=logging.INFO, format='{"timestamp": "%(asctime)s", "log_level": "%(levelname)s", "siem_payload": %(message)s}')

class EnterpriseUBAMonitor:
    def __init__(self):
        # Mô phỏng database hành vi lịch sử của người dùng (UBA Baseline)
        # Trong thực tế, dữ liệu này được lưu trữ và truy vấn từ Elasticsearch/Redis
        self.uba_historical_baselines = {
            "user_cuong_sec": {
                "avg_tokens_per_query": 450,
                "standard_deviation": 80,
                "trusted_device_fingerprint": "HW-ENCLAVE-XYZ999"
            }
        }

    def forward_to_siem(self, event_type: str, details: dict):
        """Mô phỏng việc đẩy log thời gian thực về Splunk/Elastic Security Index"""
        payload = {"event_type": event_type, "details": details}
        logging.info(json.dumps(payload))

    def evaluate_behavior_risk(self, user_id: str, current_request: dict) -> str:
        """
        [CLOUD UBA LAYER] Thuật toán chấm điểm rủi ro hành vi tinh vi.
        Phát hiện tấn công 'Low and Slow' (rút rỉ rả) bằng cách đo độ lệch chuẩn (Standard Deviation).
        """
        baseline = self.uba_historical_baselines.get(user_id)
        if not baseline:
            return "HIGH_RISK_NEW_USER"

        current_tokens = current_request["token_count"]
        avg = baseline["avg_tokens_per_query"]
        std_dev = baseline["standard_deviation"]

        # Đo mức độ bất thường: Nếu vượt quá 3 lần độ lệch chuẩn (Z-Score > 3)
        if abs(current_tokens - avg) > (3 * std_dev):
            self.forward_to_siem("UBA_ANOMALY_DETECTED", {
                "user_id": user_id,
                "reason": f"Token count {current_tokens} anomalous compared to baseline avg {avg}",
                "risk_score": 85
            })
            return "TRIGGER_CONTINUAL_MFA" # Quy trình Zero Trust: Thách thức liên tục

        # Kiểm tra thiết bị đầu cuối
        if current_request["device_fingerprint"] != baseline["trusted_device_fingerprint"]:
            self.forward_to_siem("DEVICE_FINGERPRINT_MISMATCH", {
                "user_id": user_id,
                "expected": baseline["trusted_device_fingerprint"],
                "received": current_request["device_fingerprint"]
            })
            return "TRIGGER_CONTINUAL_MFA"

        return "AUTHORIZED"

    def enforce_continual_mfa(self, user_id: str) -> bool:
        """
        [OPERATIONAL LAYER] Quy trình Zero Trust Network Access (ZTNA).
        Không tin tưởng tuyệt đối vào phiên đăng nhập cũ, ép buộc bước thử thách (Challenge/MFA) giữa phiên.
        """
        print(f"⚠️ [ZERO-TRUST CHALLENGE] Requiring session re-authentication for [{user_id}]...")
        # Mô phỏng bước xác thực sinh trắc học hoặc Hardware Token (YubiKey)
        mfa_success = random.choice([True, False]) 
        
        if mfa_success:
            self.forward_to_siem("ZTNA_CHALLENGE_PASSED", {"user_id": user_id})
            return True
        else:
            self.forward_to_siem("ZTNA_CHALLENGE_FAILED", {"user_id": user_id, "action": "ACCOUNT_LOCK"})
            return False

# Chạy mô phỏng thực tế
if __name__ == "__main__":
    print("\n--- Running Enterprise Cloud SIEM & Zero Trust Operational Layer ---\n")
    uba_engine = EnterpriseUBAMonitor()

    # Kịch bản tấn công tinh vi: Hacker lấy được token, rút dữ liệu rỉ rả (Low & Slow) nhưng dùng máy lạ
    hacker_request = {
        "token_count": 480, # Nằm dưới ngưỡng chặn cứng 4000 của Step 2, nhưng bất thường so với thói quen
        "device_fingerprint": "HACKER-STOLEN-LAPTOP" # Sai lệch định danh phần cứng
    }

    user = "user_cuong_sec"
    status = uba_engine.evaluate_behavior_risk(user, hacker_request)

    if status == "TRIGGER_CONTINUAL_MFA":
        is_isolated = not uba_engine.enforce_continual_mfa(user)
        if is_isolated:
            print("❌ [BLOCK] Continual MFA Failed. SIEM sent alert to lock account instantly.")
        else:
            print("✅ [PASS] Continual MFA Passed. Request allowed temporarily.")
