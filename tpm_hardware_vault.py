import os
import hashlib
from hmac import compare_digest

class TPM2HardwareVault:
    """
    [HARDWARE LAYER] Mô phỏng cơ chế phần cứng Root of Trust (TPM 2.0).
    Khóa bí mật dùng để thiết lập mTLS cho Robot được khóa chặt trong silicon vật lý.
    """
    def __init__(self):
        # Trong thực tế, biến này nằm ở vùng nhớ bảo mật không thể can thiệp (NVRAM của chip TPM)
        # Hacker dùng kỹ thuật dump firmware phần cứng cũng chỉ hút được các bit rác mã hóa
        self._tpm_isolated_nvram_key = b"HARDWARE_SILICON_SECRET_ROOT_KEY_DO_NOT_LEAK"

    def generate_mtls_session_signature(self, outbound_payload: str) -> bytes:
        """
        Ký số gói tin trực tiếp BÊN TRONG chip phần cứng. 
        Mã nguồn ứng dụng bên ngoài chỉ gửi dữ liệu vào và nhận lại chữ ký, không bao giờ được chạm vào khóa gốc.
        """
        data_bytes = outbound_payload.encode('utf-8')
        # Mô phỏng hàm băm nội bộ HMAC-SHA256 của chip TPM 2.0
        signature = hashlib.sha256(self._tpm_isolated_nvram_key + data_bytes).digest()
        return signature

    def verify_hardware_attestation(self, hardware_checksum: str) -> bool:
        """
        [SpaceX Fix] Kiểm tra tính toàn vẹn của thiết bị (Hardware Attestation).
        Chống lại việc hacker can thiệp vật lý hoặc cài cắm Trojan Phần cứng.
        """
        # Đo mức băm của Firmware hiện tại trên bo mạch hệ thống
        trusted_firmware_hash = hashlib.sha256(b"ROBOT_ROS2_FIRMWARE_V1.0.0_CLEAN").hexdigest()
        
        # Sử dụng hàm so sánh an toàn để chống tấn công phân tích thời gian (Timing Attack)
        return compare_digest(trusted_firmware_hash, hardware_checksum)

if __name__ == "__main__":
    print("\n--- Running TPM 2.0 Hardware Root of Trust Attestation ---\n")
    tpm = TPM2HardwareVault()

    # 1. Giả lập Robot gửi dữ liệu hành trình về Trạm điều khiển
    robot_coordinate_data = '{"x": 12.5, "y": -45.2, "node": "sentinel_clean_core"}'
    
    # Tạo chữ ký phần cứng an toàn
    hardware_signature = tpm.generate_mtls_session_signature(robot_coordinate_data)
    print(f"🔒 [TPM 2.0 SHA-256 Signature Generated]: {hardware_signature.hex()[:32]}...")

    # 2. Giả lập SpaceX thực hiện kiểm thử an toàn từ xa (Remote Firmware Attestation)
    # Kịch bản: Hacker chỉnh sửa mã nguồn firmware vệ tinh/robot ngoài không gian
    tampered_firmware_hash = hashlib.sha256(b"ROBOT_ROS2_FIRMWARE_V1.0.0_MALICIOUS").hexdigest()
    
    is_trusted = tpm.verify_hardware_attestation(tampered_firmware_hash)
    if not is_trusted:
        print("🚨 [HARDWARE_ATTESTATION_FAILED] System firmware tampered or Hardware Trojan detected!")
        print("❌ Action: Isolation triggered at hardware level. Node terminated.")
    else:
        print("✅ [HARDWARE_ATTESTATION_PASSED] Edge device integrity verified.")
