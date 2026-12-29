import os, json, time, base64, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def _b64u_dec(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

class PQCTokenSigner:
    """Ký & xác thực JWT / Subject Token / STS Token bằng ML-DSA-65 (FIPS 204)"""
    def __init__(self):
        self.pk, self.sk = ML_DSA_65.keygen()

    def sign_jwt(self, payload: dict) -> str:
        header = {"alg": "ML-DSA-65", "typ": "JWT"}
        h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode())
        p_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode())
        signing_input = f"{h_b64}.{p_b64}".encode()
        sig = ML_DSA_65.sign(self.sk, signing_input)
        return f"{h_b64}.{p_b64}.{_b64u(sig)}"

    def verify_jwt(self, token: str) -> dict:
        h_b64, p_b64, s_b64 = token.split(".")
        signing_input = f"{h_b64}.{p_b64}".encode()
        sig = _b64u_dec(s_b64)
        if not ML_DSA_65.verify(self.pk, signing_input, sig):
            raise ValueError("Invalid ML-DSA-65 signature")
        return json.loads(_b64u_dec(p_b64))


class PQCWebhookRFC9421:
    """Ký & xác thực Webhook theo RFC 9421 + Content-Digest SHA-384 (RFC 9530) dùng ML-DSA-65"""
    def __init__(self):
        self.pk, self.sk = ML_DSA_65.keygen()

    def sign_webhook(self, body: bytes, nonce: str, timestamp: int) -> dict:
        digest = base64.b64encode(hashlib.sha384(body).digest()).decode()
        content_digest = f"sha-384=:{digest}:"
        sig_base = f'"content-digest": {content_digest}\n"@signature-params": ("content-digest");created={timestamp};nonce="{nonce}";alg="ml-dsa-65"'
        sig = ML_DSA_65.sign(self.sk, sig_base.encode())
        return {
            "Content-Digest": content_digest,
            "Signature-Input": f'sig1=("content-digest");created={timestamp};nonce="{nonce}";alg="ml-dsa-65"',
            "Signature": f"sig1=:{base64.b64encode(sig).decode()}:"
        }

    def verify_webhook(self, body: bytes, headers: dict, nonce: str, timestamp: int) -> bool:
        expected_digest = f"sha-384=:{base64.b64encode(hashlib.sha384(body).digest()).decode()}:"
        if headers.get("Content-Digest") != expected_digest:
            raise ValueError("Content-Digest SHA-384 mismatch")
        sig_b64 = headers["Signature"].split(":")[1]
        sig = base64.b64decode(sig_b64)
        sig_base = f'"content-digest": {expected_digest}\n"@signature-params": ("content-digest");created={timestamp};nonce="{nonce}";alg="ml-dsa-65"'
        if not ML_DSA_65.verify(self.pk, sig_base.encode(), sig):
            raise ValueError("Invalid RFC 9421 ML-DSA-65 webhook signature")
        return True


class PQCAuditLedger:
    """Audit Ledger bất biến: Hash-chaining SHA-384 + Ký xác nhận ML-DSA-87 (FIPS 204)"""
    def __init__(self):
        self.pk, self.sk = ML_DSA_87.keygen()
        self.prev_hash = "0" * 96  # SHA-384 hex length = 96 chars
        self.entries = []

    def append(self, trace_id: str, event: dict) -> dict:
        raw = json.dumps({"prev": self.prev_hash, "trace_id": trace_id, "event": event}, sort_keys=True).encode()
        log_hash = hashlib.sha384(raw).hexdigest()
        sig = ML_DSA_87.sign(self.sk, log_hash.encode())
        entry = {
            "trace_id": trace_id,
            "prev_hash": self.prev_hash,
            "log_hash": log_hash,
            "sig_ml_dsa_87": _b64u(sig)
        }
        self.prev_hash = log_hash
        self.entries.append(entry)
        return entry


def pqc_kem_handshake_demo() -> tuple[bytes, bytes, int]:
    """Mô phỏng thiết lập khóa phiên nội bộ thuần PQC bằng ML-KEM-768 (FIPS 203)"""
    ek, dk = ML_KEM_768.keygen()
    ss_sender, ct = ML_KEM_768.encaps(ek)
    ss_receiver = ML_KEM_768.decaps(dk, ct)
    assert ss_sender == ss_receiver
    return ss_sender, ct, len(ek) + len(ct)


def pqc_encrypt_pii_aes256(plaintext: str, tenant_id: str, order_id: str) -> dict:
    """Mã hóa PII cấp trường bằng AES-256-GCM (32-byte DEK) + AAD"""
    dek = os.urandom(32)  # 256-bit key chống Grover
    nonce = os.urandom(12)
    aad = f"{tenant_id}|{order_id}".encode()
    ct = AESGCM(dek).encrypt(nonce, plaintext.encode(), aad)
    return {"dek": dek, "nonce": nonce, "ct": ct}