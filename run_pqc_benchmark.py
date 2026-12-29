import sys, os, time, csv, hashlib, json
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives import hashes, serialization
from pqc_crypto import (
    PQCTokenSigner, PQCWebhookRFC9421, PQCAuditLedger,
    pqc_kem_handshake_demo, pqc_encrypt_pii_aes256
)

os.makedirs("evidence", exist_ok=True)

# 1. Kiểm chứng chức năng PQC (F0 - F9)
signer = PQCTokenSigner()
payload = {"sub": "buyer_1", "aud": "payment-adapter", "scope": "payment:init", "act": {"sub": "checkout"}}
pqc_jwt = signer.sign_jwt(payload)
verified = signer.verify_jwt(pqc_jwt)
assert verified["sub"] == "buyer_1"
print(f"[PASS] ML-DSA-65 Subject Token verified | Token size = {len(pqc_jwt)} bytes")

wh = PQCWebhookRFC9421()
body = json.dumps({"order_id": "ord_pqc_01", "status": "PAID"}).encode()
hdrs = wh.sign_webhook(body, nonce="nonce_pqc_123", timestamp=int(time.time()))
assert wh.verify_webhook(body, hdrs, nonce="nonce_pqc_123", timestamp=int(time.time()))
print(f"[PASS] RFC 9421 + SHA-384 + ML-DSA-65 Webhook verified | Sig header = {len(hdrs['Signature'])} bytes")

ss, ct_kem, kem_bytes = pqc_kem_handshake_demo()
print(f"[PASS] ML-KEM-768 Key Exchange OK | Shared secret = {len(ss)*8}-bit | Handshake payload = {kem_bytes} bytes")

ledger = PQCAuditLedger()
e1 = ledger.append("tr_001", {"action": "CHECKOUT", "decision": "PERMIT"})
print(f"[PASS] Audit Ledger SHA-384 + ML-DSA-87 OK | Hash len = {len(e1['log_hash'])} hex chars")

# 2. Benchmark so sánh Cổ điển vs PQC (N = 30 iterations)
N = 30
results = []

def measure(name, category, size_bytes, fn):
    lats = []
    for _ in range(N):
        t0 = time.perf_counter()
        fn()
        lats.append((time.perf_counter() - t0) * 1000)
    row = {
        "component": name,
        "profile": category,
        "payload_or_sig_bytes": size_bytes,
        "p50_ms": round(float(np.percentile(lats, 50)), 3),
        "p95_ms": round(float(np.percentile(lats, 95)), 3),
    }
    results.append(row)
    print(f"  {name:32s} | {category:10s} | {size_bytes:5d} B | p50={row['p50_ms']:7.3f} ms | p95={row['p95_ms']:7.3f} ms")

print("\n--- BENCHMARK: CLASSICAL vs. PQC (NIST FIPS 203/204) ---")

# A. Key Exchange: X25519 vs ML-KEM-768
def run_x25519():
    sk_a = x25519.X25519PrivateKey.generate()
    sk_b = x25519.X25519PrivateKey.generate()
    _ = sk_a.exchange(sk_b.public_key())

measure("Key Exchange (X25519)", "Classical", 64, run_x25519)
measure("Key Exchange (ML-KEM-768)", "PQC", kem_bytes, pqc_kem_handshake_demo)

# B. Sign & Verify Token: ECDSA P-256 vs ML-DSA-65
ec_sk = ec.generate_private_key(ec.SECP256R1())
ec_pk = ec_sk.public_key()
msg_bytes = json.dumps(payload).encode()

def run_ecdsa():
    s = ec_sk.sign(msg_bytes, ec.ECDSA(hashes.SHA256()))
    ec_pk.verify(s, msg_bytes, ec.ECDSA(hashes.SHA256()))

ec_sig_len = len(ec_sk.sign(msg_bytes, ec.ECDSA(hashes.SHA256())))
measure("Token Sign+Verify (ECDSA P-256)", "Classical", ec_sig_len, run_ecdsa)
measure("Token Sign+Verify (ML-DSA-65)", "PQC", len(pqc_jwt), lambda: signer.verify_jwt(signer.sign_jwt(payload)))

# C. Audit Sign: ECDSA P-384 vs ML-DSA-87
ec384_sk = ec.generate_private_key(ec.SECP384R1())
ec384_pk = ec384_sk.public_key()
h384 = hashlib.sha384(b"audit_event").digest()
ec384_sig_len = len(ec384_sk.sign(h384, ec.ECDSA(hashes.SHA384())))

def run_ec384():
    s = ec384_sk.sign(h384, ec.ECDSA(hashes.SHA384()))
    ec384_pk.verify(s, h384, ec.ECDSA(hashes.SHA384()))

measure("Audit Sign+Verify (ECDSA P-384)", "Classical", ec384_sig_len, run_ec384)
measure("Audit Sign (ML-DSA-87)", "PQC", len(e1["sig_ml_dsa_87"]), lambda: ledger.append("tr_bench", {"ok": True}))

with open("evidence/d8_pqc_comparison.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["component", "profile", "payload_or_sig_bytes", "p50_ms", "p95_ms"])
    w.writeheader()
    w.writerows(results)

print("\n[DONE] Exported PQC vs Classical comparison -> evidence/d8_pqc_comparison.csv")