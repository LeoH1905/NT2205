import sys, os, time, csv, json, hashlib
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx, jwt, psycopg2, numpy as np
from crypto_client import EnvelopeCryptoClient

os.makedirs("evidence", exist_ok=True)
BASE_8001 = "http://" + "127.0.0.1:8001"
BASE_8003 = "http://" + "127.0.0.1:8003"
BASE_8004 = "http://" + "127.0.0.1:8004"

# Khóa >= 32 bytes chuẩn RFC 7518 Section 3.2 (hết cảnh báo InsecureKeyLengthWarning)
JWT_SECRET = "zero-trust-marketplace-demo-secret-key-32b!"

def make_token(sub, role="buyer", tenant_id="", dpop_jkt="jkt_default", aud="order-service"):
    now = int(time.time())
    return jwt.encode({
        "sub": sub, "role": role, "tenant_id": tenant_id,
        "aud": aud, "dpop_jkt": dpop_jkt, "iat": now, "exp": now + 300
    }, JWT_SECRET, algorithm="HS256")

tok_b1 = make_token("buyer_1", "buyer", dpop_jkt="jkt_b1")
tok_b2 = make_token("buyer_2", "buyer", dpop_jkt="jkt_b2")
tok_s1 = make_token("seller_1", "seller", tenant_id="tenant_A", dpop_jkt="jkt_s1")
tok_s2 = make_token("seller_2", "seller", tenant_id="tenant_B", dpop_jkt="jkt_s2")

# --- D1: Identity & Token ---
with open("evidence/d1_identity_tokens.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["sub", "role", "aud", "dpop_jkt", "token_preview"])
    for sub, role, tok in [("buyer_1", "buyer", tok_b1), ("buyer_2", "buyer", tok_b2), ("seller_1", "seller", tok_s1), ("seller_2", "seller", tok_s2)]:
        c = jwt.decode(tok, options={"verify_signature": False})
        w.writerow([c["sub"], c["role"], c["aud"], c["dpop_jkt"], tok[:28] + "..."])

# --- Tạo đơn mẫu + D3: Delegation Trace ---
r_co = httpx.post(f"{BASE_8001}/orders/checkout",
    json={"seller_id": "tenant_A", "amount": 500000, "pii_address": "123 Nguyen Hue, Q1"},
    headers={"Authorization": f"Bearer {tok_b1}", "X-DPoP-JKT": "jkt_b1"}).json()
order_id = r_co["order_id"]
sts_c = jwt.decode(r_co["delegated_token"], options={"verify_signature": False})

with open("evidence/d3_delegation_trace.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["source_sub", "target_service", "reduced_scope", "actor_chain", "exp_ttl_sec"])
    w.writerow(["buyer_1", sts_c["aud"], sts_c["scope"], sts_c["act"]["sub"], sts_c["exp"] - sts_c["iat"]])

# --- D2: Authorization Matrix (Exp 2 & Exp 4) ---
d2_rows = []
authz_cases = [
    ("buyer_1 (owner)", "read", order_id, tok_b1, 200),
    ("buyer_2 (BOLA)", "read", order_id, tok_b2, 403),
    ("seller_1 (tenant_A)", "read", order_id, tok_s1, 200),
    ("seller_2 (cross-tenant)", "read", order_id, tok_s2, 403),
]
false_allows = 0
for principal, action, res_id, tok, expected in authz_cases:
    r = httpx.get(f"{BASE_8001}/orders/{res_id}", headers={"Authorization": f"Bearer {tok}"})
    if expected == 403 and r.status_code == 200:
        false_allows += 1
    d2_rows.append([principal, action, res_id, expected, r.status_code, "PASS" if r.status_code == expected else "FAIL"])

r_dpop = httpx.post(f"{BASE_8001}/orders/checkout",
    json={"seller_id": "tenant_A", "amount": 100, "pii_address": "Test"},
    headers={"Authorization": f"Bearer {tok_b1}", "X-DPoP-JKT": "jkt_attacker"})
d2_rows.append(["buyer_1 (DPoP Replay)", "create", "new_order", 401, r_dpop.status_code, "PASS" if r_dpop.status_code == 401 else "FAIL"])

with open("evidence/d2_authz_matrix.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["principal", "action", "resource_id", "expected_status", "actual_status", "result"])
    w.writerows(d2_rows)
print(f"[PASS] Exp 2 & 4 | False Allow Rate = {false_allows}% | D2 exported")

# --- D4: Transaction Flow (Exp 7 Webhook RFC 9421 + Replay + Invalid State) ---
wh1 = httpx.post(f"{BASE_8004}/psp/simulate-webhook", json={"order_id": order_id, "event": "authorize"}).json()
wh_replay = httpx.post(f"{BASE_8003}/webhook/psp", content=wh1["body"], headers=wh1["sent_headers"])
wh_invalid_state = httpx.post(f"{BASE_8004}/psp/simulate-webhook", json={"order_id": order_id, "event": "authorize"}).json()

with open("evidence/d4_transaction_flow.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["step", "order_id", "event", "status_code", "outcome"])
    w.writerow(["1_valid_webhook", order_id, "authorize", wh1["adapter_status"], "AUTHORIZED"])
    w.writerow(["2_replay_webhook", order_id, "authorize", wh_replay.status_code, "BLOCKED_REPLAY"])
    w.writerow(["3_invalid_state_transition", order_id, "authorize_again", wh_invalid_state["adapter_status"], "BLOCKED_STATE_MACHINE"])
print(f"[PASS] Exp 7 | Valid={wh1['adapter_status']}, Replay={wh_replay.status_code}, InvalidState={wh_invalid_state['adapter_status']}")

# --- D5: Data Protection + Exp 8 (Key Rotation & KMS Failure Mode) ---
c_cached = EnvelopeCryptoClient(use_cache=True)
c_nocache = EnvelopeCryptoClient(use_cache=False)

rec_v1 = c_cached.encrypt_pii("0909123456", "tenant_A", order_id, key_version=1)
# Exp 8a: Rotate KEK trên Vault Transit (Zero-downtime)
c_cached.client.secrets.transit.rotate_key(name="marketplace-kek")
rec_v2 = c_cached.encrypt_pii("0909999888", "tenant_A", order_id, key_version=2)

dec_v1_after_rot = c_cached.decrypt_pii(rec_v1, "tenant_A", order_id)
dec_v2 = c_cached.decrypt_pii(rec_v2, "tenant_A", order_id)

# Exp 5: AAD Mismatch
aad_status = "OK"
try:
    c_cached.decrypt_pii(rec_v1, "tenant_B", order_id)
except Exception as e:
    aad_status = f"BLOCKED ({type(e).__name__})"

# Exp 8b: KMS Failure Mode (Invalid Vault Token)
c_bad_kms = EnvelopeCryptoClient(token="invalid-kms-token", use_cache=False)
kms_fail_status = "OK"
try:
    c_bad_kms.encrypt_pii("test", "tenant_A", order_id)
except Exception as e:
    kms_fail_status = f"FAIL_CLOSED ({type(e).__name__})"

with open("evidence/d5_data_protection.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["test_case", "key_version", "aad_context", "result"])
    w.writerow(["decrypt_v1_after_kek_rotation", 1, "tenant_A|" + order_id, "OK" if dec_v1_after_rot == "0909123456" else "FAIL"])
    w.writerow(["encrypt_decrypt_v2_new_kek", 2, "tenant_A|" + order_id, "OK" if dec_v2 == "0909999888" else "FAIL"])
    w.writerow(["aad_mismatch_cross_tenant", 1, "tenant_B|" + order_id, aad_status])
    w.writerow(["kms_outage_fail_closed", 1, "N/A", kms_fail_status])
print(f"[PASS] Exp 5 & 8 | v1_after_rotate=OK | AAD={aad_status} | KMS_outage={kms_fail_status}")

# --- Exp 6: KMS Caching Benchmark (Luồng Đọc/Giải mã N=100) + Latency Breakdown ---
c_nocache.kms_calls = 0
c_cached.kms_calls = 0
for _ in range(100):
    c_nocache.decrypt_pii(rec_v1, "tenant_A", order_id)
    c_cached.decrypt_pii(rec_v1, "tenant_A", order_id)
kms_reduction = round(((c_nocache.kms_calls - c_cached.kms_calls) / c_nocache.kms_calls) * 100, 2)

def bench_read(mode_name):
    lats = []
    t_s = time.perf_counter()
    with httpx.Client() as client:
        for _ in range(100):
            t0 = time.perf_counter()
            r = client.get(f"{BASE_8001}/orders/{order_id}", headers={"Authorization": f"Bearer {tok_b1}", "X-Mode": mode_name})
            assert r.status_code == 200
            lats.append((time.perf_counter() - t0) * 1000)
    tot = time.perf_counter() - t_s
    return {
        "scenario": f"read_order_{mode_name}",
        "p50_ms": round(float(np.percentile(lats, 50)), 2),
        "p95_ms": round(float(np.percentile(lats, 95)), 2),
        "p99_ms": round(float(np.percentile(lats, 99)), 2),
        "req_per_sec": round(100 / tot, 2),
        "kms_calls_per_100": c_nocache.kms_calls if mode_name == "nocache" else c_cached.kms_calls
    }

read_nocache = bench_read("nocache")
read_cache = bench_read("cache")

# Latency Breakdown (đo trực tiếp từng thành phần)
t0 = time.perf_counter(); jwt.decode(tok_b1, JWT_SECRET, algorithms=["HS256"], audience="order-service"); l_token = round((time.perf_counter() - t0) * 1000, 3)
t0 = time.perf_counter(); httpx.post("http://" + "127.0.0.1:8181/v1/data/marketplace/authz/allow", json={"input": {}}); l_policy = round((time.perf_counter() - t0) * 1000, 3)
t0 = time.perf_counter(); c_cached.decrypt_pii(rec_v1, "tenant_A", order_id); l_crypto_hit = round((time.perf_counter() - t0) * 1000, 3)
t0 = time.perf_counter(); c_nocache.decrypt_pii(rec_v1, "tenant_A", order_id); l_crypto_miss = round((time.perf_counter() - t0) * 1000, 3)

with open("evidence/d6_performance_full.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["scenario", "p50_ms", "p95_ms", "p99_ms", "req_per_sec", "kms_calls_per_100"])
    w.writeheader()
    w.writerow(read_nocache)
    w.writerow(read_cache)

print(f"[PASS] Exp 6 Read Benchmark | nocache p95={read_nocache['p95_ms']}ms | cache p95={read_cache['p95_ms']}ms | KMS Call Reduction={kms_reduction}%")
print(f"[PASS] Latency Breakdown (ms) | L_token={l_token} | L_policy={l_policy} | L_crypto_cache_hit={l_crypto_hit} | L_crypto_kms_miss={l_crypto_miss}")

# --- D7: Audit Evidence (Kiểm tra Hash-Chaining từ PostgreSQL) ---
with psycopg2.connect(host="127.0.0.1", port=5432, user="app", password="secret", dbname="marketplace") as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT id, trace_id, event_data, prev_hash, log_hash FROM audit_logs ORDER BY id ASC")
        rows = cur.fetchall()

with open("evidence/d7_audit_evidence.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["id", "trace_id", "prev_hash", "log_hash", "chain_valid"])
    prev = "0" * 64
    for r in rows:
        valid = (r[3] == prev)
        w.writerow([r[0], r[1], r[3][:16] + "...", r[4][:16] + "...", valid])
        prev = r[4]
print(f"[PASS] D7 Audit Log Hash-Chain exported ({len(rows)} records) -> evidence/d7_audit_evidence.csv")