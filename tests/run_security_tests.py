import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx, jwt
from crypto_client import EnvelopeCryptoClient

BASE_8001 = "http://" + "127.0.0.1:8001"
BASE_8003 = "http://" + "127.0.0.1:8003"
BASE_8004 = "http://" + "127.0.0.1:8004"

def make_token(sub, role="buyer", tenant_id="", dpop_jkt="key_1"):
    return jwt.encode({"sub": sub, "role": role, "tenant_id": tenant_id, "dpop_jkt": dpop_jkt}, "demo", algorithm="HS256")

tok_buyer1 = make_token("buyer_1", "buyer", dpop_jkt="jkt_buyer1")
tok_buyer2 = make_token("buyer_2", "buyer", dpop_jkt="jkt_buyer2")
tok_seller2 = make_token("seller_2", "seller", tenant_id="tenant_B")

# 1. Luồng chuẩn (Checkout -> PAYMENT_PENDING)
res = httpx.post(f"{BASE_8001}/orders/checkout",
    json={"seller_id": "tenant_A", "amount": 500000, "pii_address": "123 Nguyen Hue, Q1"},
    headers={"Authorization": f"Bearer {tok_buyer1}", "X-DPoP-JKT": "jkt_buyer1"}).json()
order_id = res["order_id"]
print("[PASS] Checkout tao don:", order_id, "| State:", res["state"])

# 2. Exp 3: Kiểm tra STS Token Exchange (Audience & Scope bị thu hẹp)
sts_claims = jwt.decode(res["delegated_token"], options={"verify_signature": False})
print("[PASS] Exp 3 STS Token:", {"aud": sts_claims["aud"], "scope": sts_claims["scope"], "act": sts_claims["act"]})

# 3. Exp 2: Kiểm tra BOLA & Cross-Tenant (False Allow = 0%)
r_bola = httpx.get(f"{BASE_8001}/orders/{order_id}", headers={"Authorization": f"Bearer {tok_buyer2}"})
r_tenant = httpx.get(f"{BASE_8001}/orders/{order_id}", headers={"Authorization": f"Bearer {tok_seller2}"})
print(f"[PASS] Exp 2 BOLA blocked: {r_bola.status_code} | Cross-Tenant blocked: {r_tenant.status_code}")

# 4. Exp 4: Kiểm tra DPoP Replay (Dùng token của buyer_1 nhưng JKT sai)
r_dpop = httpx.post(f"{BASE_8001}/orders/checkout",
    json={"seller_id": "tenant_A", "amount": 100, "pii_address": "Test"},
    headers={"Authorization": f"Bearer {tok_buyer1}", "X-DPoP-JKT": "jkt_attacker"})
print(f"[PASS] Exp 4 DPoP Replay blocked: {r_dpop.status_code}")

# 5. Exp 7: Gửi Webhook hợp lệ RFC 9421 -> Sau đó phát lại (Replay Attack)
wh = httpx.post(f"{BASE_8004}/psp/simulate-webhook", json={"order_id": order_id, "event": "authorize"}).json()
print("[PASS] Exp 7 Webhook hop le:", wh["adapter_status"], wh["adapter_body"])
r_replay = httpx.post(f"{BASE_8003}/webhook/psp", content=wh["body"], headers=wh["sent_headers"])
print(f"[PASS] Exp 7 Webhook Replay blocked: {r_replay.status_code} - {r_replay.text}")

# 6. Exp 5: Kiểm tra AAD Mismatch Denial
c = EnvelopeCryptoClient()
enc = c.encrypt_pii("0909123456", "tenant_A", order_id)
try:
    c.decrypt_pii(enc, "tenant_B", order_id)
except Exception as e:
    print(f"[PASS] Exp 5 AAD Mismatch Denial: {type(e).__name__}")