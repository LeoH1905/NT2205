import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
import psycopg2, psycopg2.extras, httpx, jwt, hashlib, json, uuid
from crypto_client import EnvelopeCryptoClient

app = FastAPI()
OPA_URL = "http://" + "127.0.0.1:8181/v1/data/marketplace/authz/allow"
STS_URL = "http://" + "127.0.0.1:8002/sts/token"

crypto_cached = EnvelopeCryptoClient(use_cache=True)
crypto_nocache = EnvelopeCryptoClient(use_cache=False)

def get_db():
    return psycopg2.connect(host="127.0.0.1", port=5432, user="app", password="secret", dbname="marketplace")

@app.on_event("startup")
def init_db():
    with get_db() as conn, conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                order_id TEXT PRIMARY KEY,
                buyer_id TEXT NOT NULL,
                seller_id TEXT NOT NULL,
                amount NUMERIC NOT NULL,
                state TEXT NOT NULL,
                pii_encrypted JSONB
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id SERIAL PRIMARY KEY,
                trace_id TEXT,
                event_data JSONB,
                prev_hash TEXT,
                log_hash TEXT
            );
        """)
        conn.commit()

def write_audit_log(trace_id: str, event: dict):
    with get_db() as conn, conn.cursor() as cur:
        cur.execute("SELECT log_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = row[0] if row else "0" * 64
        payload_str = json.dumps(event, sort_keys=True)
        log_hash = hashlib.sha256((prev_hash + payload_str).encode()).hexdigest()
        cur.execute(
            "INSERT INTO audit_logs (trace_id, event_data, prev_hash, log_hash) VALUES (%s, %s, %s, %s)",
            (trace_id, payload_str, prev_hash, log_hash)
        )
        conn.commit()

async def check_opa(subject: dict, action: str, resource: dict) -> bool:
    async with httpx.AsyncClient() as client:
        resp = await client.post(OPA_URL, json={"input": {"subject": subject, "action": action, "resource": resource}})
        return resp.json().get("result", False)

class CheckoutReq(BaseModel):
    seller_id: str
    amount: float
    pii_address: str

@app.post("/orders/checkout")
async def checkout(
    req: CheckoutReq,
    authorization: str = Header(...),
    x_dpop_jkt: str = Header(default=""),
    x_mode: str = Header(default="cache")
):
    token = authorization.replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    order_id = f"ord_{uuid.uuid4().hex[:8]}"
    trace_id = f"tr_{uuid.uuid4().hex[:8]}"

    if x_mode != "baseline" and claims.get("dpop_jkt") and claims.get("dpop_jkt") != x_dpop_jkt:
        raise HTTPException(status_code=401, detail="DPoP Proof Mismatch (Token Replay Blocked)")

    subject = {"id": claims["sub"], "role": claims.get("role", "buyer"), "aud": "order-service", "token_valid": True}
    resource = {"buyer_id": claims["sub"], "seller_id": req.seller_id, "state": "CREATED", "target_service": "order-service"}

    if x_mode != "baseline":
        allowed = await check_opa(subject, "create", resource)
        write_audit_log(trace_id, {"action": "opa_create", "allowed": allowed, "order_id": order_id})
        if not allowed:
            raise HTTPException(status_code=403, detail="OPA Policy Denied")

    if x_mode == "baseline":
        pii_data = {"plaintext": req.pii_address}
    elif x_mode == "nocache":
        pii_data = crypto_nocache.encrypt_pii(req.pii_address, req.seller_id, order_id)
    else:
        pii_data = crypto_cached.encrypt_pii(req.pii_address, req.seller_id, order_id)

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO orders (order_id, buyer_id, seller_id, amount, state, pii_encrypted) VALUES (%s,%s,%s,%s,%s,%s)",
            (order_id, claims["sub"], req.seller_id, req.amount, "PAYMENT_PENDING", json.dumps(pii_data))
        )
        conn.commit()

    delegated_token = token
    if x_mode != "baseline":
        async with httpx.AsyncClient() as client:
            sts_res = await client.post(STS_URL, json={
                "subject_token": token,
                "target_audience": "payment-adapter",
                "requested_scope": "payment:init",
                "actor_service": "order-service"
            })
            delegated_token = sts_res.json()["access_token"]

    write_audit_log(trace_id, {"action": "checkout_pending", "order_id": order_id, "state": "PAYMENT_PENDING"})
    return {"order_id": order_id, "state": "PAYMENT_PENDING", "delegated_token": delegated_token}

@app.get("/orders/{order_id}")
async def get_order(order_id: str, authorization: str = Header(...), x_mode: str = Header(default="cache")):
    token = authorization.replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    with get_db() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM orders WHERE order_id = %s", (order_id,))
        order = cur.fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    subject = {"id": claims["sub"], "tenant_id": claims.get("tenant_id", ""), "role": claims.get("role", "buyer"), "aud": "order-service", "token_valid": True}
    resource = {"buyer_id": order["buyer_id"], "seller_id": order["seller_id"], "state": order["state"], "target_service": "order-service"}

    if not await check_opa(subject, "read", resource):
        raise HTTPException(status_code=403, detail="BOLA / Cross-Tenant Blocked by OPA")

    pii = order["pii_encrypted"]
    if "ciphertext" in pii:
        client_crypto = crypto_nocache if x_mode == "nocache" else crypto_cached
        decrypted = client_crypto.decrypt_pii(pii, order["seller_id"], order_id)
    else:
        decrypted = pii.get("plaintext")
    return {"order_id": order_id, "state": order["state"], "pii_address": decrypted}

class WebhookUpdate(BaseModel):
    order_id: str
    event: str

@app.post("/orders/webhook-update")
async def webhook_update(req: WebhookUpdate):
    with get_db() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM orders WHERE order_id = %s", (req.order_id,))
        order = cur.fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    subject = {"id": "psp-adapter", "role": "payment_service", "aud": "order-service", "token_valid": True}
    resource = {"buyer_id": order["buyer_id"], "seller_id": order["seller_id"], "state": order["state"], "target_service": "order-service"}

    if not await check_opa(subject, req.event, resource):
        raise HTTPException(status_code=409, detail=f"Invalid State Transition from {order['state']} via {req.event}")

    new_state = "AUTHORIZED" if req.event == "authorize" else "CAPTURED"
    with get_db() as conn, conn.cursor() as cur:
        cur.execute("UPDATE orders SET state = %s WHERE order_id = %s", (new_state, req.order_id))
        conn.commit()
    write_audit_log(f"wh_{req.order_id}", {"order_id": req.order_id, "from": order["state"], "to": new_state})
    return {"order_id": req.order_id, "state": new_state}