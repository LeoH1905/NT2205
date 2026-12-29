from fastapi import FastAPI
from pydantic import BaseModel
import hashlib, hmac, base64, json, time, uuid, httpx

app = FastAPI()
PSP_HMAC_SECRET = b"psp-shared-signing-key-demo"
ADAPTER_URL = "http://" + "127.0.0.1:8003/webhook/psp"

class PayReq(BaseModel):
    order_id: str
    event: str = "authorize"

def build_signed_headers(body_bytes: bytes, nonce: str, ts: int):
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body_bytes).digest()).decode() + ":"
    sig_input = f'sig1=("@method" "@target-uri" "content-digest");created={ts};nonce="{nonce}"'
    canonical = f"@method:POST\n@target-uri:/webhook/psp\ncontent-digest:{digest}\nsignature-input:{sig_input}\ntimestamp:{ts}\nnonce:{nonce}"
    sig = base64.b64encode(hmac.new(PSP_HMAC_SECRET, canonical.encode(), hashlib.sha256).digest()).decode()
    return {
        "Content-Type": "application/json",
        "Content-Digest": digest,
        "Signature-Input": sig_input,
        "Signature": f"sig1=:{sig}:",
        "X-Timestamp": str(ts),
        "X-Nonce": nonce,
    }

@app.post("/psp/simulate-webhook")
async def simulate_webhook(req: PayReq):
    body_bytes = json.dumps({"order_id": req.order_id, "event": req.event}).encode()
    headers = build_signed_headers(body_bytes, uuid.uuid4().hex, int(time.time()))
    async with httpx.AsyncClient() as client:
        resp = await client.post(ADAPTER_URL, content=body_bytes, headers=headers)
    return {"adapter_status": resp.status_code, "adapter_body": resp.text, "sent_headers": headers, "body": body_bytes.decode()}