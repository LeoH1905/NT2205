from fastapi import FastAPI, Request, HTTPException
import hashlib, hmac, base64, json, time, redis, httpx

app = FastAPI()
r = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
PSP_HMAC_SECRET = b"psp-shared-signing-key-demo"
ORDER_WEBHOOK_URL = "http://" + "127.0.0.1:8001/orders/webhook-update"

@app.post("/webhook/psp")
async def psp_webhook(request: Request):
    body_bytes = await request.body()
    headers = request.headers

    expected_digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body_bytes).digest()).decode() + ":"
    if headers.get("content-digest") != expected_digest:
        raise HTTPException(status_code=400, detail="Content-Digest mismatch")

    nonce = headers.get("x-nonce")
    ts = int(headers.get("x-timestamp", "0"))
    if not nonce or abs(time.time() - ts) > 300:
        raise HTTPException(status_code=400, detail="Missing/Expired timestamp or nonce")
    if not r.set(f"webhook_nonce:{nonce}", "1", nx=True, ex=600):
        raise HTTPException(status_code=409, detail="Replay Attack Detected (Duplicate Nonce)")

    sig_input = headers.get("signature-input", "")
    canonical = f"@method:POST\n@target-uri:{request.url.path}\ncontent-digest:{expected_digest}\nsignature-input:{sig_input}\ntimestamp:{ts}\nnonce:{nonce}"
    expected_sig = base64.b64encode(hmac.new(PSP_HMAC_SECRET, canonical.encode(), hashlib.sha256).digest()).decode()
    if headers.get("signature") != f"sig1=:{expected_sig}:":
        raise HTTPException(status_code=401, detail="Invalid RFC 9421 Signature")

    payload = json.loads(body_bytes)
    async with httpx.AsyncClient() as client:
        resp = await client.post(ORDER_WEBHOOK_URL, json=payload)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return {"status": "accepted"}