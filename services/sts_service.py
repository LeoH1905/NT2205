from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import jwt, time

app = FastAPI()
STS_SECRET = "sts-internal-signing-key-demo"

class ExchangeReq(BaseModel):
    subject_token: str
    target_audience: str
    requested_scope: str
    actor_service: str

@app.post("/sts/token")
def exchange_token(req: ExchangeReq):
    try:
        user_claims = jwt.decode(req.subject_token, options={"verify_signature": False})
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid subject_token")

    now = int(time.time())
    exchanged_claims = {
        "sub": user_claims.get("sub"),
        "tenant_id": user_claims.get("tenant_id", ""),
        "role": user_claims.get("role", "buyer"),
        "aud": req.target_audience,
        "scope": req.requested_scope,
        "act": {"sub": req.actor_service},
        "iat": now,
        "exp": now + 120
    }
    token_b = jwt.encode(exchanged_claims, STS_SECRET, algorithm="HS256")
    return {"access_token": token_b, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}