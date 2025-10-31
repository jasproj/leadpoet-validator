import os
import jwt
import bittensor as bt
from datetime import datetime, timedelta
from fastapi import FastAPI, Request, HTTPException
import uvicorn

SUPABASE_URL = "https://kbciiggybmdbbxgsnuoo.supabase.co"
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY")
JWT_SECRET = os.getenv("SUPABASE_JWT_SECRET", "fallback-secret-only-for-testing")

app = FastAPI()

@app.get("/")
def home():
    return {"message": "JWT service running"}

@app.post("/request_token")
async def request_token(request: Request):
    try:
        body = await request.json()
        hotkey_ss58 = body.get("hotkey_ss58")
        signature_hex = body.get("signature")

        if not hotkey_ss58 or not signature_hex:
            raise HTTPException(status_code=400, detail="Missing hotkey_ss58 or signature")

        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid hex signature")

        keypair = bt.Keypair(ss58_address=hotkey_ss58)
        if not keypair.verify(b"request_token", signature):
            raise HTTPException(status_code=401, detail="Invalid signature")

        payload = {
            "hotkey": hotkey_ss58,
            "role": "authenticated",
            "exp": datetime.utcnow() + timedelta(hours=24),
            "iat": datetime.utcnow()
        }
        token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")

        return {"jwt": token}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run("request_token:app", host="0.0.0.0", port=8000, reload=False)
