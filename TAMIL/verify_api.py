from fastapi import FastAPI
from ownership import DomainOwnershipVerifier

app = FastAPI()
verifier = DomainOwnershipVerifier()

@app.get("/verify")
async def verify_email(token: str):
    result = verifier.verify_email_token(token)
    if result.get("verified"):
        return {"status": "success", "message": "Email verified", "details": result}
    else:
        return {"status": "failed", "reason": result.get("reason")}
