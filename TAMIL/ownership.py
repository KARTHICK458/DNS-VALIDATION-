import time
import jwt
import os
import dns.resolver
import whois
import smtplib
from email.mime.text import MIMEText
import requests
from dotenv import load_dotenv

load_dotenv()
SECRET_KEY = os.getenv("SECRET_KEY", "default_secret")

class DomainOwnershipVerifier:
    def __init__(self):
        self.active_tokens = {}
        self.secret_key = SECRET_KEY 

    # Send email verification
    def send_email_verification(self, domain: str, to_email: str) -> str:
        token = self.sign_token({"domain": domain, "email": to_email})
        link = f"http://127.0.0.1:8000/verify?token={token}"

        # --- SMTP send ---
        try:
            msg = MIMEText(f"Click to verify: {link}")
            msg["Subject"] = "Verify Domain Ownership"
            msg["From"] = os.getenv("FROM_EMAIL")
            msg["To"] = to_email

            with smtplib.SMTP(os.getenv("SMTP_SERVER"), int(os.getenv("SMTP_PORT", 587))) as server:
                server.starttls()
                server.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASSWORD"))
                server.send_message(msg)
        except Exception as e:
            print(f"[WARN] Could not send email: {e}")

        return link

    def verify_email_token(self, token: str) -> dict:
        payload = self.verify_signed_token(token)
        if not payload:
            return {"verified": False, "reason": "invalid or expired"}
        return {"verified": True, "method": "email", "domain": payload["domain"], "email": payload["email"]}
    
    def generate_challenge(self, domain: str) -> str:
        """Generate a signed JWT challenge for a domain"""
        payload = {
            "domain": domain,
            "timestamp": int(time.time())
        }
        token = jwt.encode(payload, self.secret_key, algorithm="HS256")
        return token
    
    def verify_challenge(self, domain: str, token: str) -> bool:
        try:
            answers = dns.resolver.resolve(domain, "TXT")
            for rdata in answers:
                if token in str(rdata):
                    return True
        except Exception:
            return False
        return False
    
    # ---------------- WHOIS ----------------
    def whois_lookup(self, domain: str) -> dict:
        try:
            w = whois.whois(domain)
            return {
                "domain_name": w.domain_name,
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "emails": w.emails
            }
        except Exception as e:
            return {"error": str(e)}
        
    # ---------------- RDAP ----------------
    def rdap_lookup(self, domain: str) -> dict:
        try:
            url = f"https://rdap.org/domain/{domain}"
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                return response.json()
            else:
                return {"error": f"RDAP lookup failed: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    # JWT helpers
    def sign_token(self, data: dict, exp_seconds: int = 600) -> str:
        payload = data.copy()
        payload["exp"] = int(time.time()) + exp_seconds
        return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

    def verify_signed_token(self, token: str) -> dict | None:
        try:
            return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        except:
            return None
        

    

    