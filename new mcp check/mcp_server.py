import asyncio
import json
import dns.resolver
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from scanner import scan_domain
from ownership import DomainOwnershipVerifier

load_dotenv()
mcp = FastMCP("domain-ownership-server")
verifier = DomainOwnershipVerifier()

# -----------------------------
# Full domain scan
# -----------------------------
@mcp.tool()
async def scan(domain: str) -> str:
    result = scan_domain(domain)
    return json.dumps(result, indent=2)

# MX records only
@mcp.tool()
async def get_mx(domain: str) -> str:
    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        result = [str(r) for r in mx_records]
    except:
        result = []
    return json.dumps({"domain": domain, "mx": result}, indent=2)

# NS records only
@mcp.tool()
async def get_ns(domain: str) -> str:
    try:
        ns_records = dns.resolver.resolve(domain, "NS")
        result = [str(r) for r in ns_records]
    except:
        result = []
    return json.dumps({"domain": domain, "ns": result}, indent=2)

# TXT records only
@mcp.tool()
async def get_txt(domain: str) -> str:
    try:
        txt_records = dns.resolver.resolve(domain, "TXT")
        result = [str(r) for r in txt_records]
    except:
        result = []
    return json.dumps({"domain": domain, "txt": result}, indent=2)

# Validate TXT record (SPF, Google verification, Custom challenge)
@mcp.tool()
async def validate_txt(domain: str) -> str:
    try:
        txt_records = dns.resolver.resolve(domain, "TXT")
        valid = [str(r) for r in txt_records if "spf1" in str(r) or "google-site-verification" in str(r) or "challenge=" in str(r)]
    except:
        valid = []
    return json.dumps({"domain": domain, "valid_txt": valid})

# Email verification
@mcp.tool()
async def send_email(domain: str, to_email: str) -> str:
    
    link = verifier.send_email_verification(domain, to_email)
    return json.dumps({"status": "sent", "link": link}, indent=2)

@mcp.tool()
async def verify_email(token: str) -> str:
    result = verifier.verify_email_token(token)
    return json.dumps(result, indent=2)

@mcp.tool()
async def generate_dns_challenge(domain: str) -> str:
    """Generate a DNS TXT challenge token"""
    token = verifier.generate_challenge(domain)
    return json.dumps({"domain": domain, "token": token}, indent=2)

@mcp.tool()
async def verify_dns_challenge(domain: str, token: str) -> str:
    """Check if a domain has the TXT record with the token"""
    valid = verifier.verify_challenge(domain, token)
    return json.dumps({"domain": domain, "verified": valid}, indent=2)

# WHOIS lookup
@mcp.tool()
async def whois_lookup(domain: str) -> str:
    result = verifier.whois_lookup(domain)
    return json.dumps(result, indent=2)

# RDAP lookup
@mcp.tool()
async def rdap_lookup(domain: str) -> str:
    result = verifier.rdap_lookup(domain)
    return json.dumps(result, indent=2)

# ---------------- Email to Domain Full Lookup ----------------
@mcp.tool()
async def get_domain_details(email: str) -> str:
    """Extract domain from email and get all details"""
    try:
        domain = email.split("@")[1]
    except IndexError:
        return json.dumps({"error": "Invalid email format"}, indent=2)

    result = {
        "domain": domain,
        "mx": json.loads(await get_mx(domain))["mx"],
        "ns": json.loads(await get_ns(domain))["ns"],
        "txt": json.loads(await get_txt(domain))["txt"],
        "whois": verifier.whois_lookup(domain),
        "rdap": verifier.rdap_lookup(domain)
    }
    return json.dumps(result, indent=2)

# Run MCP server
if __name__ == "__main__":
    asyncio.run(mcp.run())
