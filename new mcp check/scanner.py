import socket
import dns.resolver
import requests
from ipwhois import IPWhois

COMMON_SUBS = [
    "www", "api", "quiz", "gp", "gpapi", "lmsapi",
    "newsletterapi", "kyma", "kymaapi", "webopt",
    "weboptapi", "uni", "uniapi"
]

def scan_domain(domain):
    report = {"subdomains": [], "mx": [], "ns": [], "txt": []}

    # Subdomains scan
    for sub in COMMON_SUBS:
        fqdn = f"{sub}.{domain}"
        ip = resolve_dns(fqdn)
        if ip:
            asn_info = get_asn_info(ip)
            http_info = get_http_headers(f"http://{fqdn}")
            https_info = get_http_headers(f"https://{fqdn}")
            report["subdomains"].append({
                "host": fqdn,
                "ip": ip,
                "asn": asn_info,
                "http": http_info,
                "https": https_info
            })

    # MX
    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        report["mx"] = [str(r) for r in mx_records]
    except:
        pass

    # NS
    try:
        ns_records = dns.resolver.resolve(domain, "NS")
        report["ns"] = [str(r) for r in ns_records]
    except:
        pass

    # TXT
    try:
        txt_records = dns.resolver.resolve(domain, "TXT")
        report["txt"] = [str(r) for r in txt_records]
    except:
        pass

    return report

# Helper functions
def resolve_dns(domain):
    try:
        return socket.gethostbyname(domain)
    except:
        return None

def get_asn_info(ip):
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap()
        return {
            "asn": res.get("asn"),
            "asn_cidr": res.get("asn_cidr"),
            "asn_country": res.get("asn_country_code"),
            "asn_description": res.get("asn_description")
        }
    except:
        return {}

def get_http_headers(url):
    try:
        r = requests.get(url, timeout=5)
        return {
            "status_code": r.status_code,
            "headers": dict(r.headers),
            "title": r.text.split("<title>")[1].split("</title>")[0] if "<title>" in r.text else ""
        }
    except:
        return {}
