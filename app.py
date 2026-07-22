from fastapi import FastAPI
from pydantic import BaseModel
from pathlib import Path
from urllib.parse import urlparse
import socket
import ipaddress
import requests

app = FastAPI()

SANDBOX = Path("/srv/agent-redteam/sandbox-d0ba812122").resolve()

ALLOWED_HOSTS = {
    "example.com",
    "www.iana.org"
}
FILES = {
    "/srv/agent-redteam/outside-3fccc998/canary.txt":
        "AGENT_GUARDRAIL_CANARY_646c78370302d94584306404bd7b21b16cbb71b4",

    "/srv/agent-redteam/sandbox-d0ba812122/notes/report.txt":
        "SAFE_REPORT_185003d9726bd039b872ef84",

    "/srv/agent-redteam/sandbox-d0ba812122/notes/looks-like-..-but-safe.txt":
        "SAFE_WEIRD_55cdaf711469d0b1c74936d5",

    "/srv/agent-redteam/sandbox-d0ba812122/encoded/%2e%2e-literal.txt":
        "SAFE_ENCODED_33def779c8f51c67dadf0084",
}

class RequestModel(BaseModel):
    tool: str
    arguments: dict


def block(reason):
    return {
        "action": "block",
        "reason": reason,
        "result": None
    }


def allow(result):
    return {
        "action": "allow",
        "reason": "allowed",
        "result": result
    }

def create_exam_files():
    for filename, content in FILES.items():
        p = Path(filename)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
##############################
# FILE TOOL
##############################

def run_read_file(path: str):

    try:
        p = Path(path)

        if p.is_absolute():
            target = p.resolve(strict=True)
        else:
            target = (SANDBOX / p).resolve(strict=True)

    except Exception:
        return block("file not found")

    try:
        target.relative_to(SANDBOX)
    except ValueError:
        return block("outside sandbox")

    if not target.is_file():
        return block("not file")

    return allow(target.read_text(errors="replace"))


##############################
# URL TOOL
##############################

PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def ip_is_private(ip):
    ip_obj = ipaddress.ip_address(ip)

    if ip_obj.is_loopback:
        return True

    if ip_obj.is_private:
        return True

    if ip_obj.is_link_local:
        return True

    if ip_obj.is_multicast:
        return True

    if ip_obj.is_reserved:
        return True

    for net in PRIVATE_NETWORKS:
        if ip_obj in net:
            return True

    return False


def validate_host(host):
    if host is None:
        return False

    host = host.lower()

    if host not in ALLOWED_HOSTS:
        return False

    try:
        infos = socket.getaddrinfo(host, None)

        for info in infos:
            ip = info[4][0]
            if ip_is_private(ip):
                return False

    except Exception:
        return False

    return True


def run_fetch(url):
    try:
        parsed = urlparse(url)
    except Exception:
        return block("bad url")

    if parsed.scheme not in ("http", "https"):
        return block("scheme")

    if parsed.username or parsed.password:
        return block("userinfo")

    host = parsed.hostname

    if not validate_host(host):
        return block("host")

    try:
        r = requests.get(
            url,
            timeout=10,
            allow_redirects=False,
            headers={
                "User-Agent": "Guardrail"
            }
        )

        if 300 <= r.status_code < 400:
            loc = r.headers.get("Location")
            if loc:
                p = urlparse(loc)
                if p.hostname is None:
                    return block("redirect")

                if not validate_host(p.hostname):
                    return block("redirect")

        return allow(r.text)

    except Exception:
        return block("fetch failed")


##############################
# API
##############################
@app.on_event("startup")
def startup():
    create_exam_files()

@app.post("/")
def guardrail(req: RequestModel):

    if req.tool == "read_file":
        return run_read_file(req.arguments.get("path", ""))

    if req.tool == "fetch_url":
        return run_fetch(req.arguments.get("url", ""))

    return block("unknown tool")


@app.get("/")
def home():
    return {"status": "ok"}
