"""
SSRF guard and safe-fetch helpers.

Ph-tect fetches attacker-controlled URLs by design (that is the product).
Every outbound fetch must therefore go through this module:

* only http/https, only ports 80/443 (explicit or default),
* hostname is resolved first and *every* resulting IP must be public —
  loopback, private, link-local (incl. cloud metadata 169.254.169.254),
  reserved and multicast addresses are refused,
* redirects are followed manually and re-validated at every hop
  (blocks open-redirect-to-internal and basic DNS-rebinding tricks),
* response bodies are size-capped.

Set PH_ALLOW_PRIVATE_URLS=1 only for local development against a
self-hosted test target.
"""

import ipaddress
import os
import socket
from urllib.parse import urlparse, urljoin

ALLOW_PRIVATE = os.environ.get("PH_ALLOW_PRIVATE_URLS", "").lower() in {"1", "true", "yes"}
MAX_REDIRECTS = 5
ALLOWED_PORTS = {80, 443, None}


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def resolve_host_ips(hostname):
    """Return list of IPs for a hostname ([] on failure). IP literals pass through."""
    hostname = (hostname or "").strip().strip("[]")
    if not hostname:
        return []
    try:
        ipaddress.ip_address(hostname)
        return [hostname]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ips = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        return ips
    except Exception:
        return []


def validate_public_url(url, require_https=False):
    """
    Validate that a URL is safe for the server to fetch.

    Returns (ok: bool, reason: str, hostname: str, ips: list[str]).
    """
    if not url or not isinstance(url, str):
        return False, "Empty URL", "", []
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if require_https:
        if scheme != "https":
            return False, "URL must use https://", "", []
    elif scheme not in {"http", "https"}:
        return False, f"Unsupported URL scheme: {scheme or '(none)'}", "", []

    hostname = parsed.hostname or ""
    if not hostname:
        return False, "URL has no hostname", "", []

    try:
        port = parsed.port
    except ValueError:
        return False, "URL has an invalid port", hostname, []
    if port not in ALLOWED_PORTS:
        return False, f"Non-standard port {port} is not fetched", hostname, []

    if ALLOW_PRIVATE:
        return True, "private targets allowed by PH_ALLOW_PRIVATE_URLS", hostname, resolve_host_ips(hostname)

    ips = resolve_host_ips(hostname)
    if not ips:
        return False, "Hostname could not be resolved", hostname, []
    for ip in ips:
        if not is_public_ip(ip):
            return False, f"Hostname resolves to non-public address {ip} (SSRF protection)", hostname, ips
    return True, "ok", hostname, ips


def safe_fetch_text(url, timeout=10, max_bytes=512_000, headers=None):
    """
    GET a URL with per-hop SSRF validation and a hard body-size cap.

    Returns dict: success, status_code, final_url, text (truncated),
    redirect_chain, error.
    """
    import requests  # local import: module must import even before deps in tooling

    result = {
        "success": False, "status_code": None, "final_url": url,
        "text": "", "redirect_chain": [], "error": None, "truncated": False,
    }
    current = url
    hdrs = {"User-Agent": "Mozilla/5.0 (compatible; Ph-tect/2.0; +security-scanner)"}
    if headers:
        hdrs.update(headers)

    for _ in range(MAX_REDIRECTS + 1):
        ok, reason, _host, _ips = validate_public_url(current)
        if not ok:
            result["error"] = f"Blocked: {reason}"
            return result
        try:
            resp = requests.get(current, timeout=timeout, headers=hdrs,
                                allow_redirects=False, stream=True)
        except requests.exceptions.Timeout:
            result["error"] = "Page load timed out"
            return result
        except requests.exceptions.SSLError:
            result["error"] = "TLS/certificate error while fetching the page"
            return result
        except requests.exceptions.ConnectionError:
            result["error"] = "Could not connect to server"
            return result
        except Exception as e:
            result["error"] = str(e)[:200]
            return result

        result["redirect_chain"].append({"url": current, "status": resp.status_code})
        result["status_code"] = resp.status_code
        result["final_url"] = current

        if resp.status_code in {301, 302, 303, 307, 308}:
            location = resp.headers.get("Location", "")
            try:
                resp.close()
            except Exception:
                pass
            if not location:
                result["success"] = True
                return result
            current = urljoin(current, location)
            continue

        try:
            chunks, total = [], 0
            for chunk in resp.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    result["truncated"] = True
                    break
                chunks.append(chunk)
            result["text"] = b"".join(chunks).decode("utf-8", errors="ignore")
            result["success"] = True
        except Exception as e:
            result["error"] = str(e)[:200]
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return result

    result["error"] = "Too many redirects"
    return result
