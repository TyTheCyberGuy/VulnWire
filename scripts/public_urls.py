"""Fail-closed URL checks for optional retrieval of public publisher articles."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit


def web_host(url, https_only=False):
    if not isinstance(url, str) or re.search(r"[\x00-\x20\x7f\\]", url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in (("https",) if https_only else ("http", "https")):
            return None
        if parsed.username is not None or parsed.password is not None or not parsed.hostname:
            return None
        if parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
            return None
        host = parsed.hostname.lower().rstrip(".")
        if "." not in host or host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example")):
            return None
        try:
            ipaddress.ip_address(host)
            return None  # publisher hostnames only, not literals
        except ValueError:
            return host
    except ValueError:
        return None


def allowed_article(url, allowed_hosts):
    """Only configured publisher HTTPS hostnames with entirely public DNS answers."""
    host = web_host(url, https_only=True)
    if not host or host not in allowed_hosts:
        return False
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return bool(answers) and all(ipaddress.ip_address(a[4][0]).is_global for a in answers)
    except (OSError, ValueError):
        return False
