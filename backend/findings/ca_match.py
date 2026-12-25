"""Was a server certificate issued by the kubeconfig's CA?"""
import socket
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from django.conf import settings


def fetch_server_cert(server_url):
    """TLS handshake only, and only with hosts on our allow list."""
    if not server_url:
        return None
    try:
        parts = urlsplit(server_url)
        if parts.scheme != "https" or parts.hostname not in settings.ALLOWED_TEST_HOSTS:
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # we check the chain ourselves below
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                return x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
    except (OSError, ValueError):
        return None


def match(ca_pem, server_cert):
    try:
        server_cert.verify_directly_issued_by(x509.load_pem_x509_certificate(ca_pem))
        return "matched"
    except Exception:
        return "no_match"


def check(ca_pem, server_url, sample_pem=None):
    """Return (result, certificate, came_from_live_server)."""
    if not ca_pem:
        return "not_checked", None, False
    live = False
    if sample_pem:
        try:
            cert = x509.load_pem_x509_certificate(sample_pem.encode())
        except ValueError:
            return "not_checked", None, False
    else:
        cert = fetch_server_cert(server_url)
        live = cert is not None
    if cert is None:
        return "not_checked", None, False
    return match(ca_pem, cert), cert, live
