"""Simple, explainable owner guesses. Every guess lists its evidence."""
import ipaddress
import re
from urllib.parse import urlsplit

from cryptography import x509

from . import registry

# Domains that belong to a provider or to the cluster itself, not to the owner
IGNORED = ("amazonaws.com", "azmk8s.io", "azure.com", "googleapis.com", "gke.goog",
           "cluster.local", "svc", "kubernetes.default", "local", "localhost", "internal")
TWO_PART_SUFFIXES = {"co.in", "org.in", "ac.in", "net.in", "co.uk", "org.uk", "com.au", "co.jp", "com.br"}
LEVELS = {"low": 0, "medium": 1, "high": 2}


def owner_domain(host):
    host = (host or "").lower().removeprefix("*.").rstrip(".")
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    # certificate names are untrusted: only real host names may reach a report
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host) or any(host == s or host.endswith("." + s) for s in IGNORED):
        return None
    labels = host.split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return ".".join(labels[-keep:]) if len(labels) >= keep else None


def score(parsed, signature, ca_result, cert, live):
    owners = {}

    def add(name, confidence, evidence, contact=None, cluster_id=None):
        entry = owners.setdefault(name, {"name": name, "confidence": confidence, "evidence": []})
        if LEVELS[confidence] > LEVELS[entry["confidence"]]:
            entry["confidence"] = confidence
        if contact:
            entry["contact"] = contact
        if cluster_id is not None:
            entry["registered_cluster"] = cluster_id
        entry["evidence"].append(evidence)

    for name, contact, confidence, evidence, cluster_id in registry.owners_for(parsed, signature, ca_result, live):
        add(name, confidence, evidence, contact, cluster_id)

    cluster = parsed.cluster
    if cluster and cluster["provider"] == "GKE" and not parsed.cluster_from_names:
        verified = signature == "verified"
        add(f"GCP project {cluster['project']}", "medium" if verified else "low",
            "Project ID in the token issuer" + (" (signature verified)" if verified else " (not verified)"))

    for name, evidence in parsed.hints:  # names written in the file: never more than low
        add(name, "low", evidence + " (not verified)")

    if cert is not None and ca_result == "matched":
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for host in names.value.get_values_for_type(x509.DNSName):
                domain = owner_domain(host)
                if domain:
                    source = "live server certificate" if live else "uploaded certificate sample"
                    add(domain, "high" if live else "medium", f"Name {host} in the {source}")
        except x509.ExtensionNotFound:
            pass

    if parsed.server:
        domain = owner_domain(urlsplit(parsed.server).hostname)
        if domain:
            add(domain, "medium" if ca_result == "matched" else "low", "Server address in the kubeconfig")

    return sorted(owners.values(), key=lambda o: -LEVELS[o["confidence"]])
