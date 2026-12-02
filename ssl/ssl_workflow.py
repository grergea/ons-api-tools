#!/usr/bin/env python3
"""
SSL Certificate Workflow Automation for ONS CDN Platform.

This script automates SSL certificate management workflows:
- new:      New certificate registration
- renew:    Existing certificate renewal
- domains:  Domain mapping changes
- lookup:  Certificate information lookup
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

import live_verify
from cert_discovery import (
    CertDiscoveryError,
    describe_certificate,
    get_cert_bundle,
    resolve_cert_dir,
    san_covers_domain,
)


# --- Configuration ---
# Account ID and API key must come from the environment (never hardcode: public repository)
DEFAULT_AUTH = {
    "id": os.environ.get("ONS_API_ID", ""),
    "api_key": os.environ.get("ONS_API_KEY", ""),
}

SCRIPT_DIR = Path(__file__).parent
MANAGER_SCRIPT = SCRIPT_DIR / "ssl_api_manager.py"


# --- Helper Functions ---


def print_step(step_num: int, total: int, message: str) -> None:
    """Print a workflow step."""
    print(f"\n[{step_num}/{total}] {message}")
    print("=" * 60)


def print_success(message: str) -> None:
    """Print success message."""
    print(f"\033[92m[SUCCESS]\033[0m {message}")


def print_error(message: str) -> None:
    """Print error message."""
    print(f"\033[91m[ERROR]\033[0m {message}", file=sys.stderr)


def print_warning(message: str) -> None:
    """Print warning message."""
    print(f"\033[93m[WARNING]\033[0m {message}")


def extract_cn(dn: str) -> str:
    """Extract CN from a Distinguished Name string."""
    if not dn:
        return "N/A"
    for part in dn.split(","):
        part = part.strip()
        if part.startswith("CN="):
            return part[3:].strip()
    return dn


def _display_width(s: str) -> int:
    """Terminal display width of a string (wide/fullwidth chars like Korean count as 2)."""
    import unicodedata

    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in s)


def _pad(s: str, width: int) -> str:
    """Left-align s within a field of the given display width (Korean-safe, unlike str.ljust)."""
    return s + " " * max(0, width - _display_width(s))


def _parse_expiry_date(not_after: str) -> Optional[int]:
    """Parse certificate notAfter string and return days_left, or None on failure."""
    date_formats = ["%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"]
    for fmt in date_formats:
        try:
            expiry_date = datetime.strptime(not_after, fmt)
            now = (
                datetime.now(expiry_date.tzinfo)
                if expiry_date.tzinfo
                else datetime.now()
            )
            return (expiry_date - now).days
        except ValueError:
            continue
    return None


def _auth_args(auth: dict) -> list:
    """Build common auth argument list for ssl_api_manager.py."""
    return ["--id", auth["id"], "--api-key", auth["api_key"]]


def _warn_cert_expiry(raw: str) -> None:
    """Print warning if certificate is expired or expiring soon."""
    if "EXPIRED" in raw:
        print_warning("Certificate is expired!")
    elif "EXPIRES IN" in raw:
        match = re.search(r"EXPIRES IN (\d+) DAYS", raw)
        if match and int(match.group(1)) <= 30:
            print_warning(f"Certificate expires in {match.group(1)} days")


# --- Certificate Verification Functions ---


def verify_certificate_expiry(cert_path: str) -> dict:
    """Verify certificate expiration and return details."""
    try:
        cmd = [
            "openssl",
            "x509",
            "-in",
            cert_path,
            "-noout",
            "-dates",
            "-subject",
            "-issuer",
            "-serial",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            return {
                "valid": False,
                "error": f"Failed to parse certificate: {result.stderr}",
            }

        lines = result.stdout.strip().split("\n")
        cert_info = {}
        for line in lines:
            if "notBefore=" in line:
                cert_info["notBefore"] = line.split("=", 1)[1].strip()
            elif "notAfter=" in line:
                cert_info["notAfter"] = line.split("=", 1)[1].strip()
            elif "subject=" in line:
                cert_info["subject"] = line.split("=", 1)[1].strip()
            elif "issuer=" in line:
                cert_info["issuer"] = line.split("=", 1)[1].strip()
            elif "serial=" in line:
                cert_info["serial"] = line.split("=", 1)[1].strip()

        # Parse expiration date
        days_left = _parse_expiry_date(cert_info.get("notAfter", ""))

        status = "unknown"
        if days_left is not None:
            if days_left < 0:
                status = "expired"
            elif days_left <= 30:
                status = "expiring_soon"
            else:
                status = "valid"

        return {
            "valid": True,
            "subject": cert_info.get("subject", "N/A"),
            "issuer": cert_info.get("issuer", "N/A"),
            "serial": cert_info.get("serial", "N/A"),
            "notBefore": cert_info.get("notBefore", "N/A"),
            "notAfter": cert_info.get("notAfter", "N/A"),
            "days_left": days_left,
            "status": status,
        }

    except subprocess.TimeoutExpired:
        return {"valid": False, "error": "Timeout while verifying certificate"}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def verify_private_key(key_path: str) -> dict:
    """Verify private key is valid and get its modulus."""
    try:
        # Check if key is valid
        cmd = ["openssl", "rsa", "-in", key_path, "-check", "-noout"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            return {"valid": False, "error": "Invalid private key"}

        # Get modulus for matching with certificate
        cmd = ["openssl", "rsa", "-in", key_path, "-modulus", "-noout"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode == 0:
            return {"valid": True, "modulus": result.stdout.strip()}
        else:
            return {"valid": True, "modulus": None}

    except Exception as e:
        return {"valid": False, "error": str(e)}


def verify_key_cert_match(cert_path: str, key_path: str) -> bool:
    """Verify that private key matches the certificate."""
    try:
        # Get certificate modulus
        cert_cmd = ["openssl", "x509", "-in", cert_path, "-modulus", "-noout"]
        cert_result = subprocess.run(
            cert_cmd, capture_output=True, text=True, timeout=10
        )

        # Get key modulus
        key_cmd = ["openssl", "rsa", "-in", key_path, "-modulus", "-noout"]
        key_result = subprocess.run(key_cmd, capture_output=True, text=True, timeout=10)

        if cert_result.returncode == 0 and key_result.returncode == 0:
            return cert_result.stdout.strip() == key_result.stdout.strip()
        return False

    except Exception:
        return False


def certificate_fingerprint(cert_path: str) -> dict:
    """Return the SHA-256 fingerprint of a certificate file."""
    try:
        cmd = ["openssl", "x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            return {
                "valid": False,
                "error": f"Failed to read certificate: {result.stderr.strip()}",
            }

        # openssl prints "sha256 Fingerprint=AA:BB:..."
        _, _, value = result.stdout.strip().partition("=")
        if not value:
            return {"valid": False, "error": "No fingerprint in openssl output"}

        return {"valid": True, "fingerprint": value.strip().upper()}

    except Exception as e:
        return {"valid": False, "error": str(e)}


def compare_certificate_fingerprints(cert_path_a: str, cert_path_b: str) -> dict:
    """Compare two certificates by SHA-256 fingerprint.

    Used to confirm that the certificate an edge node serves is the same
    file that was handed over, not merely a valid one for the domain.
    """
    a = certificate_fingerprint(cert_path_a)
    b = certificate_fingerprint(cert_path_b)

    if not a["valid"] or not b["valid"]:
        return {"match": False, "error": a.get("error") or b.get("error")}

    return {
        "match": a["fingerprint"] == b["fingerprint"],
        "fingerprint_a": a["fingerprint"],
        "fingerprint_b": b["fingerprint"],
    }


def validate_certificate_files(
    cert_dir: str, domain: str = None, key_password: str = None
) -> dict:
    """
    Validate certificate files in a directory, auto-detecting vendor
    filenames via cert_discovery.

    Returns dict with:
        - valid: bool
        - errors: list of error messages
        - warnings: list of warning messages
        - cert_info: certificate details
    """
    errors = []
    warnings = []

    try:
        bundle = get_cert_bundle(Path(cert_dir), key_password)
    except CertDiscoveryError as e:
        return {"valid": False, "errors": [str(e)], "warnings": warnings}

    cert_path = bundle["cert"]
    key_path = bundle["key"]
    fullchain_path = bundle["fullchain"]

    # Verify certificate
    cert_info = verify_certificate_expiry(str(cert_path))
    if not cert_info.get("valid"):
        errors.append(f"Certificate validation failed: {cert_info.get('error')}")
        return {
            "valid": False,
            "errors": errors,
            "warnings": warnings,
            "cert_info": cert_info,
        }

    # Check expiration
    if cert_info["status"] == "expired":
        errors.append(f"Certificate is EXPIRED! Expired on {cert_info['notAfter']}")
    elif cert_info["status"] == "expiring_soon":
        warnings.append(
            f"Certificate expires in {cert_info['days_left']} days ({cert_info['notAfter']})"
        )

    # Verify private key
    key_info = verify_private_key(str(key_path))
    if not key_info.get("valid"):
        errors.append(f"Private key validation failed: {key_info.get('error')}")
        return {
            "valid": False,
            "errors": errors,
            "warnings": warnings,
            "cert_info": cert_info,
        }

    # Check key-certificate match
    if not verify_key_cert_match(str(cert_path), str(key_path)):
        errors.append("Private key does NOT match the certificate!")
    else:
        print_success("Private key matches certificate")

    # Verify certificate chain
    chain_info = verify_certificate_chain(str(fullchain_path))
    if chain_info.get("valid"):
        print_success(
            f"Certificate chain verified ({len(chain_info.get('chain', []))} certificates)"
        )
    else:
        errors.append(
            f"Certificate chain verification failed: {chain_info.get('error', 'Unknown error')}"
        )

    # Check domain match if provided
    if domain and cert_info.get("subject"):
        if domain.lower() not in cert_info["subject"].lower():
            san_check = subprocess.run(
                ["openssl", "x509", "-in", str(fullchain_path), "-noout", "-text"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if domain.lower() not in san_check.stdout.lower():
                warnings.append(
                    f"Domain '{domain}' not found in certificate Subject or SAN"
                )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "cert_info": cert_info,
        "chain_info": chain_info,
    }


def verify_certificate_chain(
    fullchain_path: str, trusted_ca_file: Optional[str] = None
) -> dict:
    """
    Verify the full certificate chain using OpenSSL.

    fullchain_path must contain the leaf certificate followed by any
    intermediate certificates (as produced by cert_discovery.build_fullchain
    or an already-merged fullchain.pem). No customer-specific root chain
    directory is required — the system's default CA trust store is used
    unless trusted_ca_file overrides it (used by tests to stay hermetic).

    Returns dict with:
        - valid: bool
        - chain: list of {"subject": str, "issuer": str} certificate links
        - error: error message if failed
    """
    try:
        pem_blocks = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            Path(fullchain_path).read_text(),
            re.DOTALL,
        )
        if not pem_blocks:
            return {
                "valid": False,
                "chain": [],
                "error": "No certificates found in fullchain",
            }

        # Extract subject/issuer pairs for display purposes.
        chain_cmd = f"""
            openssl crl2pkcs7 -nocrl -certfile "{fullchain_path}" | \
            openssl pkcs7 -print_certs -noout 2>/dev/null
        """
        chain_result = subprocess.run(
            chain_cmd, shell=True, capture_output=True, text=True, timeout=15
        )

        chain = []
        if chain_result.returncode == 0 and chain_result.stdout:
            current_subject = None
            for line in chain_result.stdout.strip().split("\n"):
                line = line.strip()
                if line.startswith("subject="):
                    current_subject = line.split("=", 1)[1].strip()
                elif line.startswith("issuer=") and current_subject:
                    issuer = line.split("=", 1)[1].strip()
                    chain.append({"subject": current_subject, "issuer": issuer})
                    current_subject = None

        leaf, intermediates = pem_blocks[0], pem_blocks[1:]

        with tempfile.TemporaryDirectory() as tmpdir:
            leaf_path = Path(tmpdir) / "leaf.pem"
            leaf_path.write_text(leaf)

            cmd = ["openssl", "verify"]
            if trusted_ca_file:
                cmd += ["-CAfile", trusted_ca_file]
            if intermediates:
                untrusted_path = Path(tmpdir) / "untrusted.pem"
                untrusted_path.write_text("\n".join(intermediates))
                cmd += ["-untrusted", str(untrusted_path)]
            cmd.append(str(leaf_path))

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)

        if result.returncode == 0:
            return {"valid": True, "chain": chain, "message": result.stdout.strip()}
        else:
            return {
                "valid": False,
                "chain": chain,
                "error": result.stderr.strip() or result.stdout.strip(),
            }

    except subprocess.TimeoutExpired:
        return {"valid": False, "error": "Timeout while verifying certificate chain"}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def print_certificate_info(
    cert_info: dict, key_info: dict = None, chain_info: dict = None
) -> None:
    """Print formatted certificate information."""
    print(f"\n{'=' * 60}")
    print("Certificate Information")
    print(f"{'=' * 60}")
    print(f"  Subject: {cert_info.get('subject', 'N/A')}")
    print(f"  Issuer: {cert_info.get('issuer', 'N/A')}")
    print(f"  Serial: {cert_info.get('serial', 'N/A')}")
    print(f"  Valid From: {cert_info.get('notBefore', 'N/A')}")
    print(f"  Valid Until: {cert_info.get('notAfter', 'N/A')}")

    days_left = cert_info.get("days_left")
    if days_left is not None:
        if days_left < 0:
            print("  Status: \033[91m[EXPIRED]\033[0m")
        elif days_left <= 30:
            print(f"  Status: \033[93m[EXPIRES IN {days_left} DAYS]\033[0m")
        else:
            print(f"  Status: \033[92m[VALID - {days_left} days]\033[0m")

    if key_info:
        print("\nPrivate Key: \033[92mOK\033[0m")

    # Print certificate chain info
    if chain_info:
        print("\nCertificate Chain Verification:")
        if chain_info.get("valid"):
            print("  Chain Status: \033[92mOK\033[0m")
            if chain_info.get("chain"):
                chain = chain_info["chain"]
                print(f"  Chain ({len(chain)} certificates):")
                for i, cert in enumerate(chain, 1):
                    subject = cert.get("subject", "Unknown")
                    cn = extract_cn(subject)
                    print(f"    {i}. {cn}")
        else:
            print("  Chain Status: \033[91mFAILED\033[0m")
            if chain_info.get("error"):
                print(f"    Error: {chain_info['error']}")

    print(f"{'=' * 60}")


_SECRET_FLAGS = {"--api-key", "--password", "--ssl-key-password"}


def _mask_secrets(command: list) -> list:
    """Replace the value that follows a secret flag so logs never show it."""
    masked = []
    hide_next = False
    for token in command:
        masked.append("****" if hide_next else token)
        hide_next = token in _SECRET_FLAGS
    return masked


def run_manager_command(command: list) -> dict:
    """Run ssl_api_manager.py command and return parsed JSON response."""
    cmd = ["python3", str(MANAGER_SCRIPT)] + command
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print_error(f"Command failed: {' '.join(_mask_secrets(command))}")
        print_error(result.stderr)
        return {"success": False, "error": result.stderr}

    try:
        return {"success": True, "data": json.loads(result.stdout)}
    except json.JSONDecodeError:
        return {"success": True, "raw": result.stdout}


_PRE_DEPLOYMENT_RETRY_MSG = "pre-deployment has not been completed"
_PRE_DEPLOYMENT_MAX_RETRIES = 6
_PRE_DEPLOYMENT_RETRY_WAIT_SECONDS = 20


def deploy_cert(auth: dict, ssl_file_name: str) -> dict:
    """Finalize deployment of a staged certificate, retrying while ONS is
    still propagating the staging deployment.

    ONS occasionally rejects the final deploy call with "Pre-deployment
    has not been completed" for a short window right after a successful
    staging-deploy/staging-update, even though staging history already
    shows 100% success. Retrying with a short wait clears it without
    manual intervention.
    """
    for attempt in range(1, _PRE_DEPLOYMENT_MAX_RETRIES + 1):
        result = run_manager_command(
            ["deploy", *_auth_args(auth), "--ssl-file-name", ssl_file_name]
        )
        if not result["success"]:
            return {"success": False, "step": 3}

        api_resp = result.get("data", {}).get("api_response", {})
        if api_resp.get("result_code") == "200":
            return {"success": True}

        result_msg = api_resp.get("result_msg", "Unknown")
        is_propagation_delay = _PRE_DEPLOYMENT_RETRY_MSG in result_msg.lower()
        if is_propagation_delay and attempt < _PRE_DEPLOYMENT_MAX_RETRIES:
            print_warning(
                f"Staging still propagating (attempt {attempt}/"
                f"{_PRE_DEPLOYMENT_MAX_RETRIES}) — retrying in "
                f"{_PRE_DEPLOYMENT_RETRY_WAIT_SECONDS}s"
            )
            time.sleep(_PRE_DEPLOYMENT_RETRY_WAIT_SECONDS)
            continue

        print_error(f"API error: {result_msg}")
        return {"success": False, "step": 3, "error": api_resp}

    return {"success": False, "step": 3}


def get_auth_params(id: str = None, api_key: str = None) -> dict:
    """Get authentication parameters."""
    key = api_key or DEFAULT_AUTH["api_key"]
    if not key:
        print_error(
            "API key not set. Set the ONS_API_KEY environment variable or pass --api-key."
        )
        sys.exit(1)
    account_id = id or DEFAULT_AUTH["id"]
    if not account_id:
        print_error(
            "Account ID not set. Set the ONS_API_ID environment variable or pass --id."
        )
        sys.exit(1)
    return {"id": account_id, "api_key": key}


def lookup_cert(
    ssl_file_name: str,
    auth: dict,
    verify: bool = False,
    local_cert: Optional[str] = None,
) -> dict:
    """Lookup certificate information."""
    cmd = ["lookup", *_auth_args(auth), "--ssl-file-name", ssl_file_name]
    if verify:
        cmd.append("--verify")
        if local_cert:
            cmd.extend(["--local-cert", local_cert])

    result = run_manager_command(cmd)

    if not result["success"]:
        return {"found": False, "staging_ip": None}

    # Parse output to extract staging IP
    staging_ip = None
    if "raw" in result:
        for line in result["raw"].split("\n"):
            if "Staging Server IP:" in line:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    staging_ip = parts[1].strip()
                    break

    return {"found": True, "staging_ip": staging_ip, "raw": result.get("raw", "")}


_STAGED_CERT_MAX_ATTEMPTS = 6
_STAGED_CERT_WAIT_SECONDS = 10
_ANSI_ESCAPE = re.compile(r"\033\[[0-9;]*m")
_FINGERPRINT_MATCH = re.compile(r"Fingerprint Comparison:\s*MATCH\b")


def wait_for_staged_cert(ssl_file_name: str, auth: dict, local_cert: str) -> dict:
    """Poll the staging node until it serves the certificate just uploaded.

    Right after staging-deploy/staging-update the node can still serve the
    previous certificate, so an expiry check on whatever it serves says
    nothing about the new file. Matching by SHA-256 fingerprint against the
    local file tells us the check ran against the right certificate.
    """
    lookup_result = {"found": False, "staging_ip": None}
    for attempt in range(1, _STAGED_CERT_MAX_ATTEMPTS + 1):
        lookup_result = lookup_cert(
            ssl_file_name, auth, verify=True, local_cert=local_cert
        )
        if not lookup_result["found"]:
            return {**lookup_result, "matched": False, "verifiable": True}

        # No staging node (already deployed or never staged): nothing to wait for
        if lookup_result.get("staging_ip") in (None, "", "N/A"):
            return {**lookup_result, "matched": False, "verifiable": False}

        raw = _ANSI_ESCAPE.sub("", lookup_result.get("raw", ""))
        if _FINGERPRINT_MATCH.search(raw):
            return {**lookup_result, "matched": True, "verifiable": True}

        if attempt < _STAGED_CERT_MAX_ATTEMPTS:
            print_warning(
                f"Staging node not serving the new certificate yet (attempt "
                f"{attempt}/{_STAGED_CERT_MAX_ATTEMPTS}), retrying in "
                f"{_STAGED_CERT_WAIT_SECONDS}s"
            )
            time.sleep(_STAGED_CERT_WAIT_SECONDS)

    return {**lookup_result, "matched": False, "verifiable": True}


def verify_staged_cert(ssl_file_name: str, auth: dict, ssl_cert: str) -> dict:
    """Workflow step 2: confirm the staged certificate and warn on expiry."""
    lookup_result = wait_for_staged_cert(ssl_file_name, auth, ssl_cert)
    if not lookup_result["found"]:
        print_error("Failed to lookup certificate")
        return {"success": False, "step": 2}

    staging_ip = lookup_result.get("staging_ip")
    if lookup_result["matched"]:
        print_success(
            f"Staging node {staging_ip} serves the uploaded certificate "
            "(SHA-256 fingerprint MATCH)"
        )
        _warn_cert_expiry(lookup_result.get("raw", ""))
    elif not lookup_result["verifiable"]:
        print_warning("No staging node to verify against; skipped served-cert check")
    else:
        print_error(
            f"Staging node {staging_ip} still serves a different certificate than "
            "the uploaded file (fingerprint MISMATCH). Stopping before final deploy. "
            "Re-run 'lookup --verify' to check again, or 'staging-cancel' to roll back"
        )
        return {"success": False, "step": 2, "staging_ip": staging_ip}
    return {"success": True, "staging_ip": staging_ip}


# --- Pre-flight identity check and post-deploy live check ---

_LIST_ENTRY_HEADER = re.compile(r"^\[(?:ACTIVE|INACTIVE)\]\s+(\S+)\s*$")


def parse_list_entry(raw: str, ssl_file_name: str) -> Optional[dict]:
    """Domains and expiry of one certificate from `list` output, or None."""
    entry = None
    for line in _ANSI_ESCAPE.sub("", raw).splitlines():
        header = _LIST_ENTRY_HEADER.match(line.strip())
        if header:
            if entry is not None:
                break
            if header.group(1) == ssl_file_name:
                entry = {"domains": [], "expires": None}
            continue
        if entry is None:
            continue
        key, _, value = line.strip().partition(":")
        if key == "Domains":
            entry["domains"] = [d.strip() for d in value.split(",") if d.strip()]
        elif key == "Expires":
            entry["expires"] = value.strip()
    return entry


def fetch_registered_entry(ssl_file_name: str, auth: dict) -> Optional[dict]:
    """The ONS registration (mapped domains, expiry) for ssl_file_name."""
    result = run_manager_command(["list", *_auth_args(auth)])
    return parse_list_entry(result.get("raw", ""), ssl_file_name)


def uncovered_domains(cert_info: dict, domains: list) -> list:
    """Domains that the certificate's SAN list does not cover."""
    return [d for d in domains if not san_covers_domain(cert_info["san"], d)]


def default_memo(cert_info: dict) -> str:
    """Memo built from the certificate itself, never from its folder name."""
    return (
        f"Issuer={cert_info['issuer_cn']}, Serial={cert_info['serial']}, "
        f"Expires={cert_info['not_after']}"
    )


def preflight_certificate(
    ssl_cert: str, ssl_file_name: str, auth: dict, domains: Optional[list] = None
) -> dict:
    """Identify the certificate from its content and check it fits the target.

    For renew (domains is None) the target's ONS-mapped domains must all be
    covered by the certificate's SAN; for new, the requested domain list must.
    """
    try:
        info = describe_certificate(Path(ssl_cert))
    except CertDiscoveryError as e:
        print_error(str(e))
        return {"success": False, "step": 0}

    print("\nCertificate to upload (read from file contents):")
    print(f"  Subject: CN={info['subject_cn']}")
    print(f"  SAN:     {', '.join(info['san']) or '(none)'}")
    print(f"  Issuer:  {info['issuer_cn']}")
    print(f"  Serial:  {info['serial']}")
    print(f"  Expires: {info['not_after']}")

    registered = None
    if domains is None:
        registered = fetch_registered_entry(ssl_file_name, auth)
        if registered is None:
            print_error(f"'{ssl_file_name}' is not registered on ONS (use 'new')")
            return {"success": False, "step": 0}
        domains = registered["domains"]
        print(f"\nRegistered on ONS as '{ssl_file_name}':")
        print(f"  Domains: {', '.join(domains) or '(none)'}")
        print(f"  Expires: {registered['expires']}")

    if not domains:
        print_warning(
            "No domains to check against: whether this is the right certificate "
            "for the target could not be verified"
        )
        return {"success": True, "info": info, "domains": domains}

    missing = uncovered_domains(info, domains)
    if missing:
        print_error(
            f"Certificate does not cover: {', '.join(missing)}. "
            "Wrong certificate for this target; nothing was uploaded"
        )
        return {"success": False, "step": 0}

    print_success(f"SAN covers all {len(domains)} mapped domain(s)")
    return {"success": True, "info": info, "domains": domains}


# --- Certificate naming and HTTPS state ---

# ONS names a new certificate after the uploaded file's basename and ignores the
# requested name, so generic file names (fullchain.pem) become the ONS name.
_GENERIC_CERT_NAMES = {
    "fullchain", "cert", "certificate", "chain", "bundle", "server", "privkey", "key",
}  # fmt: skip


def check_ssl_file_name(name: str) -> Optional[str]:
    """Return an error message if name is unsuitable as an ONS certificate name."""
    if not name or name != name.strip():
        return "ssl-file-name is empty or has surrounding whitespace"
    if "/" in name or "\\" in name or name.startswith("."):
        return f"ssl-file-name '{name}' must be a plain name, not a path"
    if name.lower() in _GENERIC_CERT_NAMES:
        return (
            f"ssl-file-name '{name}' is too generic and collides with other "
            "certificates; use the primary domain (e.g. www.example.com)"
        )
    return None


@contextmanager
def named_upload_files(ssl_cert: str, ssl_key: str, ssl_file_name: str):
    """Yield copies of cert/key named <ssl_file_name>.pem/.key for the upload.

    ONS derives the registered name from the uploaded cert file's basename.
    """
    with tempfile.TemporaryDirectory() as tmp:
        cert_copy = Path(tmp) / f"{ssl_file_name}.pem"
        key_copy = Path(tmp) / f"{ssl_file_name}.key"
        shutil.copyfile(ssl_cert, cert_copy)
        shutil.copyfile(ssl_key, key_copy)
        key_copy.chmod(0o600)
        yield str(cert_copy), str(key_copy)


def get_https_enabled(domain: str, auth: dict) -> Optional[bool]:
    """Whether HTTPS is ON for the domain; None if it cannot be determined."""
    if domain.startswith("*."):
        return None
    import requests
    import ssl_api_manager as manager

    payload = {
        "api_request": {
            "common": {"id": auth["id"], "cloud_key_value": auth["api_key"]},
            "data": {"domain": domain},
        }
    }
    try:
        response = requests.post(
            manager.API_URLS["domain_info"], json=payload, timeout=60
        )
        info = response.json().get("api_response", {})
    except (requests.exceptions.RequestException, ValueError):
        return None
    if info.get("result_code") != "200":
        return None
    enabled = info.get("data", {}).get("https_enabled")
    return enabled if isinstance(enabled, bool) else None


_HTTPS_SETTLE_ATTEMPTS = 6
_HTTPS_SETTLE_WAIT_SECONDS = 10


def ensure_https(
    domain: str, auth: dict, https: str = "on", http2: str = "off"
) -> dict:
    """Check the domain's HTTPS state and switch it only when it differs.

    Order matters (see docs/cert-https-order_ko.html): turn ON after the
    certificate is linked, turn OFF before releasing it.
    """
    want = https == "on"
    state = get_https_enabled(domain, auth)
    label = "ON" if state else "OFF" if state is False else "unknown"
    print(f"  {domain}: HTTPS currently {label}, target {https.upper()}")
    if state is want:
        print_success(f"{domain}: already HTTPS {https.upper()}, no change")
        return {"success": True, "changed": False}

    base = ["--domain", domain, *_auth_args(auth)]
    for sub, extra in (
        ("https-staging", ["--https", https, "--http2", http2]),
        ("https-deploy", []),
    ):
        result = run_manager_command([sub, *base, *extra])
        if not result["success"]:
            return {"success": False, "step": sub}

    for attempt in range(1, _HTTPS_SETTLE_ATTEMPTS + 1):
        if get_https_enabled(domain, auth) is want:
            print_success(f"{domain}: HTTPS {https.upper()} applied (HTTP/2 {http2})")
            return {"success": True, "changed": True}
        if attempt < _HTTPS_SETTLE_ATTEMPTS:
            time.sleep(_HTTPS_SETTLE_WAIT_SECONDS)
    print_warning(
        f"{domain}: https-deploy succeeded but https_enabled has not flipped yet "
        "(it can lag about 20s); re-check with the 'https' command"
    )
    return {"success": True, "changed": True, "settled": False}


def workflow_https(
    domain_list: str, https: str, http2: str = "off", auth: dict = None
) -> dict:
    """Check and set HTTPS ON/OFF for each domain in a comma-separated list."""
    auth = auth or get_auth_params()
    domains = [d.strip() for d in domain_list.split(",") if d.strip()]
    if not domains:
        print_error("No domain given")
        return {"success": False, "step": 0}
    print_step(1, 1, f"HTTPS {https.upper()} for {len(domains)} domain(s)")
    for domain in domains:
        result = ensure_https(domain, auth, https, http2)
        if not result["success"]:
            return {**result, "step": 1}
    return {"success": True}


_LIVE_CHECK_ATTEMPTS = 3
_LIVE_CHECK_WAIT_SECONDS = 20


def _verify_targets(host: str, cert_info: dict) -> list:
    """ONS, CDNW and service-domain results for one host."""
    return live_verify.verify_all(host, cert_info["fingerprint"])


def _required_ok(results: list) -> bool:
    """ONS and CDNW IP sets must all match; the service domain is informational."""
    return all(r["ok"] for r in results if r.get("required", True))


def _print_live_results(results: list, serial: str) -> None:
    for r in results:
        label = r.get("label", "")
        required = r.get("required", True)
        note = "" if required else " (informational, may include other CDNs)"
        print(
            f"  [{label}] {r.get('resolve_host', r['host'])}: {r['matched']}/{r['total']} IPs "
            f"serve serial {serial}{note}"
        )
        print(f"    checked: {', '.join(r['ips']) or '(no IPs resolved)'}")
        for ip, fp in r["mismatched"].items():
            log = print_error if required else print_warning
            log(f"    {ip} serves a different certificate ({fp})")
        for ip in r["unreachable"]:
            print_warning(f"    {ip} unreachable on 443")
        if required and r["total"] == 0:
            print_error(f"    {r.get('resolve_host', r['host'])} resolved no IPs")


def post_deploy_live_check(domains: list, cert_info: dict) -> dict:
    """Confirm every resolved edge IP of each domain serves the new certificate."""
    hosts = [d for d in domains if not d.startswith("*.")]
    if not hosts:
        print_warning("No concrete hostname to check; skipped live check")
        return {"success": True}

    results = []
    for attempt in range(1, _LIVE_CHECK_ATTEMPTS + 1):
        results = [r for h in hosts for r in _verify_targets(h, cert_info)]
        if _required_ok(results) or attempt == _LIVE_CHECK_ATTEMPTS:
            break
        print_warning(
            f"Edge not fully updated (attempt {attempt}/{_LIVE_CHECK_ATTEMPTS}), "
            f"retrying in {_LIVE_CHECK_WAIT_SECONDS}s"
        )
        time.sleep(_LIVE_CHECK_WAIT_SECONDS)

    print("\nLive check (IPs returned by the queried resolvers):")
    _print_live_results(results, cert_info["serial"])
    ok = _required_ok(results)
    if not ok:
        print_error("Live check failed: the certificate is deployed but not served everywhere yet")
    return {"success": ok, "step": 4}


# --- Workflow Functions ---


def workflow_new_cert(
    ssl_file_name: str,
    ssl_cert: str,
    ssl_key: str,
    domain_list: str = None,
    memo: str = None,
    auth: dict = None,
    skip_verify: bool = False,
    auto_deploy: bool = True,
    skip_live_verify: bool = False,
    enable_https: bool = False,
    http2: str = "off",
) -> dict:
    """
    Workflow for new certificate registration.

    Steps:
        0. pre-flight: validate the name, identify the certificate from its
           contents, check SAN, read each domain's HTTPS state
        1. staging-deploy (files uploaded under <ssl_file_name>.pem/.key)
        2. lookup --verify (skipped while every domain has HTTPS OFF, because
           the staging node then serves its default certificate)
        3. deploy (if auto_deploy)
        4. HTTPS ON for domains still OFF (if enable_https)
        5. live check of every HTTPS ON edge IP (if deployed and not skipped)
    """
    auth = auth or get_auth_params()
    name_error = check_ssl_file_name(ssl_file_name)
    if name_error:
        print_error(name_error)
        return {"success": False, "step": 0}

    do_https = auto_deploy and enable_https
    do_live = auto_deploy and not skip_live_verify
    steps = (3 if auto_deploy else 2) + (1 if do_https else 0) + (1 if do_live else 0)

    requested = [d.strip() for d in (domain_list or "").split(",") if d.strip()]
    if enable_https and not requested:
        print_error("--enable-https needs --domain-list (the domains to turn ON)")
        return {"success": False, "step": 0}
    if enable_https and not auto_deploy:
        print_warning("--enable-https ignored: --no-auto-deploy leaves the cert unlinked")
    preflight = preflight_certificate(ssl_cert, ssl_file_name, auth, requested)
    if not preflight["success"]:
        return preflight
    memo = memo or default_memo(preflight["info"])

    hosts = [d for d in requested if not d.startswith("*.")]
    https_state = {h: get_https_enabled(h, auth) for h in hosts}
    if hosts:
        print("\nHTTPS state before upload:")
        for h, st in https_state.items():
            print(f"  {h}: {'ON' if st else 'OFF' if st is False else 'unknown'}")
    all_off = bool(hosts) and all(st is False for st in https_state.values())

    # Step 1: Staging Deploy
    print_step(1, steps, f"Deploying new certificate to staging: {ssl_file_name}")

    with named_upload_files(ssl_cert, ssl_key, ssl_file_name) as (up_cert, up_key):
        cmd = [
            "staging-deploy",
            *_auth_args(auth),
            "--ssl-cert",
            up_cert,
            "--ssl-key",
            up_key,
        ]
        if domain_list:
            cmd.extend(["--domain-list", domain_list])
        if memo:
            cmd.extend(["--memo", memo])

        result = run_manager_command(cmd)
    if not result["success"]:
        return {"success": False, "step": 1}

    api_resp = result.get("data", {}).get("api_response", {})
    if api_resp.get("result_code") != "200":
        print_error(f"API error: {api_resp.get('result_msg', 'Unknown')}")
        return {"success": False, "step": 1, "error": api_resp}

    print_success("Staging deployment successful")
    registered_name = api_resp.get("data", {}).get("ssl_file_name", ssl_file_name)
    if registered_name != ssl_file_name:
        print_warning(
            f"ONS registered the certificate as '{registered_name}', "
            f"not '{ssl_file_name}'"
        )
    ssl_file_name = registered_name

    # Step 2: Verify
    verify_result = {}
    if skip_verify:
        print_step(2, steps, "Skipping verification")
    elif all_off:
        print_step(2, steps, "Skipping staging verification")
        print_warning(
            "HTTPS is OFF for every domain, so the staging node serves its default "
            "certificate. The served certificate is checked at the live check after "
            "HTTPS ON instead"
        )
    else:
        print_step(2, steps, "Verifying certificate on staging")

        verify_result = verify_staged_cert(ssl_file_name, auth, ssl_cert)
        if not verify_result["success"]:
            return verify_result

    # Step 3: Final Deploy
    if auto_deploy:
        print_step(3, steps, f"Finalizing deployment: {ssl_file_name}")

        deploy_result = deploy_cert(auth, ssl_file_name)
        if not deploy_result["success"]:
            return deploy_result

        print_success("Deployment finalized")
    else:
        print_warning("Auto-deploy skipped. Run 'deploy' command manually when ready.")

    # Step 4: HTTPS ON (check state first, change only what differs)
    if do_https:
        print_step(4, steps if not do_live else steps - 1, "Checking HTTPS state")
        for h in hosts:
            https_result = ensure_https(h, auth, "on", http2)
            if not https_result["success"]:
                return {**https_result, "ssl_file_name": ssl_file_name}
            https_state[h] = True
        wildcards = [d for d in requested if d.startswith("*.")]
        if wildcards:
            print_warning(
                f"HTTPS not checked for wildcard domain(s): {', '.join(wildcards)}"
            )

    if do_live:
        print_step(steps, steps, "Checking edge IPs serve the new certificate")
        live_hosts = [h for h in hosts if https_state.get(h) is not False]
        if requested and not live_hosts:
            print_warning(
                "HTTPS is OFF for every domain; edge check skipped. After turning "
                "HTTPS ON, run 'verify-live'"
            )
        else:
            target = live_hosts or preflight["domains"]
            live = post_deploy_live_check(target, preflight["info"])
            if not live["success"]:
                return {**live, "ssl_file_name": ssl_file_name}

    return {
        "success": True,
        "ssl_file_name": ssl_file_name,
        "staging_ip": verify_result.get("staging_ip"),
    }


def workflow_renew_cert(
    ssl_file_name: str,
    ssl_cert: str,
    ssl_key: str,
    memo: str = None,
    auth: dict = None,
    skip_verify: bool = False,
    auto_deploy: bool = True,
    skip_live_verify: bool = False,
) -> dict:
    """
    Workflow for existing certificate renewal.

    Steps:
        0. pre-flight: identify the certificate from its contents and check
           its SAN against the domains registered for ssl_file_name
        1. staging-update
        2. lookup --verify (if not skipped)
        3. deploy (if auto_deploy)
        4. live check of every resolved edge IP (if deployed and not skipped)
    """
    auth = auth or get_auth_params()
    do_live = auto_deploy and not skip_live_verify
    steps = (3 if auto_deploy else 2) + (1 if do_live else 0)

    preflight = preflight_certificate(ssl_cert, ssl_file_name, auth)
    if not preflight["success"]:
        return preflight
    memo = memo or default_memo(preflight["info"])

    # Step 1: Staging Update
    print_step(1, steps, f"Updating certificate on staging: {ssl_file_name}")

    cmd = [
        "staging-update",
        *_auth_args(auth),
        "--ssl-file-name",
        ssl_file_name,
        "--ssl-cert",
        ssl_cert,
        "--ssl-key",
        ssl_key,
    ]
    if memo:
        cmd.extend(["--memo", memo])

    result = run_manager_command(cmd)
    if not result["success"]:
        return {"success": False, "step": 1}

    api_resp = result.get("data", {}).get("api_response", {})
    if api_resp.get("result_code") != "200":
        print_error(f"API error: {api_resp.get('result_msg', 'Unknown')}")
        return {"success": False, "step": 1, "error": api_resp}

    print_success("Staging update successful")

    # Step 2: Verify
    verify_result = {}
    if skip_verify:
        print_step(2, steps, "Skipping verification")
    else:
        print_step(2, steps, "Verifying certificate on staging")

        verify_result = verify_staged_cert(ssl_file_name, auth, ssl_cert)
        if not verify_result["success"]:
            return verify_result

    # Step 3: Final Deploy
    if auto_deploy:
        print_step(3, steps, f"Finalizing deployment: {ssl_file_name}")

        deploy_result = deploy_cert(auth, ssl_file_name)
        if not deploy_result["success"]:
            return deploy_result

        print_success("Deployment finalized")
    else:
        print_warning("Auto-deploy skipped. Run 'deploy' command manually when ready.")

    if do_live:
        print_step(4, steps, "Checking edge IPs serve the new certificate")
        live = post_deploy_live_check(preflight["domains"], preflight["info"])
        if not live["success"]:
            return {**live, "ssl_file_name": ssl_file_name}

    return {
        "success": True,
        "ssl_file_name": ssl_file_name,
        "staging_ip": verify_result.get("staging_ip"),
    }


def workflow_domain_update(
    ssl_file_name: str,
    add_domain_list: str = None,
    del_domain_list: str = None,
    ssl_cert: str = None,
    ssl_key: str = None,
    memo: str = None,
    auth: dict = None,
    skip_verify: bool = False,
    auto_deploy: bool = True,
) -> dict:
    """
    Workflow for domain mapping changes.

    Steps:
        1. staging-update (domain changes)
        2. lookup --verify (if not skipped)
        3. deploy (if auto_deploy)
    """
    auth = auth or get_auth_params()
    steps = 3 if auto_deploy else 2

    if not add_domain_list and not del_domain_list and not ssl_cert:
        print_error(
            "Must specify at least one of: add-domain-list, del-domain-list, ssl-cert"
        )
        return {"success": False}

    # Step 1: Staging Update
    action = (
        "Updating domains"
        if (add_domain_list or del_domain_list)
        else "Updating certificate"
    )
    print_step(1, steps, f"{action} on staging: {ssl_file_name}")

    cmd = ["staging-update", *_auth_args(auth), "--ssl-file-name", ssl_file_name]
    if add_domain_list:
        cmd.extend(["--add-domain-list", add_domain_list])
    if del_domain_list:
        cmd.extend(["--del-domain-list", del_domain_list])
    if ssl_cert:
        cmd.extend(["--ssl-cert", ssl_cert])
    if ssl_key:
        cmd.extend(["--ssl-key", ssl_key])
    if memo:
        cmd.extend(["--memo", memo])

    result = run_manager_command(cmd)
    if not result["success"]:
        return {"success": False, "step": 1}

    api_resp = result.get("data", {}).get("api_response", {})
    if api_resp.get("result_code") != "200":
        print_error(f"API error: {api_resp.get('result_msg', 'Unknown')}")
        return {"success": False, "step": 1, "error": api_resp}

    print_success("Staging update successful")

    # Step 2: Verify
    if skip_verify:
        print_step(2, steps, "Skipping verification")
    else:
        print_step(2, steps, "Verifying changes on staging")

        lookup_result = lookup_cert(ssl_file_name, auth, verify=True)
        if not lookup_result["found"]:
            print_error("Failed to lookup certificate")
            return {"success": False, "step": 2}

    # Step 3: Final Deploy
    if auto_deploy:
        print_step(3, steps, f"Finalizing deployment: {ssl_file_name}")

        deploy_result = deploy_cert(auth, ssl_file_name)
        if not deploy_result["success"]:
            return deploy_result

        print_success("Deployment finalized")
    else:
        print_warning("Auto-deploy skipped. Run 'deploy' command manually when ready.")

    return {"success": True, "ssl_file_name": ssl_file_name}


def workflow_lookup(
    ssl_file_name: str, auth: dict = None, verify: bool = False
) -> dict:
    """
    Lookup certificate information.

    Step:
        1. lookup [--verify]
    """
    auth = auth or get_auth_params()

    print_step(1, 1, f"Looking up certificate: {ssl_file_name}")

    result = lookup_cert(ssl_file_name, auth, verify=verify)

    if result.get("raw"):
        print(result["raw"])

    return {"success": result["found"], "staging_ip": result.get("staging_ip")}


def workflow_list(domain: str = None, auth: dict = None) -> dict:
    """
    List all SSL certificates registered on the ONS CDN platform.

    Step:
        1. list [--domain]
    """
    auth = auth or get_auth_params()

    print_step(
        1,
        1,
        "Listing registered SSL certificates"
        + (f" (domain filter: {domain})" if domain else ""),
    )

    cmd = ["list", *_auth_args(auth)]
    if domain:
        cmd.extend(["--domain", domain])

    result = run_manager_command(cmd)

    if result.get("raw"):
        print(result["raw"])

    return {"success": result["success"]}


def workflow_validate(
    cert_dir: str, domain: str = None, key_password: str = None
) -> dict:
    """
    Validate SSL certificate files locally.

    Steps:
        1. Validate certificate files exist
        2. Verify certificate expiration
        3. Verify private key validity
        4. Verify key-certificate match
        5. Verify domain match (if provided)
    """
    print_step(1, 1, f"Validating certificate files in: {cert_dir}")

    # Validate certificate files
    validation = validate_certificate_files(cert_dir, domain, key_password)

    # Print certificate info
    if validation.get("cert_info"):
        print_certificate_info(
            validation["cert_info"], chain_info=validation.get("chain_info")
        )

    # Print errors
    if validation.get("errors"):
        print("\n\033[91mErrors:\033[0m")
        for error in validation["errors"]:
            print(f"  - {error}")

    # Print warnings
    if validation.get("warnings"):
        print("\n\033[93mWarnings:\033[0m")
        for warning in validation["warnings"]:
            print(f"  - {warning}")

    if validation["valid"]:
        print_success("All validations passed!")
        return {"success": True, "cert_dir": cert_dir}
    else:
        print_error("Validation failed!")
        return {"success": False, "cert_dir": cert_dir}


def get_ons_cdn_cert_info(ssl_file_name: str, auth: dict) -> dict:
    """
    Get certificate information from ONS CDN staging server.

    Returns dict with:
        - success: bool
        - staging_ip: str or None
        - serial: str or None
        - subject: str or None
        - issuer: str or None
        - not_before: str or None
        - not_after: str or None
        - days_left: int or None
    """
    # Step 1: Get staging IP from history API
    cmd = [
        "python3",
        str(MANAGER_SCRIPT),
        "history",
        *_auth_args(auth),
        "--ssl-file-name",
        ssl_file_name,
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    if result.returncode != 0:
        return {"success": False, "error": f"History API failed: {result.stderr}"}

    try:
        data = json.loads(result.stdout)
        api_resp = data.get("api_response", {})
        if api_resp.get("result_code") != "200":
            return {
                "success": False,
                "error": f"API error: {api_resp.get('result_msg')}",
            }

        history_data = api_resp.get("data", {})
        staging_history = history_data.get("staging_history", [])
        deploy_history = history_data.get("deploy_history", [])

        staging_ip = None
        cname = None
        service_domain = None

        # Try staging_history first
        if staging_history:
            latest_staging = staging_history[0]
            staging_ip = latest_staging.get("pv_ip")
            cname = latest_staging.get("cname", "")
            service_domain = latest_staging.get("service_domain", "")
        # Fall back to deploy_history if staging is empty
        elif deploy_history:
            latest_deploy = deploy_history[0]
            cname = latest_deploy.get("cname", "")
            service_domain = latest_deploy.get("service_domain", "")

        if not service_domain:
            return {"success": False, "error": "No deployment history found"}

        # Step 2: Connect to staging server and get certificate info using pipe
        primary_domain = (
            cname.split(".58.wskam.com")[0]
            if ".58.wskam.com" in cname
            else ssl_file_name
        )

        # If we don't have staging IP, try to resolve the domain
        if not staging_ip:
            print_warning(
                "Staging IP not found in history, attempting DNS resolution..."
            )
            ons_lookup_domain = f"{service_domain}.58.wskam.com"
            try:
                resolved_ip = socket.gethostbyname(ons_lookup_domain)
                staging_ip = resolved_ip
                print_success(f"Resolved {ons_lookup_domain} -> {staging_ip}")
            except socket.gaierror:
                return {
                    "success": False,
                    "error": f"Could not resolve domain: {ons_lookup_domain}",
                }

        # Use shell pipe to get certificate directly
        shell_cmd = f"openssl s_client -connect {staging_ip}:443 -servername {primary_domain} </dev/null 2>/dev/null | openssl x509 -noout -serial -subject -issuer -dates"
        cert_result = subprocess.run(
            shell_cmd, shell=True, capture_output=True, text=True, timeout=15
        )

        if cert_result.returncode != 0:
            return {
                "success": False,
                "error": f"Failed to get certificate from {staging_ip}: {cert_result.stderr}",
            }

        # Parse certificate info
        serial = None
        subject = None
        issuer = None
        not_before = None
        not_after = None

        for line in cert_result.stdout.strip().split("\n"):
            line = line.strip()
            if line.startswith("serial="):
                serial = line.split("=", 1)[1].strip()
            elif line.startswith("subject="):
                subject = line.split("=", 1)[1].strip()
            elif line.startswith("issuer="):
                issuer = line.split("=", 1)[1].strip()
            elif line.startswith("notBefore="):
                not_before = line.split("=", 1)[1].strip()
            elif line.startswith("notAfter="):
                not_after = line.split("=", 1)[1].strip()

        # Calculate days left
        days_left = _parse_expiry_date(not_after) if not_after else None

        return {
            "success": True,
            "staging_ip": staging_ip,
            "cname": cname,
            "service_domain": service_domain,
            "serial": serial,
            "subject": subject,
            "issuer": issuer,
            "not_before": not_before,
            "not_after": not_after,
            "days_left": days_left,
        }

    except json.JSONDecodeError:
        return {"success": False, "error": "Failed to parse API response"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def print_comparison(local_info: dict, ons_info: dict, domain: str = None) -> None:
    """Print comparison table between local and ONS CDN certificate."""
    print(f"\n{'=' * 80}")
    print("Certificate Comparison: Local vs ONS CDN")
    print(f"{'=' * 80}")

    def status_icon(matches: bool) -> str:
        return "\033[92m✓\033[0m" if matches else "\033[91m✗\033[0m"

    col_widths = (14, 35, 35, 6)

    def row(label: str, local_val: str, ons_val: str, status: str) -> str:
        return " ".join(
            [
                _pad(label, col_widths[0]),
                _pad(local_val, col_widths[1]),
                _pad(ons_val, col_widths[2]),
                _pad(status, col_widths[3]),
            ]
        )

    # Table header
    print(row("항목", "로컬", "ONS CDN", "상태"))
    print("-" * (sum(col_widths) + len(col_widths) - 1))

    # Serial
    local_serial = local_info.get("serial", "N/A")
    ons_serial = ons_info.get("serial", "N/A")
    serial_match = local_serial == ons_serial
    print(row("Serial", local_serial, ons_serial, status_icon(serial_match)))

    # Subject/CN
    local_cn = extract_cn(local_info.get("subject", ""))
    ons_cn = extract_cn(ons_info.get("subject", ""))
    cn_match = local_cn == ons_cn
    print(row("Domain (CN)", local_cn, ons_cn, status_icon(cn_match)))

    # Expiry Date
    local_expiry = local_info.get("notAfter", "N/A")
    ons_expiry = ons_info.get("not_after", ons_info.get("notAfter", "N/A"))
    expiry_match = local_expiry == ons_expiry
    print(row("만료일", local_expiry, ons_expiry, status_icon(expiry_match)))

    # Days Left
    local_days = local_info.get("days_left", "N/A")
    ons_days = ons_info.get("days_left", "N/A")
    if isinstance(local_days, int) and isinstance(ons_days, int):
        days_match = local_days == ons_days
        print(
            row(
                "남은 일수",
                f"{local_days}일",
                f"{ons_days}일",
                status_icon(days_match),
            )
        )
    else:
        print(row("남은 일수", str(local_days), str(ons_days), "N/A"))

    # Issuer
    local_issuer = extract_cn(local_info.get("issuer", ""))
    ons_issuer = extract_cn(ons_info.get("issuer", ""))
    issuer_match = local_issuer == ons_issuer
    print(row("Issuer", local_issuer, ons_issuer, status_icon(issuer_match)))

    print("=" * (sum(col_widths) + len(col_widths) - 1))

    # Overall result
    all_match = serial_match and cn_match and expiry_match and issuer_match
    if all_match:
        print(
            "\n\033[92m결과: 로컬과 ONS CDN 인증서가 동일합니다 (업로드 불필요)\033[0m"
        )
    else:
        print("\n\033[91m결과: 인증서가 다릅니다 (업로드 필요)\033[0m")


def workflow_compare(
    cert_dir: str,
    ssl_file_name: str,
    domain: str = None,
    auth: dict = None,
    key_password: str = None,
) -> dict:
    """
    Compare local certificate with ONS CDN deployed certificate.

    Steps:
        1. Validate local certificate files
        2. Get ONS CDN certificate info
        3. Compare and display results
    """
    auth = auth or get_auth_params()

    # Step 1: Validate local certificate
    print_step(1, 3, f"로컬 인증서 검증: {cert_dir}")

    validation = validate_certificate_files(cert_dir, domain, key_password)
    local_cert_info = validation.get("cert_info", {})

    if not validation["valid"]:
        print_error("로컬 인증서 검증 실패!")
        for error in validation.get("errors", []):
            print(f"  - {error}")
        return {"success": False, "step": 1, "reason": "local_validation_failed"}

    if local_cert_info.get("status") == "expired":
        print_error("로컬 인증서가 만료되었습니다!")
        return {"success": False, "step": 1, "reason": "local_cert_expired"}

    print_success(
        f"로컬 인증서 유효함 (만료일: {local_cert_info.get('notAfter', 'N/A')})"
    )

    # Step 2: Get ONS CDN certificate info
    print_step(2, 3, f"ONS CDN 인증서 조회: {ssl_file_name}")

    ons_info = get_ons_cdn_cert_info(ssl_file_name, auth)

    if not ons_info.get("success"):
        print_error(f"ONS CDN 인증서 조회 실패: {ons_info.get('error')}")
        return {"success": False, "step": 2, "reason": ons_info.get("error")}

    print_success(
        f"ONS CDN 인증서 조회 성공 (Staging IP: {ons_info.get('staging_ip')})"
    )

    # Step 3: Compare
    print_step(3, 3, "비교 결과")

    print_comparison(local_cert_info, ons_info, domain)

    # Determine if upload is needed
    local_serial = local_cert_info.get("serial", "")
    ons_serial = ons_info.get("serial", "")

    if local_serial == ons_serial:
        return {
            "success": True,
            "match": True,
            "ssl_file_name": ssl_file_name,
            "local_serial": local_serial,
            "ons_serial": ons_serial,
        }
    else:
        return {
            "success": True,
            "match": False,
            "ssl_file_name": ssl_file_name,
            "local_serial": local_serial,
            "ons_serial": ons_serial,
        }


# --- CLI Resolution Helpers ---


def _resolve_validate_cert_dir(args) -> str:
    """Resolve the cert directory for validate/compare from --cert-dir or --domain."""
    if args.cert_dir:
        return args.cert_dir
    if not args.domain:
        print_error("Either --cert-dir or --domain must be provided.")
        sys.exit(1)
    try:
        return str(resolve_cert_dir(args.domain))
    except CertDiscoveryError as e:
        print_error(str(e))
        sys.exit(1)


def _resolve_cert_key_args(args, required: bool = True):
    """Resolve (ssl_cert, ssl_key) from explicit flags or --domain auto-detection.

    Returns (None, None) if neither is provided and required=False (the
    'domains' command allows a pure domain-list change without touching
    the certificate).
    """
    if args.ssl_cert and args.ssl_key:
        return args.ssl_cert, args.ssl_key
    if args.ssl_cert or args.ssl_key:
        print_error(
            "Provide both --ssl-cert and --ssl-key together, or use --domain for auto-detection."
        )
        sys.exit(1)

    domain = getattr(args, "domain", None)
    explicit_dir = getattr(args, "cert_dir", None)
    if not domain and not explicit_dir:
        if required:
            print_error(
                "Provide --ssl-cert/--ssl-key, --cert-dir, or --domain for auto-detection."
            )
            sys.exit(1)
        return None, None

    try:
        cert_dir = Path(explicit_dir) if explicit_dir else resolve_cert_dir(domain)
        password = getattr(args, "ssl_key_password", None) or os.environ.get(
            "ONS_SSL_KEY_PASSWORD"
        )
        bundle = get_cert_bundle(cert_dir, password)
    except CertDiscoveryError as e:
        print_error(str(e))
        sys.exit(1)

    return str(bundle["fullchain"]), str(bundle["key"])


def _run_verify_live(args) -> dict:
    """verify-live: compare each edge IP's served certificate with a local file."""
    if args.ssl_cert:
        cert_path = args.ssl_cert
    elif args.cert_dir:
        try:
            password = args.ssl_key_password or os.environ.get("ONS_SSL_KEY_PASSWORD")
            cert_path = str(get_cert_bundle(Path(args.cert_dir), password)["cert"])
        except CertDiscoveryError as e:
            print_error(str(e))
            return {"success": False, "step": 1}
    else:
        print_error("Provide --ssl-cert or --cert-dir.")
        return {"success": False, "step": 1}

    try:
        info = describe_certificate(Path(cert_path))
    except CertDiscoveryError as e:
        print_error(str(e))
        return {"success": False, "step": 1}

    print(f"Expecting serial {info['serial']} (CN={info['subject_cn']}, issuer {info['issuer_cn']})")
    hosts = [h.strip() for h in args.host.split(",") if h.strip()]
    return post_deploy_live_check_once(hosts, info)


def post_deploy_live_check_once(hosts: list, cert_info: dict) -> dict:
    """Single-pass live check (no retry) for the standalone verify-live command."""
    results = [r for h in hosts for r in _verify_targets(h, cert_info)]
    _print_live_results(results, cert_info["serial"])
    return {"success": _required_ok(results), "step": 1}


# --- Argument Parser ---


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser."""
    parser = argparse.ArgumentParser(
        description="SSL Certificate Workflow Automation for ONS CDN Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # New certificate registration
  %(prog)s new --ssl-file-name example.com --ssl-cert cert.pem --ssl-key key.pem --domain-list "cdn.example.com"

  # Renew existing certificate
  %(prog)s renew --ssl-file-name example.com --ssl-cert new_cert.pem --ssl-key new_key.pem

  # Add domains to existing certificate
  %(prog)s domains --ssl-file-name example.com --add-domain-list "new.example.com"

  # Lookup certificate info with verification
  %(prog)s lookup --ssl-file-name example.com --verify

  # Find the ssl-file-name registered for a domain
  %(prog)s list --domain example.com
        """,
    )

    subparsers = parser.add_subparsers(
        dest="command", required=True, help="Available commands"
    )

    # Common auth arguments
    auth_parser = argparse.ArgumentParser(add_help=False)
    auth_parser.add_argument("--id", help="Account ID (default: env ONS_API_ID)")
    auth_parser.add_argument("--api-key", dest="api_key", help="API Key")

    # --- new command ---
    parser_new = subparsers.add_parser(
        "new", help="Register a new SSL certificate", parents=[auth_parser]
    )
    parser_new.add_argument(
        "--ssl-file-name",
        dest="ssl_file_name",
        required=True,
        help="Certificate file name (without extension)",
    )
    parser_new.add_argument(
        "--ssl-cert", dest="ssl_cert", help="Path to SSL certificate file (fullchain)"
    )
    parser_new.add_argument(
        "--ssl-key", dest="ssl_key", help="Path to SSL private key file"
    )
    parser_new.add_argument(
        "--domain",
        dest="domain",
        help="Domain to auto-locate under ~/Certificate/ instead of --ssl-cert/--ssl-key",
    )
    parser_new.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory holding the delivered files (any name; the key is matched to the certificate by content)",
    )
    parser_new.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_new.add_argument(
        "--domain-list", dest="domain_list", help="Comma-separated list of domains"
    )
    parser_new.add_argument("--memo", help="Memo for the deployment")
    parser_new.add_argument(
        "--skip-verify",
        dest="skip_verify",
        action="store_true",
        help="Skip verification step",
    )
    parser_new.add_argument(
        "--no-auto-deploy",
        dest="no_auto_deploy",
        action="store_true",
        help="Skip automatic final deployment",
    )
    parser_new.add_argument(
        "--skip-live-verify",
        dest="skip_live_verify",
        action="store_true",
        help="Skip the post-deploy check of edge IPs",
    )
    parser_new.add_argument(
        "--enable-https",
        dest="enable_https",
        action="store_true",
        help="After deploy, turn HTTPS ON for each --domain-list domain that is still OFF",
    )
    parser_new.add_argument(
        "--http2",
        choices=["on", "off"],
        default="off",
        help="HTTP/2 setting applied with --enable-https (default: off)",
    )

    def _run_new(args):
        ssl_cert, ssl_key = _resolve_cert_key_args(args)
        return workflow_new_cert(
            ssl_file_name=args.ssl_file_name,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            domain_list=args.domain_list,
            memo=args.memo,
            auth=get_auth_params(args.id, args.api_key),
            skip_verify=args.skip_verify,
            auto_deploy=not args.no_auto_deploy,
            skip_live_verify=args.skip_live_verify,
            enable_https=args.enable_https,
            http2=args.http2,
        )

    parser_new.set_defaults(func=_run_new)

    # --- renew command ---
    parser_renew = subparsers.add_parser(
        "renew", help="Renew an existing SSL certificate", parents=[auth_parser]
    )
    parser_renew.add_argument(
        "--ssl-file-name",
        dest="ssl_file_name",
        required=True,
        help="Certificate file name (without extension)",
    )
    parser_renew.add_argument(
        "--ssl-cert", dest="ssl_cert", help="Path to new SSL certificate file"
    )
    parser_renew.add_argument(
        "--ssl-key", dest="ssl_key", help="Path to new SSL private key file"
    )
    parser_renew.add_argument(
        "--domain",
        dest="domain",
        help="Domain to auto-locate under ~/Certificate/ instead of --ssl-cert/--ssl-key",
    )
    parser_renew.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory holding the delivered files (any name; the key is matched to the certificate by content)",
    )
    parser_renew.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_renew.add_argument("--memo", help="Memo for the update")
    parser_renew.add_argument(
        "--skip-verify",
        dest="skip_verify",
        action="store_true",
        help="Skip verification step",
    )
    parser_renew.add_argument(
        "--no-auto-deploy",
        dest="no_auto_deploy",
        action="store_true",
        help="Skip automatic final deployment",
    )
    parser_renew.add_argument(
        "--skip-live-verify",
        dest="skip_live_verify",
        action="store_true",
        help="Skip the post-deploy check of edge IPs",
    )

    def _run_renew(args):
        ssl_cert, ssl_key = _resolve_cert_key_args(args)
        return workflow_renew_cert(
            ssl_file_name=args.ssl_file_name,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            memo=args.memo,
            auth=get_auth_params(args.id, args.api_key),
            skip_verify=args.skip_verify,
            auto_deploy=not args.no_auto_deploy,
            skip_live_verify=args.skip_live_verify,
        )

    parser_renew.set_defaults(func=_run_renew)

    # --- domains command ---
    parser_domains = subparsers.add_parser(
        "domains",
        help="Update domain mappings for an existing certificate",
        parents=[auth_parser],
    )
    parser_domains.add_argument(
        "--ssl-file-name",
        dest="ssl_file_name",
        required=True,
        help="Certificate file name (without extension)",
    )
    parser_domains.add_argument(
        "--add-domain-list",
        dest="add_domain_list",
        help="Comma-separated list of domains to add",
    )
    parser_domains.add_argument(
        "--del-domain-list",
        dest="del_domain_list",
        help="Comma-separated list of domains to remove",
    )
    parser_domains.add_argument(
        "--ssl-cert",
        dest="ssl_cert",
        help="Path to new SSL certificate file (optional)",
    )
    parser_domains.add_argument(
        "--ssl-key", dest="ssl_key", help="Path to new SSL private key file (optional)"
    )
    parser_domains.add_argument(
        "--domain",
        dest="domain",
        help="Domain to auto-locate under ~/Certificate/ for a certificate rotation (optional)",
    )
    parser_domains.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory holding the delivered files (any name; the key is matched to the certificate by content)",
    )
    parser_domains.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_domains.add_argument("--memo", help="Memo for the update")
    parser_domains.add_argument(
        "--skip-verify",
        dest="skip_verify",
        action="store_true",
        help="Skip verification step",
    )
    parser_domains.add_argument(
        "--no-auto-deploy",
        dest="no_auto_deploy",
        action="store_true",
        help="Skip automatic final deployment",
    )

    def _run_domains(args):
        ssl_cert, ssl_key = _resolve_cert_key_args(args, required=False)
        return workflow_domain_update(
            ssl_file_name=args.ssl_file_name,
            add_domain_list=args.add_domain_list,
            del_domain_list=args.del_domain_list,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            memo=args.memo,
            auth=get_auth_params(args.id, args.api_key),
            skip_verify=args.skip_verify,
            auto_deploy=not args.no_auto_deploy,
        )

    parser_domains.set_defaults(func=_run_domains)

    # --- validate command ---
    parser_validate = subparsers.add_parser(
        "validate", help="Validate SSL certificate files (local verification)"
    )
    parser_validate.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory containing certificate files (auto-detected filenames)",
    )
    parser_validate.add_argument(
        "--domain",
        dest="domain",
        help="Domain to auto-locate under ~/Certificate/, and to verify against the certificate",
    )
    parser_validate.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_validate.set_defaults(
        func=lambda args: workflow_validate(
            cert_dir=_resolve_validate_cert_dir(args),
            domain=args.domain,
            key_password=args.ssl_key_password
            or os.environ.get("ONS_SSL_KEY_PASSWORD"),
        )
    )

    # --- compare command ---
    parser_compare = subparsers.add_parser(
        "compare",
        help="Compare local certificate with ONS CDN deployed certificate",
        parents=[auth_parser],
    )
    parser_compare.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory containing certificate files (auto-detected filenames)",
    )
    parser_compare.add_argument(
        "--ssl-file-name",
        dest="ssl_file_name",
        required=True,
        help="Certificate file name on ONS CDN (without extension)",
    )
    parser_compare.add_argument(
        "--domain",
        dest="domain",
        help="Expected domain name to verify against certificate",
    )
    parser_compare.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_compare.set_defaults(
        func=lambda args: workflow_compare(
            cert_dir=_resolve_validate_cert_dir(args),
            ssl_file_name=args.ssl_file_name,
            domain=args.domain,
            auth=get_auth_params(args.id, args.api_key),
            key_password=args.ssl_key_password
            or os.environ.get("ONS_SSL_KEY_PASSWORD"),
        )
    )

    # --- verify-live command ---
    parser_live = subparsers.add_parser(
        "verify-live",
        help="Check every edge IP of host(s) serves the given certificate",
    )
    parser_live.add_argument(
        "--host", required=True, help="Comma-separated hostnames to check"
    )
    parser_live.add_argument(
        "--ssl-cert", dest="ssl_cert", help="Certificate file the edge should serve"
    )
    parser_live.add_argument(
        "--cert-dir",
        dest="cert_dir",
        help="Directory containing certificate files (auto-detected filenames)",
    )
    parser_live.add_argument(
        "--ssl-key-password",
        dest="ssl_key_password",
        help="Password to locally decrypt an encrypted private key (or set ONS_SSL_KEY_PASSWORD)",
    )
    parser_live.set_defaults(func=_run_verify_live)

    # --- lookup command ---
    parser_https = subparsers.add_parser(
        "https",
        help="Check and set domain HTTPS ON/OFF (changes only when it differs)",
        parents=[auth_parser],
    )
    parser_https.add_argument(
        "--domain-list", dest="domain_list", required=True,
        help="Comma-separated list of domains",
    )  # fmt: skip
    parser_https.add_argument(
        "--https", choices=["on", "off"], default="on", help="Target HTTPS state"
    )
    parser_https.add_argument(
        "--http2",
        choices=["on", "off"],
        default="off",
        help="HTTP/2 setting sent with the change (default: off)",
    )
    parser_https.set_defaults(
        func=lambda args: workflow_https(
            args.domain_list,
            args.https,
            args.http2,
            get_auth_params(args.id, args.api_key),
        )
    )

    parser_lookup = subparsers.add_parser(
        "lookup", help="Lookup SSL certificate information", parents=[auth_parser]
    )
    parser_lookup.add_argument(
        "--ssl-file-name",
        dest="ssl_file_name",
        required=True,
        help="Certificate file name (without extension)",
    )
    parser_lookup.add_argument(
        "--verify", action="store_true", help="Perform SSL certificate verification"
    )
    parser_lookup.set_defaults(
        func=lambda args: workflow_lookup(
            ssl_file_name=args.ssl_file_name,
            auth=get_auth_params(args.id, args.api_key),
            verify=args.verify,
        )
    )

    # --- list command ---
    parser_list = subparsers.add_parser(
        "list",
        help="List all SSL certificates registered on the ONS CDN platform",
        parents=[auth_parser],
    )
    parser_list.add_argument(
        "--domain",
        dest="domain",
        help="Filter results to certificates whose domain_list contains this substring",
    )
    parser_list.set_defaults(
        func=lambda args: workflow_list(
            domain=args.domain,
            auth=get_auth_params(args.id, args.api_key),
        )
    )

    return parser


# --- Main ---


def main() -> None:
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    if not hasattr(args, "func"):
        parser.print_help()
        sys.exit(1)

    result = args.func(args)

    print("\n" + "=" * 60)
    if result.get("success"):
        print_success("Workflow completed successfully")
        if result.get("ssl_file_name"):
            print(f"Certificate: {result['ssl_file_name']}")
        if result.get("staging_ip"):
            print(f"Staging IP: {result['staging_ip']}")
    else:
        print_error(f"Workflow failed at step {result.get('step', 'unknown')}")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
