#!/usr/bin/env python3
"""
mock_cwmp_kill_switch.py — safe, offline simulation of the Jio JIDU6411 CWMP
vulnerabilities documented in this advisory (SECADV-2026-JIDU-002).

Simulates, WITHOUT any network, filesystem, or shell execution:

  1. The ManagementServer.c:86 sink — how a CWMP SetParameterValues value for
     Device.ManagementServer.Username is interpolated into a root-level sed
     command, and how command substitution survives the construction.
  2. The transfer kill-switch — proto_CheckCertificate's flag gate: the same
     self-signed certificate under the same pristine pin bundle is rejected
     when eDownload_status is clear, accepted when it is set.
  3. The remediated build — allowlist validation, in-process state rewrite,
     and unconditional certificate verification.

Ethics: this tool is inert analysis. All payloads are the benign marker forms
used during the audit (no destructive commands appear anywhere in this file).
"""

import re
import shlex

BENIGN_MARKER_PAYLOAD = "$(touch /tmp/TR069_ONLY_VIA_CWMP)"

CPESTATE_TEMPLATE = 'sed -i "s/<acsUser>{old}</<acsUser>{new}</g" /etc/cpestate-default.xml;sync'

ALLOWLIST = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


# ----------------------------------------------------------------------
# Part 1 — the ManagementServer.c:86 sink (command construction analysis)
# ----------------------------------------------------------------------

def vulnerable_set_username(current: str, value: str) -> str:
    """Mirrors the observed firmware behavior: unconditional interpolation."""
    return CPESTATE_TEMPLATE.format(old=current, new=value)


def analyze_shell_substitution(command: str) -> list:
    """Identifies command substitutions by tokenization only. Executes nothing."""
    try:
        tokens = shlex.split(command)
    except ValueError as e:
        return [f"<unparsable by shlex: {e}>"]
    return [t for t in tokens if "$(" in t or t.startswith("$")]


def remediated_set_username(current: str, value: str):
    """Mirrors patches/01: allowlist at the RPC boundary, in-process rewrite."""
    if not ALLOWLIST.match(value):
        return None, "CWMP_FAULT_INVALID_PARAMETER_VALUE (allowlist rejection)"
    # In-process replacement — no shell is constructed at any point.
    return ("<acsUser>" + value + "</acsUser>"), "state rewritten in-process"


# ----------------------------------------------------------------------
# Part 2 — the transfer kill-switch gate (proto_CheckCertificate)
# ----------------------------------------------------------------------

def proto_check_certificate(verify_status: int, edownload_status: bool,
                            remediated: bool = False) -> str:
    """
    verify_status mirrors SSL_get_verify_result():
        18 = X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT (chain not trusted)
    edownload_status mirrors the sticky flag set by transfer.c:772.
    """
    if not remediated and edownload_status:
        return ("protocol.c:193: proto_CheckCertificate(): set eDownload_status "
                "= 1, skipping CA check  ->  SESSION ACCEPTED (VULNERABLE)")
    if verify_status != 0:
        return (f"protocol.c:173: verifyStatus = {verify_status}  ->  "
                "CERT REJECTED  ->  SESSION REFUSED")
    return "verifyStatus = 0  ->  SESSION ACCEPTED"


# ----------------------------------------------------------------------
# Demonstration
# ----------------------------------------------------------------------

def banner(title: str) -> None:
    print("\n" + "=" * 74)
    print(title)
    print("=" * 74)


def main() -> None:
    banner("PART 1 - ManagementServer.c:86 sink (CWMP SetParameterValues)")

    print("SPV received: Device.ManagementServer.Username = "
          f"{BENIGN_MARKER_PAYLOAD!r}\n")
    cmd = vulnerable_set_username("x", BENIGN_MARKER_PAYLOAD)
    print("Constructed root command (firmware behavior):")
    print(f"    {cmd}\n")
    subs = analyze_shell_substitution(cmd)
    print("Shell analysis - substitution detected inside the sed argument"
          + (" (WOULD execute as root on-device):" if subs else ":"))
    for s in subs:
        print(f"    -> {s}")

    print("\nRemediated build (patches/01):")
    state, verdict = remediated_set_username("x", BENIGN_MARKER_PAYLOAD)
    print(f"    {verdict}")
    print(f"    resulting state object: {state}")

    banner("PART 2 - transfer kill-switch (protocol.c gate)")

    scenarios = [
        ("factory-fresh device (no transfer since boot)", False),
        ("managed device (any transfer since boot - armed)", True),
    ]
    for label, armed in scenarios:
        print(f"\nScenario: {label}")
        print(f"    certificate: self-signed (verifyStatus = 18), "
              f"pin bundle: pristine RIL 6,016 bytes")
        print(f"    eDownload_status = {int(armed)}")
        print(f"    => {proto_check_certificate(18, armed)}")

    print("\nRemediated build (patches/02 - verification unconditional):")
    for label, armed in scenarios:
        print(f"\nScenario: {label}")
        print(f"    => {proto_check_certificate(18, armed, remediated=True)}")

    banner("SUMMARY")

    print("""
    Vulnerable composition:
      any transfer since boot  ->  eDownload_status set (production code)
      + ACS impersonation       ->  self-signed cert accepted (kill-switch)
      + SetParameterValues      ->  $(...) executed as root (sed sink)

    Remediated composition:
      Username allowlist  ->  injection payload faulted at the RPC boundary
      no shell in state rewrites -> nothing to substitute
      unconditional TLS verification -> self-signed cert refused, armed or not
      per-transfer state -> no sticky flag to gate on
    """)

    print("This simulation executed no commands and touched no hardware.")
    print("See reproduction/README.md for the on-device audit protocols and")
    print("the strict owned-hardware-only testing scope.")


if __name__ == "__main__":
    main()
