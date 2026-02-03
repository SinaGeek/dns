#!/usr/bin/env python3
"""
=========================================
DNS Poisoning / Filtering Detection
Async, IPv4 + IPv6
Quiet output + progress bar
=========================================
"""

import asyncio
import sys
import ipaddress
from pathlib import Path
from typing import List, Set, Tuple

import dns.asyncresolver
import dns.exception
import dns.resolver
from tqdm import tqdm

# =========================================
# CONFIGURATION
# =========================================

DNS_FILE = "nameservers-all.txt"
OUTPUT_FILE = "clean_dns.txt"

TIMEOUT = 10
MAX_CONCURRENT = 50

DOMAINS = [
    "youtube.com",
    "pornhub.com",
    "telegram.org",
    "x.com",
    "cloudflare.com",
    "mail.google.com",
    "google.com",
    "whatsapp.com",
]

RECORD_TYPES = ("A", "AAAA")

# =========================================
# POISON DETECTION
# =========================================


def is_poison_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return (
            addr.is_private or
            addr.is_loopback or
            addr.is_link_local or
            addr.is_reserved or
            addr.is_unspecified
        )
    except ValueError:
        return True


# =========================================
# DNS RESOLUTION
# =========================================

async def resolve_domain(
    resolver: dns.asyncresolver.Resolver,
    domain: str
) -> bool:
    resolved_any = False

    for rtype in RECORD_TYPES:
        try:
            answers = await resolver.resolve(
                domain,
                rtype,
                lifetime=TIMEOUT
            )

            resolved_any = True

            for rdata in answers:
                if is_poison_ip(rdata.address):
                    return False

        except dns.resolver.NoAnswer:
            continue
        except (dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.exception.Timeout):
            return False
        except Exception:
            return False

    return resolved_any


async def test_dns_server(dns_server: str, domains: List[str]) -> bool:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [dns_server]
    resolver.timeout = TIMEOUT
    resolver.lifetime = TIMEOUT

    for domain in domains:
        ok = await resolve_domain(resolver, domain)
        if not ok:
            return False

    return True


# =========================================
# MAIN
# =========================================

async def main() -> None:

    dns_path = Path(DNS_FILE)
    if not dns_path.exists():
        print(f"DNS file not found: {DNS_FILE}")
        sys.exit(1)

    dns_servers = [
        line.strip()
        for line in dns_path.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]

    clean_dns: Set[str] = set()
    semaphore = asyncio.Semaphore(MAX_CONCURRENT)

    async def bounded_test(dns: str):
        async with semaphore:
            return dns, await test_dns_server(dns, DOMAINS)

    tasks = [bounded_test(dns) for dns in dns_servers]

    print("\nDNS Poisoning Detection Started\n")

    with tqdm(total=len(tasks), desc="Testing DNS", unit="dns") as bar:
        for coro in asyncio.as_completed(tasks):
            dns, is_clean = await coro
            if is_clean:
                clean_dns.add(dns)
            bar.update(1)

    # =========================================
    # OUTPUT
    # =========================================

    print("\n=== CLEAN DNS SERVERS (SAFE) ===\n")

    for dns in sorted(clean_dns):
        print(dns)

    Path(OUTPUT_FILE).write_text(
        "\n".join(sorted(clean_dns)),
        encoding="ascii"
    )

    print(
        f"\nSaved {len(clean_dns)} clean DNS servers to {OUTPUT_FILE}"
    )
    print(
        f"Total tested: {len(dns_servers)} | "
        f"Clean: {len(clean_dns)} | "
        f"Failed: {len(dns_servers) - len(clean_dns)}"
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user")
