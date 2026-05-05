#!/usr/bin/env python3
"""
DNS Lookup & Troubleshooting Tool
Author: Suhail Ahmed
GitHub: https://github.com/suhaill-codes
Description: Full DNS diagnostics — queries multiple record types,
             checks propagation across resolvers, detects misconfigurations.
"""

import socket
import json
import datetime
import time
import argparse
import platform

try:
    import dns.resolver
    import dns.reversename
    import dns.exception
    DNS_LIB = True
except ImportError:
    DNS_LIB = False
    print("[!] dnspython not installed. Run: pip install dnspython")


DNS_RESOLVERS = {
    "Google Primary":     "8.8.8.8",
    "Google Secondary":   "8.8.4.4",
    "Cloudflare Primary": "1.1.1.1",
    "Cloudflare Alt":     "1.0.0.1",
    "OpenDNS":            "208.67.222.222",
    "Quad9":              "9.9.9.9",
}

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def query_record(domain: str, record_type: str, nameserver: str = None) -> dict:
    result = {
        "domain": domain, "type": record_type,
        "nameserver": nameserver or "system",
        "records": [], "ttl": None, "error": None, "response_ms": None,
    }
    start = time.time()

    if DNS_LIB:
        try:
            resolver = dns.resolver.Resolver()
            if nameserver:
                resolver.nameservers = [nameserver]
            resolver.timeout  = 3
            resolver.lifetime = 5
            answers = resolver.resolve(domain, record_type)
            result["records"]     = [str(r) for r in answers]
            result["ttl"]         = answers.ttl
            result["response_ms"] = round((time.time() - start) * 1000, 1)
        except dns.resolver.NXDOMAIN:
            result["error"] = "NXDOMAIN - domain does not exist"
        except dns.resolver.NoAnswer:
            result["error"] = f"No {record_type} records found"
        except dns.exception.Timeout:
            result["error"] = "Query timed out"
        except Exception as e:
            result["error"] = str(e)
    else:
        if record_type == "A":
            try:
                ip = socket.gethostbyname(domain)
                result["records"]     = [ip]
                result["response_ms"] = round((time.time() - start) * 1000, 1)
            except Exception as e:
                result["error"] = str(e)
        else:
            result["error"] = "dnspython required for this record type"

    return result


def check_propagation(domain: str, record_type: str = "A") -> dict:
    print(f"\n[*] Checking {record_type} propagation for {domain}...")
    resolver_results = {}
    all_answers = []

    for name, ip in DNS_RESOLVERS.items():
        res = query_record(domain, record_type, ip)
        resolver_results[name] = res
        if res["records"]:
            all_answers.append(tuple(sorted(res["records"])))
            status = f"✅ {res['records']} ({res['response_ms']}ms)"
        else:
            status = f"❌ {res['error']}"
        print(f"   {name:<22} ({ip}):  {status}")

    consistent = len(set(all_answers)) <= 1
    return {"domain": domain, "record_type": record_type, "consistent": consistent, "resolvers": resolver_results}


def audit_domain(domain: str) -> dict:
    print(f"\n[*] Full DNS Audit: {domain}")
    print("-" * 50)

    audit = {"domain": domain, "records": {}, "issues": []}

    for rtype in RECORD_TYPES:
        result = query_record(domain, rtype)
        audit["records"][rtype] = result
        if result["records"]:
            print(f"   {rtype:<6}: {', '.join(result['records'][:3])}  (TTL: {result['ttl']}s)")
        else:
            print(f"   {rtype:<6}: {result['error'] or 'No records'}")

    if not audit["records"]["A"]["records"] and not audit["records"]["AAAA"]["records"]:
        audit["issues"].append("⚠️  No A or AAAA record — domain may not resolve")
    if not audit["records"]["MX"]["records"]:
        audit["issues"].append("ℹ️  No MX records — domain cannot receive email")
    if not audit["records"]["NS"]["records"]:
        audit["issues"].append("⚠️  No NS records found — DNS delegation issue")

    txt_records = audit["records"]["TXT"]["records"]
    has_spf  = any("v=spf1"  in r for r in txt_records)
    has_dkim = any("v=DKIM1" in r for r in txt_records)

    if not has_spf:
        audit["issues"].append("⚠️  No SPF record — emails may be marked as spam")
    if not has_dkim:
        audit["issues"].append("ℹ️  No DKIM found in TXT — email authentication incomplete")

    dmarc_result = query_record(f"_dmarc.{domain}", "TXT")
    has_dmarc = bool(dmarc_result["records"])
    if not has_dmarc:
        audit["issues"].append("⚠️  No DMARC record — email spoofing risk")

    audit["email_security"] = {"spf": has_spf, "dkim": has_dkim, "dmarc": has_dmarc}
    return audit


def reverse_lookup(ip: str) -> str:
    try:
        if DNS_LIB:
            rev_name = dns.reversename.from_address(ip)
            answers  = dns.resolver.resolve(rev_name, "PTR")
            return str(answers[0])
        else:
            return socket.gethostbyaddr(ip)[0]
    except Exception as e:
        return f"No PTR record: {e}"


def measure_latency(domain: str = "google.com") -> dict:
    print(f"\n[*] DNS Latency Test (resolving {domain})...")
    latency = {}
    for name, ip in DNS_RESOLVERS.items():
        result = query_record(domain, "A", ip)
        ms = result["response_ms"]
        latency[name] = ms
        bar = "█" * int((ms or 999) / 20) if ms else "TIMEOUT"
        print(f"   {name:<22}: {str(ms)+'ms':>8}  {bar[:20]}")
    return latency


def main():
    parser = argparse.ArgumentParser(description="DNS Tool — by Suhail Ahmed")
    parser.add_argument("domain",         help="Domain to analyze (e.g. example.com)")
    parser.add_argument("--propagation",  action="store_true", help="Check propagation")
    parser.add_argument("--latency",      action="store_true", help="Measure DNS latency")
    parser.add_argument("--reverse",      metavar="IP",        help="Reverse DNS lookup")
    parser.add_argument("--record",       metavar="TYPE",      help="Query specific record type")
    parser.add_argument("--save",         action="store_true", help="Save JSON report")
    args = parser.parse_args()

    print("=" * 55)
    print("       DNS LOOKUP & TROUBLESHOOTING TOOL v1.0")
    print("       by Suhail Ahmed — github.com/suhaill-codes")
    print("=" * 55)

    report = {"domain": args.domain, "generated_at": datetime.datetime.now().isoformat()}

    audit = audit_domain(args.domain)
    report["audit"] = audit

    if audit["issues"]:
        print(f"\n⚠️  ISSUES FOUND ({len(audit['issues'])}):")
        for issue in audit["issues"]:
            print(f"   {issue}")
    else:
        print("\n✅ No DNS issues detected.")

    es = audit["email_security"]
    print(f"\n📧 EMAIL SECURITY:  SPF: {'✅' if es['spf'] else '❌'}  DKIM: {'✅' if es['dkim'] else '❌'}  DMARC: {'✅' if es['dmarc'] else '❌'}")

    if args.propagation:
        prop = check_propagation(args.domain)
        report["propagation"] = prop
        status = "✅ CONSISTENT" if prop["consistent"] else "❌ INCONSISTENT"
        print(f"\n[*] Propagation: {status}")

    if args.latency:
        latency = measure_latency(args.domain)
        report["latency"] = latency
        fastest = min(latency, key=lambda k: latency[k] or 9999)
        print(f"\n[*] Fastest resolver: {fastest} ({latency[fastest]}ms)")

    if args.reverse:
        ptr = reverse_lookup(args.reverse)
        print(f"\n[*] Reverse DNS for {args.reverse}: {ptr}")

    if args.record:
        result = query_record(args.domain, args.record.upper())
        print(f"\n[*] {args.record.upper()} records: {result['records'] or result['error']}")

    if args.save:
        ts       = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"dns_report_{ts}.json"
        with open(filename, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[✓] Report saved: {filename}")

    print()


if __name__ == "__main__":
    main()
