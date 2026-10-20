"""
Prevention & Network Defense Export Engine
Generates actionable prevention rules from detected malicious domains, URLs, and IPs:
- DNS Sinkhole (Pi-hole / AdGuard Home / Unbound format)
- Operating System Hosts Blocklist (/etc/hosts & Windows)
- Network IDS Rules (Snort / Suricata)
- Linux Packet Filter Rules (iptables / UFW)
"""

from datetime import datetime, timezone
from urllib.parse import urlparse
import hashlib
import ipaddress
import json
import uuid


class PreventionExporter:
    def __init__(self):
        pass

    def extract_indicators(self, items):
        """Extract unique clean domains and IP addresses from list of URLs/domains/IPs"""
        domains = set()
        ips = set()

        for item in items:
            if not item:
                continue
            item = item.strip()
            # If item is URL, parse out host
            if '://' in item or '/' in item:
                if not item.startswith(('http://', 'https://')):
                    item = 'http://' + item
                host = urlparse(item).netloc.split(':')[0]
            else:
                host = item.split(':')[0].strip('/')

            if not host:
                continue

            # Check if host is an IP
            try:
                ip_obj = ipaddress.ip_address(host)
                if not ip_obj.is_private and not ip_obj.is_loopback:
                    ips.add(str(ip_obj))
            except ValueError:
                # Valid domain
                if '.' in host and not host.startswith('.'):
                    domains.add(host.lower())

        return sorted(list(domains)), sorted(list(ips))

    def generate_dns_sinkhole(self, items):
        """Generate Pi-hole / CoreDNS / Unbound sinkhole entries (0.0.0.0 domain)"""
        domains, _ = self.extract_indicators(items)
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        lines = [
            "# ===========================================================",
            f"# Ph-tect Automated DNS Sinkhole Blocklist",
            f"# Generated on: {now}",
            f"# Total Blocked Domains: {len(domains)}",
            "# Usage: Import into Pi-hole, AdGuard Home, or Unbound DNS",
            "# ===========================================================\n"
        ]
        for d in domains:
            lines.append(f"0.0.0.0 {d}")
        return "\n".join(lines)

    def generate_hosts_blocklist(self, items):
        """Generate OS /etc/hosts loopback entries (127.0.0.1 domain)"""
        domains, _ = self.extract_indicators(items)
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        lines = [
            "# ===========================================================",
            f"# Ph-tect Local System Hosts Blocklist (/etc/hosts)",
            f"# Generated on: {now}",
            f"# Total Blocked Domains: {len(domains)}",
            "# Usage: Append to /etc/hosts (Linux/macOS) or C:\\Windows\\System32\\drivers\\etc\\hosts",
            "# ===========================================================\n"
        ]
        for d in domains:
            lines.append(f"127.0.0.1 {d}")
            lines.append(f"::1 {d}")
        return "\n".join(lines)

    def generate_snort_suricata_rules(self, items, start_sid=9000001):
        """Generate Network Intrusion Detection System (Snort/Suricata) rules"""
        domains, ips = self.extract_indicators(items)
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        lines = [
            "# ===========================================================",
            f"# Ph-tect NIDS Rules (Snort / Suricata)",
            f"# Generated on: {now}",
            "# ===========================================================\n"
        ]
        sid = start_sid
        for d in domains:
            lines.append(
                f'alert http any any -> any any (msg:"Ph-tect Phishing Domain Detected: {d}"; '
                f'content:"{d}"; http_header; classtype:trojan-activity; sid:{sid}; rev:1;)'
            )
            sid += 1
            lines.append(
                f'alert tls any any -> any any (msg:"Ph-tect Phishing SNI Detected: {d}"; '
                f'tls_sni; content:"{d}"; classtype:trojan-activity; sid:{sid}; rev:1;)'
            )
            sid += 1

        for ip in ips:
            lines.append(
                f'alert ip any any -> {ip} any (msg:"Ph-tect C2/Phishing Malicious IP: {ip}"; '
                f'classtype:bad-unknown; sid:{sid}; rev:1;)'
            )
            sid += 1

        return "\n".join(lines)

    def generate_firewall_rules(self, items):
        """Generate Linux iptables / UFW firewall drop rules.

        iptables rules are emitted only for IP-literal indicators. Domain
        indicators are listed as comments on purpose: converting them to IPs
        here would require trusting live DNS at export time (the DNS
        sinkhole/hosts exports are the right place to block domains).
        """
        domains, ips = self.extract_indicators(items)
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        lines = [
            "#!/bin/bash",
            f"# Ph-tect Automated Firewall Drop Script",
            f"# Generated on: {now}",
            f"# Total Blocked IP Endpoints: {len(ips)}",
            f"# Domain indicators (block via the DNS sinkhole/hosts export): {len(domains)}",
        ] + [f"#   domain: {d}" for d in domains] + [
            "set -e\n"
        ]
        for ip in ips:
            lines.append(f"iptables -A OUTPUT -p tcp -d {ip} -j DROP")
            lines.append(f"iptables -A INPUT -s {ip} -j DROP")
        return "\n".join(lines)

    def generate_browser_blocklist(self, items):
        """
        Chrome declarativeNetRequest dynamic rules (JSON).
        The Ph-tect extension imports these to hard-block navigation
        to confirmed phishing domains at click-time.
        """
        domains, ips = self.extract_indicators(items)
        rules = []
        for idx, host in enumerate(domains + ips, start=1):
            rule_id = 10_000 + (int(hashlib.sha256(host.encode()).hexdigest()[:6], 16) % 800_000) + idx
            rules.append({
                "id": rule_id,
                "priority": 1,
                "action": {"type": "block"},
                "condition": {
                    "urlFilter": f"||{host}^",
                    "resourceTypes": ["main_frame"],
                },
                "_phtect_indicator": host,
            })
        return json.dumps({
            "generated_by": "Ph-tect",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "indicators": domains + ips,
            "rules": rules,
        }, indent=2)

    def generate_stix_bundle(self, items, confidence=85):
        """STIX 2.1 bundle of indicator objects for threat-intel sharing."""
        domains, ips = self.extract_indicators(items)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects = [{
            "type": "identity",
            "spec_version": "2.1",
            "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'ph-tect')}",
            "created": now, "modified": now,
            "name": "Ph-tect", "identity_class": "system",
        }]
        identity_ref = objects[0]["id"]
        for host in domains:
            objects.append({
                "type": "indicator", "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'ph-tect:' + host)}",
                "created": now, "modified": now,
                "created_by_ref": identity_ref,
                "name": f"Phishing domain: {host}",
                "pattern": f"[domain-name:value = '{host}']",
                "pattern_type": "stix", "valid_from": now,
                "indicator_types": ["malicious-activity"], "confidence": confidence,
                "labels": ["phishing"],
            })
        for ip in ips:
            kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
            objects.append({
                "type": "indicator", "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'ph-tect:' + ip)}",
                "created": now, "modified": now,
                "created_by_ref": identity_ref,
                "name": f"Phishing infrastructure IP: {ip}",
                "pattern": f"[{kind}:value = '{ip}']",
                "pattern_type": "stix", "valid_from": now,
                "indicator_types": ["malicious-activity"], "confidence": confidence,
                "labels": ["phishing"],
            })
        return json.dumps({
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": objects,
        }, indent=2)
