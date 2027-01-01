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
import re
import uuid

# A generated blocklist / IDS rule is an artifact a defender pastes into a
# production sensor. Anything that cannot be a literal hostname or IP is
# therefore REJECTED, not escaped: a `"` or `;` arriving from a scanned URL or
# an API caller must never reach a Suricata rule, an /etc/hosts line, a STIX
# pattern or a shell script.
_HOST_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_MAX_INDICATORS = 5000


class PreventionExporter:
    def __init__(self):
        pass

    def sanitize_indicators(self, items):
        """Split raw input into (domains, ips, rejected).

        Strictly validates every candidate: a hostname must match
        ``_HOST_RE`` after lowercasing, trailing-dot stripping and IDNA
        encoding; an IP must parse via ``ipaddress``. Everything else is
        returned in ``rejected`` so the API can tell the caller what was
        dropped instead of silently emitting a broken rule.
        """
        domains, ips, rejected = set(), set(), []
        for item in items or []:
            if not item:
                continue
            item = str(item).strip()
            if len(item) > 2048:
                rejected.append(item[:120])
                continue
            if '://' in item or '/' in item:
                candidate = item if '://' in item else 'http://' + item
                try:
                    host = urlparse(candidate).hostname or ''
                except ValueError:
                    rejected.append(item[:120])
                    continue
            else:
                host = item.split(':')[0].strip('/')

            host = (host or '').strip().strip('[]').rstrip('.').lower()
            if not host or len(host) > 253:
                rejected.append(item[:120])
                continue

            try:
                ip_obj = ipaddress.ip_address(host)
            except ValueError:
                ip_obj = None
            if ip_obj is not None:
                if ip_obj.is_global:
                    ips.add(str(ip_obj))
                else:
                    rejected.append(host[:120])
                continue

            try:
                host = host.encode('idna').decode('ascii')
            except (UnicodeError, UnicodeDecodeError):
                rejected.append(host[:120])
                continue
            if _HOST_RE.match(host):
                domains.add(host)
            else:
                rejected.append(host[:120])

            if len(domains) + len(ips) >= _MAX_INDICATORS:
                break
        return sorted(domains), sorted(ips), rejected

    def extract_indicators(self, items):
        """Unique, validated domains and IPs from URLs / hostnames / IPs."""
        domains, ips, _rejected = self.sanitize_indicators(items)
        return domains, ips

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

    def generate_sigma_rules(self, items):
        """Sigma 2 detection rules — the format blue teams actually deploy.

        Emits one multi-document YAML file: a DNS/proxy logsource rule
        (works in Splunk/Elastic/Sentinel via their Sigma backends) and a
        web-proxy rule matching the request host.
        """
        domains, ips, _rejected = self.sanitize_indicators(items)
        now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        docs = []
        if domains:
            listing = "\n".join(f"            - '{d}'" for d in domains)
            docs.append(
                "title: Ph-tect - DNS query to known phishing domain\n"
                "id: 5f3a9c1e-ph-tect-dns\n"
                "status: experimental\n"
                f"description: DNS resolution of {len(domains)} indicator(s) exported by Ph-tect.\n"
                "references:\n  - https://github.com/gagankishoreint-glitch/Ph-tect\n"
                "author: Ph-tect\n"
                f"date: {now[:10]}\n"
                "tags:\n  - attack.initial-access\n  - attack.t1566.002\n"
                "logsource:\n  product: dns\n"
                "detection:\n"
                "    selection:\n"
                "        query|endswith:\n"
                f"{listing}\n"
                "    condition: selection\n"
                "falsepositives:\n  - Legitimate look-alike domain registered by the "
                "protected brand\n"
                "level: high\n")
            docs.append(
                "title: Ph-tect - HTTP request to known phishing host\n"
                "id: 5f3a9c1e-ph-tect-web\n"
                "status: experimental\n"
                f"description: Web request to {len(domains)} indicator(s) exported by Ph-tect.\n"
                "author: Ph-tect\n"
                f"date: {now[:10]}\n"
                "tags:\n  - attack.initial-access\n  - attack.t1566.002\n"
                "logsource:\n  category: proxy\n"
                "detection:\n"
                "    selection:\n"
                "        c-uri|contains:\n"
                f"{listing.replace('            - ', '            - ')}\n"
                "    condition: selection\n"
                "falsepositives:\n  - Sinkholed/blocklisted domain still logged by a "
                "passive sensor\n"
                "level: high\n")
        if ips:
            ip_listing = "\n".join(f"            - '{ip}'" for ip in ips)
            docs.append(
                "title: Ph-tect - Connection to known phishing infrastructure\n"
                "id: 5f3a9c1e-ph-tect-ip\n"
                "status: experimental\n"
                f"description: Network connection to {len(ips)} indicator IP(s) exported by Ph-tect.\n"
                "author: Ph-tect\n"
                f"date: {now[:10]}\n"
                "tags:\n  - attack.command-and-control\n"
                "logsource:\n  category: firewall\n"
                "detection:\n"
                "    selection:\n"
                "        dst_ip:\n"
                f"{ip_listing}\n"
                "    condition: selection\n"
                "falsepositives:\n  - Shared hosting / CDN IP reused by legitimate sites\n"
                "level: medium\n")
        if not docs:
            docs.append(
                "# Ph-tect: no valid indicators were supplied, so no Sigma rule was "
                "generated.\n# Scan a URL (or POST {\"targets\": [...]}) first — an empty "
                "rule set is worse than none.\n")
        return "\n---\n".join(docs)

    def generate_yara_rules(self, items, rule_prefix="phtect_phish"):
        """YARA rules matching phishing indicators inside files/attachments.

        Useful for the same case the attachment analyzer covers: a QR-bearing
        PDF or an .eml containing the lure host. Strings are emitted as
        quoted ASCII + wide literals; indicator characters are validated by
        :meth:`sanitize_indicators` so they cannot break out of the string.
        """
        domains, _ips, _rejected = self.sanitize_indicators(items)
        now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        header = [
            "/*",
            " * Ph-tect generated YARA rules",
            f" * Generated: {now} UTC",
            f" * Indicators: {len(domains)}",
            " * Scan scope: e-mail bodies, PDF/Office attachments, decoded QR payloads.",
            " */",
        ]
        if not domains:
            return "\n".join(header + ["", "// no valid indicators supplied"])

        safe_prefix = re.sub(r'[^A-Za-z0-9_]', '_', rule_prefix)[:40] or 'phtect_phish'
        strings = []
        for idx, domain in enumerate(domains[:200]):
            strings.append(f'        $d{idx} = "{domain}" ascii nocase wide')
        body = [
            "",
            f"rule {safe_prefix}_indicator_set",
            "{",
            "    meta:",
            '        author = "Ph-tect"',
            '        description = "Attachment/document contains a Ph-tect indicator"',
            '        reference = "https://github.com/gagankishoreint-glitch/Ph-tect"',
            f'        generated = "{now}"',
            f"        indicator_count = {len(domains)}",
            "    strings:",
        ] + strings + [
            "    condition:",
            "        any of them",
            "}",
        ]
        return "\n".join(header + body)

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
