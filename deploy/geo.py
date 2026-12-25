#!/usr/bin/env python3
"""Turn a country list into geo.tsv for the gateway: first address, last address, code.

usage: geo.py SOURCE.json OUTPUT.tsv

SOURCE is GeoLite2 country data as [{"brief": "VN", "ips": ["1.52.0.0/14", ...]}, ...],
which aaPanel keeps in /www/server/panel/data/firewall/GeoLite2-Country.json. The data
belongs to MaxMind and is not part of this repository.
"""

import json, os, re, sys
from ipaddress import ip_address, ip_network


def main(source, output):
    spans = []
    for place in json.load(open(source)):
        code = str(place.get("brief", "")).upper()
        if not re.fullmatch("[A-Z]{2}", code):
            continue
        for text in place["ips"]:
            try:
                net = ip_network(text, strict=False)
            except ValueError:
                continue
            first = int(net.network_address)
            spans.append((net.version, first, first + net.num_addresses - 1, code))
    spans.sort()
    merged = []
    for version, first, last, code in spans:
        old = merged[-1] if merged else None
        if old and old[0] == version and old[3] == code and first <= old[2] + 1:
            old[2] = max(old[2], last)
        else:
            merged.append([version, first, last, code])
    temporary = output + ".tmp"
    with open(temporary, "w") as f:
        for version, first, last, code in merged:
            # ip_address(5) would be read as IPv4, so the version decides the length.
            size = 4 if version == 4 else 16
            ends = [ip_address(n.to_bytes(size, "big")) for n in (first, last)]
            f.write(f"{ends[0]}\t{ends[1]}\t{code}\n")
    os.replace(temporary, output)
    print(len(merged), "ranges")


if __name__ == "__main__":
    main(*sys.argv[1:])
