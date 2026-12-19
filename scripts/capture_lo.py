#!/usr/bin/env python3
"""Loopback packet capture without tcpdump: AF_PACKET raw socket (root).
Writes a pcap + redacted summary (HTTP method/path/status only, never
headers or bodies, so no token values in the summary). The pcap itself
contains lab HTTP incl. ephemeral lab token headers: do not share it."""
import json, signal, socket, struct, sys, time
from collections import Counter

port = int(sys.argv[1]); pcap_path = sys.argv[2]; summary_path = sys.argv[3]
ETH_P_ALL = 0x0003
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
sock.bind(("lo", ETH_P_ALL))
sock.settimeout(0.5)
stop = False
def on_sigterm(*_):
    global stop; stop = True
signal.signal(signal.SIGTERM, on_sigterm); signal.signal(signal.SIGINT, on_sigterm)

packets = 0; http = Counter(); statuses = Counter(); tcp_segments = 0
with open(pcap_path, "wb") as pcap:
    pcap.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    while not stop:
        try:
            frame = sock.recv(262144)
        except socket.timeout:
            continue
        if len(frame) < 14 or struct.unpack("!H", frame[12:14])[0] != 0x0800:
            continue
        ip = frame[14:]
        if len(ip) < 20 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        src = socket.inet_ntoa(ip[12:16]); dst = socket.inet_ntoa(ip[16:20])
        if src != "127.0.0.1" or dst != "127.0.0.1":
            continue
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack("!HH", tcp[:4])
        if port not in (sport, dport):
            continue
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        now = time.time(); sec = int(now); usec = int((now - sec) * 1_000_000)
        pcap.write(struct.pack("<IIII", sec, usec, len(frame), len(frame))); pcap.write(frame)
        packets += 1; tcp_segments += 1
        text = payload.decode("latin1", "ignore")
        first = text.split("\r\n", 1)[0] if text else ""
        parts = first.split(" ")
        if len(parts) >= 2 and parts[0] in ("GET","POST","PATCH","DELETE","PUT"):
            http[f"{parts[0]} {parts[1].split('?')[0]}"] += 1
        elif first.startswith("HTTP/"):
            statuses[parts[1] if len(parts) > 1 else "?"] += 1
summary = {"interface": "lo", "port": port, "packets": packets,
           "tcp_segments": tcp_segments, "http_requests": dict(sorted(http.items())),
           "http_statuses": dict(sorted(statuses.items())),
           "note": "summary redacted: method/path/status only; pcap contains lab HTTP, do not share"}
with open(summary_path, "w") as f:
    json.dump(summary, f, indent=1)
print(json.dumps(summary))
