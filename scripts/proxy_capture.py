#!/usr/bin/env python3
"""Recording HTTP proxy: adaptor -> proxy -> ForgeSoT. Records actual wire
bytes' method/path/status/sizes (headers/bodies NOT stored, tokens never
logged). Used because this VM drops CAP_NET_RAW (AF_PACKET/t tcpdump denied);
this is application-layer wire evidence, NOT a packet capture."""
import json, signal, socket, sys, threading
from collections import Counter

listen_port, target_port = int(sys.argv[1]), int(sys.argv[2])
summary_path = sys.argv[3]
http, statuses = Counter(), Counter()
lock = threading.Lock(); stop = False

def handle(client):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(65536)
            if not chunk: return
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        method, path = (lines[0].split(" ") + ["", ""])[:2]
        length = 0
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1])
        while len(rest) < length:
            chunk = client.recv(65536)
            if not chunk: break
            rest += chunk
        with socket.create_connection(("127.0.0.1", target_port)) as upstream:
            upstream.sendall(head + b"\r\n\r\n" + rest)
            resp = b""
            while True:
                chunk = upstream.recv(65536)
                if not chunk: break
                resp += chunk
        status = resp.split(b" ", 2)[1].decode() if resp.startswith(b"HTTP/") else "?"
        with lock:
            http[f"{method} {path.split('?')[0]}"] += 1
            statuses[status] += 1
        client.sendall(resp)
    except Exception:
        pass
    finally:
        client.close()

srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64); srv.settimeout(0.5)
def on_sigterm(*_):
    global stop; stop = True
signal.signal(signal.SIGTERM, on_sigterm); signal.signal(signal.SIGINT, on_sigterm)
while not stop:
    try:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
    except socket.timeout:
        pass
summary = {"method": "recording-http-proxy (NOT packet capture: CAP_NET_RAW dropped in VM)",
           "listen_port": listen_port, "target_port": target_port,
           "requests": sum(http.values()),
           "http_requests": dict(sorted(http.items())),
           "http_statuses": dict(sorted(statuses.items())),
           "note": "method/path/status only; no headers/bodies/tokens stored"}
with open(summary_path, "w") as f:
    json.dump(summary, f, indent=1)
print(json.dumps(summary))
