"""Smoke-Test signal-rpc-filter (Rust): Mock-signal-cli per HTTP, 15 Pruefungen.

Aufruf:  python3 tests/smoke_rpc_filter.py [PFAD_ZUM_BINARY]
  Default-Binary: target/release/signal-rpc-filter
Exit 0 = ok.
"""
import http.server, json, socket, subprocess, sys, tempfile, threading, time, os

UP, LISTEN = 18086, 18085
FILTER = sys.argv[1] if len(sys.argv) > 1 else "target/release/signal-rpc-filter"
ACCOUNT, RCPT = "+491700000001", "+491700000002"
sends = []

class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(n) or b"{}")
        if req.get("method") == "send":
            sends.append(req["params"])
        body = json.dumps({"jsonrpc":"2.0","id":req.get("id"),"result":{"timestamp":1}}).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(body))); self.end_headers()
        self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", UP), Mock)
threading.Thread(target=srv.serve_forever, daemon=True).start()

cfg = {"listen": f"127.0.0.1:{LISTEN}", "upstream": f"127.0.0.1:{UP}", "account": ACCOUNT,
       "mode": "enforce", "allowed_recipients": [RCPT], "allowed_groups": [],
       "notify_socket": "/nonexistent.sock", "alarm_on_policy_deny": False}
d = tempfile.mkdtemp()
p = os.path.join(d, "filter.json")
open(p,"w").write(json.dumps(cfg))
# Test-Skript: FILTER aus fester Positivliste (Default/CLI des Testers), kein Shell-Aufruf.
proc = subprocess.Popen([FILTER], env=dict(os.environ, SIGNAL_RPC_FILTER_CONFIG=p),  # nosemgrep # nosec B603
                        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)  # nosemgrep
time.sleep(0.7)

def rpc(obj, raw_body=None, ctype="application/json", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", LISTEN, timeout=10)
    body = raw_body if raw_body is not None else json.dumps(obj).encode()
    h = {"Content-Type": ctype}
    if headers: h.update(headers)
    c.request("POST", "/api/v1/rpc", body, h)
    r = c.getresponse(); data = r.read(); c.close()
    return r.status, data

ok = True
def check(name, cond, detail=""):
    global ok
    print(("OK   " if cond else "FEHL ") + name, detail if not cond else "")
    ok = ok and cond

st, _ = rpc({"jsonrpc":"2.0","id":1,"method":"send","params":{"recipient":[RCPT],"message":"hallo"}})
check("send an freigegebenen Empfaenger durchgelassen (200)", st == 200)
time.sleep(0.3)
check("send erreichte Mock-signal-cli", any(s.get("message")=="hallo" for s in sends))

st, data = rpc({"jsonrpc":"2.0","id":2,"method":"send","params":{"recipient":["+499000000000"],"message":"x"}})
check("fremder Empfaenger abgelehnt (-32001)", b"-32001" in data and st == 200, str(data[:120]))

st, data = rpc({"jsonrpc":"2.0","id":3,"method":"setPin","params":{"pin":"123456"}})
check("hard_deny setPin abgelehnt", b"-32001" in data)

st, data = rpc({"jsonrpc":"2.0","id":4,"method":"register"})
check("hard_deny register abgelehnt", b"-32001" in data)

st, data = rpc([{"jsonrpc":"2.0","id":5,"method":"version"}])
check("Batch abgelehnt", b"-32001" in data)

st, data = rpc({"jsonrpc":"2.0","id":6,"method":"send","params":{"recipient":[RCPT],"attachment":"/etc/passwd","message":"x"}})
check("Anhang als Pfad abgelehnt", b"-32001" in data)

st, data = rpc({"jsonrpc":"2.0","id":7,"method":"send","params":{"recipient":[RCPT],"attachment":"data:text/plain;base64,aGVsbG8=","message":"ok"}})
check("Anhang als data:-URI durchgelassen", st == 200 and b"result" in data, str(data[:120]))

st, data = rpc({"jsonrpc":"2.0","id":8,"method":"version","extra":1})
check("zusaetzliches Feld abgelehnt", b"-32001" in data)

raw = b'{"jsonrpc":"2.0","id":9,"method":"version","method":"send"}'
st, data = rpc(None, raw_body=raw)
check("doppelter Schluessel abgelehnt", b"-32001" in data)

st, data = rpc({"jsonrpc":"2.0","id":10,"method":"version"}, ctype="text/plain")
check("falscher Content-Type 415", st == 415)

# ohne Content-Length: roher Socket (http.client setzt immer einen CL)
import socket as _s
raw = _s.socket(); raw.settimeout(5); raw.connect(("127.0.0.1", LISTEN))
raw.sendall(b"POST /api/v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n{}")
resp = raw.recv(65536); raw.close()
check("ohne Content-Length -> 411", b"411" in resp.split(b"\r\n")[0], resp[:80])

c = http.client.HTTPConnection("127.0.0.1", LISTEN, timeout=10)
c.request("GET", "/api/v1/check"); r = c.getresponse(); c.close()
check("check durchgereicht (200)", r.status == 200)

c = http.client.HTTPConnection("127.0.0.1", LISTEN, timeout=10)
c.request("GET", "/api/v1/gibtsnicht"); r = c.getresponse(); c.close()
check("unbekannter Pfad 404", r.status == 404)

c = http.client.HTTPConnection("127.0.0.1", LISTEN, timeout=10)
c.request("POST", "/api/v1/events"); r = c.getresponse(); c.close()
check("falsche Methode 405", r.status == 405)

proc.terminate(); proc.wait(5)
sys.exit(0 if ok else 1)
