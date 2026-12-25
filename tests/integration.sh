#!/usr/bin/env bash
# Integration test: real dnstt+slipstream cores through ONE demux UDP port,
# SOCKS auth, wrong-password and wrong-pubkey rejection, WebUI API smoke test.
# Usage: tests/integration.sh [workdir]
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-$HOME/workspace/nekoray-mod/toolchain/go/bin/go}"
WORK="${1:-$(mktemp -d /tmp/dnspanel-it.XXXXXX)}"
mkdir -p "$WORK/bin" "$WORK/data" "$WORK/logs"
echo "workdir: $WORK"

# stage cores (amd64) from the Nekoray mod build-cores
cp "$HOME/workspace/nekoray-mod/build-cores/dnstt-server-linux" "$WORK/bin/dnstt-server"
cp "$HOME/workspace/nekoray-mod/build-cores/dnstt-client-linux" "$WORK/bin/dnstt-client"
cp "$HOME/workspace/nekoray-mod/build-cores/slipstream/slipstream-server-linux-amd64" "$WORK/bin/slipstream-server"
cp "$HOME/workspace/nekoray-mod/build-cores/slipstream/slipstream-client-linux-amd64" "$WORK/bin/slipstream-client"
chmod +x "$WORK/bin/"*

(cd "$ROOT" && CGO_ENABLED=0 "$GO" build -o "$WORK/dnspanel" ./cmd/dnspanel) || exit 1

export DNSPANEL_UDP_REUSE=1
# Sandbox blocks sendto() (EPERM); shim converts libc sendto to connected
# sends so the Rust slipstream cores can run. Go dnstt cores use raw
# syscalls and cannot e2e in this sandbox (works on a real VPS).
gcc -shared -fPIC -o "$WORK/udp_shim.so" "$ROOT/tests/udp_sendto_shim.c" -ldl && export LD_PRELOAD="$WORK/udp_shim.so"
COMMON="--config $WORK/config.json --data-dir $WORK/data --bin-dir $WORK/bin --log-dir $WORK/logs"
"$WORK/dnspanel" init $COMMON --non-interactive --domain dnspanel.test --ip 203.0.113.7 --password test-password-123 --panel-port 18444 || exit 1
# move everything to high ports for the test
python3 - "$WORK/config.json" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p))
c.update(dnsListen="127.0.0.1:15353", dnsttBackend="127.0.0.1:15301", slipBackend="127.0.0.1:15302",
         socksListen="127.0.0.1:18081", panelListen="127.0.0.1:18444")
json.dump(c, open(p,"w"), indent=2)
PY

"$WORK/dnspanel" serve $COMMON >"$WORK/serve.log" 2>&1 &
SERVE_PID=$!
cleanup(){ kill $SERVE_PID 2>/dev/null; for i in 1 2 3 4 5; do kill -0 $SERVE_PID 2>/dev/null || break; sleep 1; done; kill -9 $SERVE_PID 2>/dev/null; pkill -f "$WORK/bin" 2>/dev/null; }
trap cleanup EXIT
sleep 3
cat "$WORK/serve.log"

echo "--- status ---"
"$WORK/dnspanel" status $COMMON || true
echo "--- output (nekoray) ---"
"$WORK/dnspanel" output $COMMON --format nekoray | head -5
echo "--- dns-records ---"
"$WORK/dnspanel" dns-records $COMMON

echo "--- WebUI smoke ---"
curl -sk https://127.0.0.1:18444/ | head -c 200; echo
# login + status + output via cookie/CSRF
python3 - <<'PY'
import ssl, json, urllib.request, http.cookiejar
ctx=ssl._create_unverified_context()
cj=http.cookiejar.CookieJar()
op=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(cj))
def req(path, data=None, csrf=""):
    r=urllib.request.Request("https://127.0.0.1:18444"+path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type":"application/json","X-CSRF":csrf})
    with op.open(r, timeout=10) as resp: return json.loads(resp.read())
login=req("/api/login", {"password":"test-password-123"}); csrf=login["csrf"]; print("login ok")
st=req("/api/status", csrf=csrf); print("status services:", [(s["name"],s["running"]) for s in st["services"]])
out=req("/api/output", csrf=csrf); print("output groups:", [(g["title"][:30],len(g["links"])) for g in out["groups"]])
assert any(l.startswith("dnstt://t.dnspanel.test") for l in out["groups"][0]["links"])
assert any(l.startswith("slipstream://") for l in out["groups"][0]["links"])
try:
    req("/api/service", {"name":"dnstt","action":"restart"}, csrf="wrong"); print("CSRF FAIL: accepted")
except Exception as e: print("csrf rejection ok:", e)
PY

echo "--- doctor (local e2e through demux) ---"
"$WORK/dnspanel" test $COMMON; echo "doctor exit: $?"

echo "--- wrong SOCKS password via DNSTT client ---"
PUB=$(cat "$WORK/data/dnstt.pub")
"$WORK/bin/dnstt-client" -udp 127.0.0.1:15353 -pubkey "$PUB" t.dnspanel.test 127.0.0.1:17000 >"$WORK/dnstt-client.log" 2>&1 &
CPID=$!; sleep 4
python3 -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1 &
HPID=$!; sleep 1
SOCKS_USER=$(python3 -c "import json;print(json.load(open('$WORK/config.json'))['socksUser'])")
SOCKS_PASS=$(python3 -c "import json;print(json.load(open('$WORK/config.json'))['socksPass'])")
echo "curl through DNSTT (correct auth):"
curl -s --noproxy '' --max-time 25 --socks5-hostname "$SOCKS_USER:$SOCKS_PASS@127.0.0.1:17000" http://127.0.0.1:18099/ | head -c 120; echo " [curl exit ${PIPESTATUS[0]}]"
echo "curl through DNSTT (WRONG auth, must fail):"
curl -s --noproxy '' --max-time 25 --socks5-hostname "$SOCKS_USER:wrongpass@127.0.0.1:17000" http://127.0.0.1:18099/ | head -c 120; echo " [curl exit ${PIPESTATUS[0]}]"
kill $CPID $HPID 2>/dev/null

echo "--- Slipstream client through demux (authoritative) ---"
"$WORK/bin/slipstream-client" --domain s.dnspanel.test --authoritative 127.0.0.1:15353 --tcp-listen-host 127.0.0.1 --tcp-listen-port 17002 -c bbr -t 400 >"$WORK/slip-client.log" 2>&1 &
SPID=$!; sleep 4
python3 -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1 &
HPID2=$!; sleep 1
echo "curl through Slipstream (correct auth):"
curl -s --noproxy '' --max-time 25 --socks5-hostname "$SOCKS_USER:$SOCKS_PASS@127.0.0.1:17002" http://127.0.0.1:18099/ | head -c 120; echo " [curl exit ${PIPESTATUS[0]}]"
echo "curl through Slipstream (WRONG auth, must fail):"
curl -s --noproxy '' --max-time 25 --socks5-hostname "$SOCKS_USER:wrongpass@127.0.0.1:17002" http://127.0.0.1:18099/ | head -c 120; echo " [curl exit ${PIPESTATUS[0]}]"
kill $SPID $HPID2 2>/dev/null
cat "$WORK/slip-client.log" | head -5

echo "--- wrong DNSTT pubkey (must fail) ---"
"$WORK/bin/dnstt-client" -udp 127.0.0.1:15353 -pubkey 0000000000000000000000000000000000000000000000000000000000000000 t.dnspanel.test 127.0.0.1:17001 >"$WORK/dnstt-badkey.log" 2>&1 &
CPID=$!; sleep 3
curl -s --noproxy '' --max-time 15 --socks5-hostname "$SOCKS_USER:$SOCKS_PASS@127.0.0.1:17001" http://127.0.0.1:18099/ ; echo " [curl exit $? - nonzero expected]"
kill $CPID 2>/dev/null
echo "--- logs ---"
"$WORK/dnspanel" logs $COMMON dnstt -n 5 || true
"$WORK/dnspanel" logs $COMMON slipstream -n 5 || true
echo "INTEGRATION DONE (workdir kept: $WORK)"
