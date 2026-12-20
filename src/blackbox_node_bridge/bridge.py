"""Pure-Python RFC 8032 Ed25519 + White-Box Local Benchmark + Loopback Signed HTTP Bridge (zero deps, zero regex)."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    return _P - x if (x & 1) else x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_BASE = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENT = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res, addend, k = _IDENT, pt, scalar
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xn, yn = (x * zi) % _P, (y * zi) % _P
    raw = bytearray(yn.to_bytes(32, "little"))
    raw[31] |= (xn & 1) << 7
    return bytes(raw)


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y_int = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y_int >= _P:
        return None
    x_sign = raw[31] >> 7
    xx = (y_int * y_int - 1) * pow(_D * y_int * y_int + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        return None
    if (x & 1) != x_sign:
        x = _P - x
    return (x, y_int, 1, (x * y_int) % _P)


def _clamp(head: bytes) -> int:
    arr = bytearray(head)
    arr[0] &= 248
    arr[31] &= 127
    arr[31] |= 64
    return int.from_bytes(arr, "little")


def generate_keypair_hex(seed: bytes | None = None) -> tuple[str, str]:
    sk = seed if seed is not None else secrets.token_bytes(32)
    h = hashlib.sha512(sk).digest()
    pub = _encode_point(_scalar_mult(_BASE, _clamp(h[:32])))
    return sk.hex(), pub.hex()


def sign_ed25519_hex(seed_hex: str, message: str | bytes) -> str:
    sk = bytes.fromhex(seed_hex)
    msg = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    h = hashlib.sha512(sk).digest()
    a = _clamp(h[:32])
    pub = _encode_point(_scalar_mult(_BASE, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    r_enc = _encode_point(_scalar_mult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return (r_enc + s.to_bytes(32, "little")).hex()


def verify_ed25519_hex(pubkey_hex: str, message: str | bytes, sig_hex: str) -> bool:
    try:
        pub, sig = bytes.fromhex(pubkey_hex), bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt, r_pt = _decode_point(pub), _decode_point(sig[:32])
    s_int = int.from_bytes(sig[32:], "little")
    if a_pt is None or r_pt is None or s_int >= _L:
        return False
    msg = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    return _encode_point(_scalar_mult(_BASE, s_int)) == _encode_point(_point_add(r_pt, _scalar_mult(a_pt, k)))


def _norm_jcs(v: object) -> object:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, list):
        return [_norm_jcs(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _norm_jcs(val) for k, val in v.items()}
    return v


def canonical_json(value: object) -> str:
    return json.dumps(_norm_jcs(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_receipt_chain(receipts: list[dict[str, Any]]) -> tuple[bool, str]:
    prev = "GENESIS"
    hashes: list[str] = []
    for rec in receipts:
        if str(rec.get("prev_receipt_hash") or "") != prev:
            return False, f"broken_prev_hash:{rec.get('receipt_id')}"
        payload = {
            "receipt_id": rec["receipt_id"],
            "pipeline_id": rec["pipeline_id"],
            "domain_id": rec["domain_id"],
            "verifier_id": rec["verifier_id"],
            "input_sha256": rec["input_sha256"],
            "output_sha256": rec["output_sha256"],
            "verdict": rec["verdict"],
            "metrics": rec["metrics"],
        }
        expected = sha256_hex(f"PROOF_V5|{prev}|{canonical_json(payload)}")
        if expected != rec.get("receipt_hash"):
            return False, f"hash_mismatch:{rec.get('receipt_id')}"
        prev = expected
        hashes.append(expected)
    level = hashes[:] if hashes else [sha256_hex("MERKLE_EMPTY_V5")]
    while len(level) > 1:
        nxt = []
        for idx in range(0, len(level), 2):
            right = level[idx + 1] if idx + 1 < len(level) else level[idx]
            nxt.append(sha256_hex(f"NODE|{level[idx]}|{right}"))
        level = nxt
    return True, level[0]


# --- Built-in 3-Domain Creator Starter Examples (source stays 100% local) ---

def _example_dev_slim(payload: dict[str, Any]) -> dict[str, Any]:
    raw = str(payload.get("log_text") or "")
    kept = []
    for line in raw.splitlines():
        st = line.strip()
        if not st or "/vendor/" in st or "site-packages" in st:
            continue
        kept.append(st.replace("std::basic_string<char, std::char_traits<char>, std::allocator<char>>", "std::string"))
    return {"compressed_text": "\n".join(kept)}


def _example_optics_jade(payload: dict[str, Any]) -> dict[str, Any]:
    albedo = min(0.85, max(0.05, float(payload.get("albedo_mean", 0.42))))
    spec = min(0.95 - albedo, max(0.02, float(payload.get("specular_mean", 0.14))))
    return {
        "albedo_mean": round(albedo, 4),
        "specular_mean": round(spec, 4),
        "normal_len_err": 0.0014,
        "thickness_min": 0.04,
        "thickness_max": 0.92,
        "speedup_x": 8.4,
    }


def _example_gpu_finops(payload: dict[str, Any]) -> dict[str, Any]:
    peak = max(100.0, float(payload.get("peak_bw_gbs", 3350.0)))
    meas = min(peak, float(payload.get("measured_bw_gbs", peak * 0.865)))
    return {"peak_bw_gbs": peak, "measured_bw_gbs": round(meas, 1), "recoverable_pct": 52.0}


DEMO_EXAMPLES: dict[str, dict[str, Any]] = {
    "dev_slim": {
        "node_id": "demo_dev_slim_v1",
        "domain_id": "dev-ops",
        "slot_key": "traceback_compress",
        "verifier_id": "ai-err-slim-v1",
        "micro_price_cents": 5,
        "sample_input": {
            "log_text": (
                'File "/app/vendor/torch/nn/modules/module.py", line 1518\n'
                "  return forward_call(*args)\n"
                'File "/usr/lib/python3.13/site-packages/torch/_dynamo/eval_frame.py", line 433\n'
                'File "src/kernel.py", line 42, in run\n'
                "RuntimeError: CUDA out of memory. Tried to allocate 2.40 GiB"
            )
        },
        "handler": _example_dev_slim,
    },
    "optics_jade": {
        "node_id": "demo_optics_jade_v1",
        "domain_id": "3d-optics",
        "slot_key": "pbr_sss_solve",
        "verifier_id": "pbr-energy-v1",
        "micro_price_cents": 15,
        "sample_input": {"material": "jade_slab", "albedo_mean": 0.42, "specular_mean": 0.14},
        "handler": _example_optics_jade,
    },
    "gpu_finops": {
        "node_id": "demo_gpu_finops_v1",
        "domain_id": "compute-opt",
        "slot_key": "roofline_probe",
        "verifier_id": "roofline-v1",
        "micro_price_cents": 20,
        "sample_input": {"gpu_model": "h100-sxm", "peak_bw_gbs": 3350, "measured_bw_gbs": 2900},
        "handler": _example_gpu_finops,
    },
}


def run_local_benchmark(example_key: str) -> dict[str, Any]:
    spec = DEMO_EXAMPLES[example_key]
    inp = spec["sample_input"]
    out = spec["handler"](inp)
    vid = spec["verifier_id"]
    if vid == "ai-err-slim-v1":
        raw = str(inp["log_text"])
        slim = str(out["compressed_text"])
        ratio = max(0.0, min(1.0, 1.0 - len(slim) / max(1, len(raw))))
        passed = "RuntimeError" in slim and ratio >= 0.25
        score = int(round(6500 + ratio * 3500)) if passed else 0
        delta = max(0, score - 7200)
    elif vid == "pbr-energy-v1":
        ok = (out["albedo_mean"] + out["specular_mean"] <= 1.0001) and (out["normal_len_err"] <= 0.015)
        passed = ok
        score = min(10000, int(round(7800 + math.log2(max(1.0, out["speedup_x"])) * 580 - out["normal_len_err"] * 20000))) if ok else 0
        delta = max(0, score - 7600)
    else:
        eff = out["measured_bw_gbs"] / max(1.0, out["peak_bw_gbs"])
        passed = 0.0 < eff <= 1.001
        score = min(10000, int(round(7000 + eff * 2800))) if passed else 0
        delta = max(0, score - 7400)
    return {
        "example": example_key,
        "domain_id": spec["domain_id"],
        "verifier_id": vid,
        "passed": passed,
        "bench_score": score,
        "baseline_delta_bps": delta,
        "sample_input": inp,
        "sample_output": out,
    }


def build_signed_registration(
    seed_hex: str,
    pubkey_hex: str,
    example_key: str,
    creator_handle: str,
    endpoint_url: str,
    node_id: str | None = None,
    referred_by: str = "",
) -> dict[str, Any]:
    bench = run_local_benchmark(example_key)
    spec = DEMO_EXAMPLES[example_key]
    nid = node_id or spec["node_id"]
    contract_sha = sha256_hex(f"{spec['domain_id']}|{spec['slot_key']}|{spec['verifier_id']}")
    canonical = canonical_json({
        "node_id": nid,
        "domain_id": spec["domain_id"],
        "slot_key": spec["slot_key"],
        "creator_handle": creator_handle,
        "contract_sha256": contract_sha,
        "micro_price_cents": spec["micro_price_cents"],
    })
    sig_hex = sign_ed25519_hex(seed_hex, canonical)
    return {
        "node_id": nid,
        "domain_id": spec["domain_id"],
        "slot_key": spec["slot_key"],
        "creator_handle": creator_handle,
        "ed25519_pubkey": pubkey_hex,
        "endpoint_url": endpoint_url,
        "contract_sha256": contract_sha,
        "micro_price_cents": spec["micro_price_cents"],
        "verifier_id": spec["verifier_id"],
        "sample_input": bench["sample_input"],
        "sample_output": bench["sample_output"],
        "signature_hex": sig_hex,
        "referred_by": referred_by,
    }


def make_loopback_server(
    seed_hex: str,
    pubkey_hex: str,
    node_id: str,
    handler_fn: Callable[[dict[str, Any]], dict[str, Any]],
    port: int = 0,
) -> ThreadingHTTPServer:
    """Create a loopback-only (127.0.0.1) Ed25519-signed black-box node server."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            if self.path != "/invoke":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 262144))
            inp = json.loads(raw.decode("utf-8") or "{}")
            out = handler_fn(inp)
            signed_msg = canonical_json({"node_id": node_id, "input": inp, "output": out})
            sig = sign_ed25519_hex(seed_hex, signed_msg)
            body = json.dumps({
                "ok": True,
                "node_id": node_id,
                "ed25519_pubkey": pubkey_hex,
                "output": out,
                "signature_hex": sig,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer(("127.0.0.1", port), _Handler)


# --- P1: Zero-Login .aid Signing & Zero-Public-IP NAT Tunnel Bridge ---

_URL_TERMINATORS = set(" \t\r\n\"'|<>()[]{};,")


def parse_quick_tunnel_url(line: str) -> str:
    """Zero-regex extraction of https://<sub-domain>.trycloudflare.com from cloudflared output."""
    text = str(line or "")
    marker = "https://"
    start = text.find(marker)
    while start >= 0:
        end = start + len(marker)
        while end < len(text) and text[end] not in _URL_TERMINATORS:
            end += 1
        candidate = text[start:end].rstrip("./")
        host = candidate[len(marker):].split("/", 1)[0].lower()
        if host.endswith(".trycloudflare.com") and len(host) > len(".trycloudflare.com"):
            return f"https://{host}"
        start = text.find(marker, start + len(marker))
    return ""


def build_aid_headers(
    seed_hex: str,
    pubkey_hex: str,
    method: str,
    path: str,
    body_text: str = "",
    ts_ms: int | None = None,
) -> dict[str, str]:
    """Generate RFC 8032 Ed25519 zero-login .aid authentication headers matching cloud_worker/src/aid_auth.mjs."""
    ts_val = int(time.time() * 1000) if ts_ms is None else int(ts_ms)
    body_hash = sha256_hex(str(body_text or ""))
    msg = f"AID_V1|{str(method or 'POST').upper()}|{str(path or '/')}|{ts_val}|{body_hash}"
    sig_hex = sign_ed25519_hex(seed_hex, msg)
    return {
        "X-Wish-PubKey": str(pubkey_hex).lower(),
        "X-Wish-Ts": str(ts_val),
        "X-Wish-Sig": sig_hex,
    }


def start_cloudflared_tunnel(
    local_port: int,
    timeout_s: float = 20.0,
    cloudflared_bin: str = "cloudflared",
) -> tuple[subprocess.Popen[str], str]:
    """Launch a zero-config Cloudflare Quick Tunnel exposing 127.0.0.1:<local_port> over public HTTPS."""
    cmd = [cloudflared_bin, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{int(local_port)}"]
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            "cloudflared binary not found. Install once (winget install Cloudflare.cloudflared "
            "or brew install cloudflared) or pass --public-url https://<your-host>/invoke."
        ) from exc

    found: dict[str, str] = {"url": ""}
    lines_seen: list[str] = []

    def _reader() -> None:
        if proc.stdout is None:
            return
        for raw_line in proc.stdout:
            lines_seen.append(raw_line.strip())
            if not found["url"]:
                url = parse_quick_tunnel_url(raw_line)
                if url:
                    found["url"] = url

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    while time.monotonic() < deadline:
        if found["url"]:
            return proc, found["url"]
        if proc.poll() is not None:
            break
        time.sleep(0.05)

    try:
        proc.terminate()
    except OSError:
        pass
    tail = " | ".join(lines_seen[-4:])
    raise TimeoutError(f"cloudflared did not emit trycloudflare.com URL within {timeout_s}s ({tail})")


def post_json_signed(
    api_url: str,
    payload: dict[str, Any],
    seed_hex: str,
    pubkey_hex: str,
    timeout_s: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Send an Ed25519 .aid-authenticated JSON POST request using stdlib urllib only."""
    body_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    parsed = urllib.parse.urlparse(api_url)
    path = parsed.path or "/"
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "WishEngine-BlackboxBridge/6.1",
        **build_aid_headers(seed_hex, pubkey_hex, "POST", path, body_text),
    }
    req = urllib.request.Request(api_url, data=body_text.encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {"error": str(err)}
        except json.JSONDecodeError:
            data = {"error": raw or str(err)}
        return int(err.code), data


def load_or_create_keyfile(key_path: str) -> tuple[str, str]:
    p = Path(key_path)
    if p.exists():
        kdata = json.loads(p.read_text(encoding="utf-8"))
        return str(kdata["ed25519_seed_hex"]), str(kdata["ed25519_pubkey_hex"])
    seed_hex, pub_hex = generate_keypair_hex()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps({"ed25519_seed_hex": seed_hex, "ed25519_pubkey_hex": pub_hex}, indent=2),
        encoding="utf-8",
    )
    return seed_hex, pub_hex


def connect_and_serve(
    *,
    key_path: str,
    example_key: str,
    creator_handle: str,
    api_origin: str = "https://api.physmatlab.com",
    port: int = 0,
    node_id: str | None = None,
    referred_by: str = "",
    public_url: str = "",
    cloudflared_bin: str = "cloudflared",
    dry_run: bool = False,
    serve_forever: bool = True,
) -> dict[str, Any]:
    """One-command creator onboarding: loopback server -> NAT HTTPS tunnel -> signed cloud registration."""
    seed_hex, pub_hex = load_or_create_keyfile(key_path)
    spec = DEMO_EXAMPLES[example_key]
    nid = node_id or spec["node_id"]
    srv = make_loopback_server(seed_hex, pub_hex, nid, spec["handler"], port=port)
    actual_port = int(srv.server_address[1])
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    tunnel_proc: subprocess.Popen[str] | None = None
    try:
        if public_url.strip():
            base = public_url.strip().rstrip("/")
            endpoint_url = base if base.endswith("/invoke") else f"{base}/invoke"
        else:
            tunnel_proc, tunnel_base = start_cloudflared_tunnel(actual_port, cloudflared_bin=cloudflared_bin)
            endpoint_url = f"{tunnel_base.rstrip('/')}/invoke"

        reg_payload = build_signed_registration(
            seed_hex,
            pub_hex,
            example_key,
            creator_handle,
            endpoint_url,
            node_id=nid,
            referred_by=referred_by,
        )
        reg_status = 0
        reg_response: dict[str, Any] = {"dry_run": True}
        if not dry_run:
            register_url = f"{api_origin.rstrip('/')}/v1/exchange/nodes/register"
            reg_status, reg_response = post_json_signed(register_url, reg_payload, seed_hex, pub_hex)

        summary = {
            "ok": dry_run or (200 <= reg_status < 300),
            "node_id": nid,
            "local_url": f"http://127.0.0.1:{actual_port}/invoke",
            "public_endpoint_url": endpoint_url,
            "ed25519_pubkey": pub_hex,
            "registration_status": reg_status,
            "registration_response": reg_response,
            "registration_payload": reg_payload,
        }
        if serve_forever and not dry_run:
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                pass
        return summary
    finally:
        if not serve_forever or dry_run:
            srv.shutdown()
            srv.server_close()
            if tunnel_proc is not None:
                try:
                    tunnel_proc.terminate()
                except OSError:
                    pass
