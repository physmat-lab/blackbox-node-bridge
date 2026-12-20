"""Pure-Python RFC 8032 Ed25519 + White-Box Local Benchmark + Loopback Signed HTTP Bridge (zero deps, zero regex)."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
