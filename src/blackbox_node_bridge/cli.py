"""CLI for blackbox-node-bridge: init-key, bench, sign-register, verify-chain, serve."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import bridge


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blackbox-bridge", description="Zero-dependency local Ed25519 black-box node bridge.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-key")
    p_init.add_argument("--out", required=True)

    p_bench = sub.add_parser("bench")
    p_bench.add_argument("--example", choices=sorted(bridge.DEMO_EXAMPLES.keys()), default="dev_slim")

    p_reg = sub.add_parser("sign-register")
    p_reg.add_argument("--key", required=True)
    p_reg.add_argument("--example", choices=sorted(bridge.DEMO_EXAMPLES.keys()), default="dev_slim")
    p_reg.add_argument("--creator", required=True)
    p_reg.add_argument("--endpoint", default="http://127.0.0.1:8765/invoke")
    p_reg.add_argument("--node-id", default=None)
    p_reg.add_argument("--referred-by", default="")

    p_ver = sub.add_parser("verify-chain")
    p_ver.add_argument("--file", required=True)

    p_srv = sub.add_parser("serve")
    p_srv.add_argument("--key", required=True)
    p_srv.add_argument("--example", choices=sorted(bridge.DEMO_EXAMPLES.keys()), default="dev_slim")
    p_srv.add_argument("--port", type=int, default=8765)

    p_conn = sub.add_parser("connect", help="One-command NAT HTTPS tunnel + Ed25519 black-box node registration.")
    p_conn.add_argument("--key", required=True)
    p_conn.add_argument("--example", choices=sorted(bridge.DEMO_EXAMPLES.keys()), default="optics_jade")
    p_conn.add_argument("--creator", required=True)
    p_conn.add_argument("--api", default="https://api.physmatlab.com")
    p_conn.add_argument("--port", type=int, default=0)
    p_conn.add_argument("--node-id", default=None)
    p_conn.add_argument("--referred-by", default="")
    p_conn.add_argument("--public-url", default="")
    p_conn.add_argument("--cloudflared-bin", default="cloudflared")
    p_conn.add_argument("--dry-run", action="store_true")

    p_aid = sub.add_parser("sign-aid", help="Emit zero-login Ed25519 .aid HTTP authentication headers.")
    p_aid.add_argument("--key", required=True)
    p_aid.add_argument("--method", default="POST")
    p_aid.add_argument("--path", required=True)
    p_aid.add_argument("--body", default="")

    args = parser.parse_args(argv)

    if args.cmd == "init-key":
        seed_hex, pub_hex = bridge.generate_keypair_hex()
        Path(args.out).write_text(
            json.dumps({"ed25519_seed_hex": seed_hex, "ed25519_pubkey_hex": pub_hex}, indent=2),
            encoding="utf-8",
        )
        print(json.dumps({"ok": True, "saved_to": args.out, "ed25519_pubkey_hex": pub_hex}, indent=2))
        return 0

    if args.cmd == "bench":
        print(json.dumps(bridge.run_local_benchmark(args.example), ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "sign-register":
        kdata = json.loads(Path(args.key).read_text(encoding="utf-8"))
        payload = bridge.build_signed_registration(
            kdata["ed25519_seed_hex"],
            kdata["ed25519_pubkey_hex"],
            args.example,
            args.creator,
            args.endpoint,
            node_id=args.node_id,
            referred_by=args.referred_by,
        )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify-chain":
        chain = json.loads(Path(args.file).read_text(encoding="utf-8"))
        ok, detail = bridge.verify_receipt_chain(chain)
        print(json.dumps({"ok": ok, "merkle_root_or_error": detail}, indent=2))
        return 0 if ok else 2

    if args.cmd == "serve":
        kdata = json.loads(Path(args.key).read_text(encoding="utf-8"))
        spec = bridge.DEMO_EXAMPLES[args.example]
        srv = bridge.make_loopback_server(
            kdata["ed25519_seed_hex"],
            kdata["ed25519_pubkey_hex"],
            spec["node_id"],
            spec["handler"],
            port=args.port,
        )
        print(f"[blackbox-bridge] Listening on http://127.0.0.1:{srv.server_address[1]}/invoke (source stays local)")
        srv.serve_forever()
        return 0

    if args.cmd == "connect":
        summary = bridge.connect_and_serve(
            key_path=args.key,
            example_key=args.example,
            creator_handle=args.creator,
            api_origin=args.api,
            port=args.port,
            node_id=args.node_id,
            referred_by=args.referred_by,
            public_url=args.public_url,
            cloudflared_bin=args.cloudflared_bin,
            dry_run=args.dry_run,
            serve_forever=not args.dry_run,
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if summary.get("ok") else 2

    if args.cmd == "sign-aid":
        seed_hex, pub_hex = bridge.load_or_create_keyfile(args.key)
        headers = bridge.build_aid_headers(seed_hex, pub_hex, args.method, args.path, args.body)
        print(json.dumps(headers, ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
