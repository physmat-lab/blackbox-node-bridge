"""End-to-end tests for blackbox-node-bridge (keypair, 3-domain benchmarks, loopback signed invoke)."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from blackbox_node_bridge import bridge


class BlackboxNodeBridgeTests(unittest.TestCase):
    def test_all_three_domain_starter_benchmarks_pass_locally(self) -> None:
        for key in ("dev_slim", "optics_jade", "gpu_finops"):
            res = bridge.run_local_benchmark(key)
            self.assertTrue(res["passed"], f"Starter example {key} failed: {res}")
            self.assertGreater(res["bench_score"], 7500)
            self.assertGreater(res["baseline_delta_bps"], 200)

    def test_loopback_signed_blackbox_invocation_verifies_without_source_upload(self) -> None:
        seed_hex, pub_hex = bridge.generate_keypair_hex(bytes(range(10, 42)))
        spec = bridge.DEMO_EXAMPLES["optics_jade"]
        srv = bridge.make_loopback_server(seed_hex, pub_hex, spec["node_id"], spec["handler"], port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            inp = {"material": "emerald_slab", "albedo_mean": 0.38, "specular_mean": 0.16}
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/invoke",
                data=json.dumps(inp).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["ed25519_pubkey"], pub_hex)
            signed_msg = bridge.canonical_json({"node_id": spec["node_id"], "input": inp, "output": data["output"]})
            self.assertTrue(bridge.verify_ed25519_hex(pub_hex, signed_msg, data["signature_hex"]))
            self.assertFalse(bridge.verify_ed25519_hex(pub_hex, signed_msg + "tamper", data["signature_hex"]))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
