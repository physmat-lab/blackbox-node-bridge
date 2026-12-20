"""Zero-dependency local Ed25519 black-box primitive gateway."""

from .bridge import (
    DEMO_EXAMPLES,
    build_signed_registration,
    generate_keypair_hex,
    run_local_benchmark,
    sign_ed25519_hex,
    verify_ed25519_hex,
    verify_receipt_chain,
)

__all__ = [
    "DEMO_EXAMPLES",
    "build_signed_registration",
    "generate_keypair_hex",
    "run_local_benchmark",
    "sign_ed25519_hex",
    "verify_ed25519_hex",
    "verify_receipt_chain",
]
