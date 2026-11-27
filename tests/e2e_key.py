"""Cross-checks the C key derivation (uds_keycalc) against Python's hmac module.

Usage: python e2e_key.py <path-to-uds_keycalc>
"""
import hashlib
import hmac
import os
import subprocess
import sys


def expected_key(secret: bytes, seed: bytes, level: int) -> bytes:
    return hmac.new(secret, seed + bytes([level]), hashlib.sha256).digest()[:16]


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tool = sys.argv[1]
    cases = 0
    for secret_len in (1, 16, 32, 64, 65, 128):
        for level in (0x01, 0x03, 0x7D):
            secret = os.urandom(secret_len)
            seed = os.urandom(16)
            out = subprocess.run([tool, secret.hex(), seed.hex(), hex(level)],
                                 capture_output=True, text=True, check=True).stdout.strip()
            if out != expected_key(secret, seed, level).hex():
                print("mismatch: secret={} seed={} level={:#x} c={}".format(secret.hex(), seed.hex(), level, out))
                return 1
            cases += 1
    for bad in (["00", "11"], ["", "00" * 16], ["zz", "00" * 16], ["00", "00" * 16, "2"]):
        if subprocess.run([tool] + bad, capture_output=True).returncode == 0:
            print("accepted invalid arguments: {}".format(bad))
            return 1
    print("{} keys identical to Python hmac, invalid arguments rejected".format(cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
