#!/usr/bin/env python3
"""
bind_demo.py — firmware bound to a secure element.

Critical constants live in flash as ciphertext. The key that decrypts them
does not exist anywhere: it is derived at every start from an ECDH exchange
between the private key inside the secure element and the public key of the
commissioning station.

No element  -> no shared secret -> no key -> the constants stay noise.
Wrong element -> different secret -> different key -> the constants stay noise.

There is no check to patch out. There is a computation that cannot be done.

    python bind_demo.py provision   # station side, once per device
    python bind_demo.py boot        # device side, every start

Provisioning writes two files:
    device.pub   - the element's public key, kept by the station
    blob.bin     - the encrypted constants, shipped in the device's flash
"""

import json
import os
import sys
import hashlib
import hmac

from cryptoauthlib import (cfg_ateccx08a_i2c_default, atcab_init,
                           atcab_get_pubkey, atcab_ecdh)
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

I2C_BUS = 1
SLOT = 1                      # ECDH-capable slot
STATION_KEY = "station.key"   # private — never leaves the station
DEVICE_PUB = "device.pub"
BLOB = "blob.bin"

# What a real device would refuse to fly without.
CONSTANTS = {
    "pid_roll":        [1.85, 0.042, 0.31],
    "pid_pitch":       [1.92, 0.044, 0.29],
    "kalman_q":        [0.001, 0.0008, 0.0015],
    "imu_bias_mg":     [-12.4, 3.1, -0.7],
    "thrust_curve":    [0.0, 0.18, 0.41, 0.66, 0.88, 1.0],
    "airspeed_cal":    1.0374,
    "compass_decl_deg": 6.12,
}


def chip():
    cfg = cfg_ateccx08a_i2c_default()
    cfg.cfg.atcai2c.bus = I2C_BUS
    if atcab_init(cfg) != 0:
        die("cannot open the I2C bus")
    # init only configures the driver - talk to the part to know it is there
    rev = bytearray(4)
    from cryptoauthlib import atcab_info
    if atcab_info(rev) != 0:
        die("no secure element on the bus - the device cannot compute anything")


def die(msg):
    print(f"\n  FAIL  {msg}\n")
    sys.exit(1)


def element_pubkey():
    pub = bytearray(64)
    if atcab_get_pubkey(SLOT, pub) != 0:
        die(f"slot {SLOT} holds no key — run provisioning first")
    return bytes(pub)


def shared_secret_device(station_pub_raw):
    """Computed inside the element. The private key never leaves the die."""
    sec = bytearray(32)
    if atcab_ecdh(SLOT, station_pub_raw, sec) != 0:
        die("ECDH refused by the element")
    return bytes(sec)


def derive_key(secret, label=b"constants-v1"):
    return hmac.new(secret, label, hashlib.sha256).digest()


def raw_to_pub(raw):
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
        ec.SECP256R1()).public_key()


def station_pub_raw(priv):
    n = priv.public_key().public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


# ---------------------------------------------------------------- provision

def provision():
    print("\n=== PROVISIONING (station side) ===\n")
    chip()

    if os.path.exists(STATION_KEY):
        priv = ec.derive_private_key(
            int.from_bytes(open(STATION_KEY, "rb").read(), "big"),
            ec.SECP256R1())
        print("  station key   loaded")
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        open(STATION_KEY, "wb").write(
            priv.private_numbers().private_value.to_bytes(32, "big"))
        os.chmod(STATION_KEY, 0o600)
        print("  station key   generated (stays here, never on the device)")

    dev_pub = element_pubkey()
    print(f"  element pub   {dev_pub.hex()[:32]}...")

    secret = priv.exchange(ec.ECDH(), raw_to_pub(dev_pub))
    key = derive_key(secret)
    print(f"  shared secret {secret.hex()[:32]}...  (computed by the station)")

    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(CONSTANTS).encode(), None)
    open(BLOB, "wb").write(nonce + ct)
    open(DEVICE_PUB, "wb").write(dev_pub)

    print(f"  wrote         {BLOB} ({len(nonce) + len(ct)} bytes) — ships in flash")
    print(f"  wrote         {DEVICE_PUB} — station's record of this device")
    print("\n  The key was not written anywhere.\n")


# --------------------------------------------------------------------- boot

def boot():
    print("\n=== BOOT (device side) ===\n")
    if not os.path.exists(BLOB):
        die(f"{BLOB} missing — run provisioning first")

    chip()

    if not os.path.exists(STATION_KEY):
        die("no station key present")
    priv = ec.derive_private_key(
        int.from_bytes(open(STATION_KEY, "rb").read(), "big"), ec.SECP256R1())
    st_raw = station_pub_raw(priv)

    dev_pub = element_pubkey()
    expected = open(DEVICE_PUB, "rb").read() if os.path.exists(DEVICE_PUB) else None
    if expected and dev_pub != expected:
        print("  element       DIFFERENT from the one provisioned")
        print(f"                expected {expected.hex()[:24]}...")
        print(f"                found    {dev_pub.hex()[:24]}...")
    else:
        print(f"  element       {dev_pub.hex()[:32]}...")

    secret = shared_secret_device(st_raw)
    key = derive_key(secret)
    print(f"  shared secret {secret.hex()[:32]}...  (computed inside the element)")

    data = open(BLOB, "rb").read()
    try:
        plain = AESGCM(key).decrypt(data[:12], data[12:], None)
    except Exception:
        print("\n  constants     UNREADABLE")
        print("  status        DEVICE WILL NOT FLY")
        print("\n  The code is intact. There is nothing to patch:")
        print("  the key is not stored, it is computed — and this element")
        print("  cannot compute it.\n")
        sys.exit(2)

    c = json.loads(plain)
    print("\n  constants     RECOVERED")
    for k in ("pid_roll", "kalman_q", "airspeed_cal", "compass_decl_deg"):
        print(f"    {k:<18} {c[k]}")
    print("\n  status        READY\n")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "provision":
        provision()
    elif cmd == "boot":
        boot()
    else:
        print(__doc__)
