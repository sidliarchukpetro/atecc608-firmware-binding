# Firmware bound to a secure element

A device whose critical data cannot be decrypted without one specific
ATECC608B. Not a check that refuses to run — a computation that is missing
half its input.

The distinction matters. A check lives in the code, and code in an attacker's
hands gets patched. Here there is no branch to invert: the key is not stored
anywhere, it is derived at every start from an ECDH exchange with the element.
Remove the element and there is nothing to compute with.

Runs on a Raspberry Pi with an ATECC608B on I2C. Python, so the mechanism is
readable rather than fast.

---

## What it looks like

Real output, not a mock-up.

**Provisioning.** The station and the element independently arrive at the same
shared secret. The station encrypts the constants with it and writes them to a
blob. The key itself is written nowhere.

```
=== PROVISIONING (station side) ===

  station key   generated (stays here, never on the device)
  element pub   78f8c75803087b07c95c572f8e794b11...
  shared secret cdf0ff5141fa1bc9d7f67006cc1c88d4...  (computed by the station)
  wrote         blob.bin (269 bytes) — ships in flash
  wrote         device.pub — station's record of this device

  The key was not written anywhere.
```

**Boot, element present.** The element computes the same secret inside itself.

```
=== BOOT (device side) ===

  element       78f8c75803087b07c95c572f8e794b11...
  shared secret cdf0ff5141fa1bc9d7f67006cc1c88d4...  (computed inside the element)

  constants     RECOVERED
    pid_roll           [1.85, 0.042, 0.31]
    kalman_q           [0.001, 0.0008, 0.0015]
    airspeed_cal       1.0374

  status        READY
```

**Boot, element removed.**

```
=== BOOT (device side) ===

  FAIL  no secure element on the bus - the device cannot compute anything
```

**Boot, different element.** This is the interesting one. The chip is present,
alive, and answers — it just answers with a different number.

```
=== BOOT (device side) ===

  element       DIFFERENT from the one provisioned
                expected 78f8c75803087b07c95c572f...
                found    4d54f387bba16d6aa4bec810...
  shared secret f7bbe3dc37ef81a64ea47aa1c55ec6fa...  (computed inside the element)

  constants     UNREADABLE
  status        DEVICE WILL NOT FLY

  The code is intact. There is nothing to patch:
  the key is not stored, it is computed — and this element
  cannot compute it.
```

---

## Running it

```
pip install cryptoauthlib cryptography
python bind_demo.py provision
python bind_demo.py boot
```

The element needs a key in an ECDH-capable slot. On a TrustCustom-profile part
slot 1 permits it, and `atcab_genkey` works even after the data zone is locked
— the individual slot lock (`SlotLocked`) is what would prevent it, not the
zone lock. Verified on two locked production parts.

Slot number, bus and the constants themselves are at the top of the file.

---

## What this does not do

Stated here rather than left for someone to find.

**It does not protect firmware from being read.** Flash reads out through the
MCU over USB; the element is a peripheral on I2C and takes no part in that.
Against reading there is exactly one mechanism — flash encryption in the MCU
itself.

**The shared secret crosses the I2C bus in the clear.** On both parts used
here `ChipOptions = 0x0000`: IO protection and ECDH output protection are
disabled, permanently, because the configuration zone is locked. A logic
analyser on SDA sees the secret. Closing that needs an IO protection key on a
part provisioned before the zone was locked — a different chip, not a software
change.

**A device captured together with its own element still works.** The binding
defeats a clone, not a theft. Whatever addresses that is a separate mechanism
and is not in this repository.

**This is Python on a Pi.** It is a reference implementation: readable,
verifiable, slow. The production path is C on the target MCU, and porting it
is real work — the canonical byte layout has to match exactly or nothing
decrypts.

**Nothing here resists a laboratory.** Fault injection and power analysis
against this chip family are published research. The claim is that it costs
more than the alternative, not that it is impossible.

---

## Why it is not a check

The usual construction is: firmware asks the element to sign a challenge,
verifies the signature, and refuses to continue if it fails. That is one
branch in the binary. Anyone with a readable dump finds it and inverts it.

Here the element's contribution is an input to key derivation, not a verdict.
There is no branch encoding "should I run" — the constants either decrypt or
they are noise. Patching cannot manufacture the missing half of an ECDH
exchange.

The distinction is only worth anything while the flash is unreadable. If an
attacker can read the code, they can see how the key is derived and repeat it
— provided they hold the element. Which is why this belongs on top of flash
encryption, not instead of it.

---

MIT. Built as part of work on hardware-attested measurement.

InfraVeritas LLC, Ukraine · petro@infraveritas.pro
