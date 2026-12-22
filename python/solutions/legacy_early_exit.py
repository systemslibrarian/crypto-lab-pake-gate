import hashlib
import hmac

# The curve P-256: y^2 = x^3 - 3x + B, calculated modulo the prime P.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def gives_point(password, target, address, counter) -> bool:
    """One iteration of hunt-and-peck: does this counter value give a point of the curve?"""
    names = [len(name).to_bytes(2, "big") + name.encode() for name in (target, address)]
    base = hashlib.sha256(max(names) + min(names) + password.encode() + bytes([counter])).digest()
    label = b"Dragonfly-PAKE-Gate-PE-v1\x00" + (320).to_bytes(4, "big")
    stream = b"".join(hmac.digest(base, bytes([0, 0, 0, i]) + label, "sha256") for i in (1, 2))
    x = int.from_bytes(stream[:40], "big") % (P - 1) + 1
    # x belongs to a point when x^3 - 3x + B has a square root modulo P.
    return pow(x**3 - 3 * x + B, (P - 1) // 2, P) == 1


def legacy_count(password, target, address) -> int:
    """The legacy method stops at the first counter that gives a point."""
    counter = 1
    while not gives_point(password, target, address, counter):
        counter += 1
    return counter


def recover(oracle) -> list[str]:
    info = oracle.info()
    remaining, target = info["candidates"], info["target_address"]

    # A new address changes the hash input, so every password gets a new, independent count.
    # The same address again would only give the same count again.
    for number in range(16):
        address = f"02:00:00:00:00:{number:02x}"
        observed = oracle.observe(address)

        # Calculate the count for every candidate yourself. The target device takes no part in this.
        # Keep the candidates with the observed count. About 1 of 3 wrong candidates stays each time.
        remaining = [password for password in remaining if legacy_count(password, target, address) == observed]
    return remaining
