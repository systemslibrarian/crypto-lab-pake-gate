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


def recover(oracle) -> list[str]:
    info = oracle.info()
    candidates, target = info["candidates"], info["target_address"]

    # The target device now uses the fixed-work method. Look at the count.
    address = "02:00:00:00:00:01"
    print("target:", target, " address:", address, " iteration count:", oracle.observe(address))

    # TODO: run your program from the first exercise here. Then change how it calculates a count,
    # so that it fits the fixed-work method. Which candidates can you rule out now?
    # For now this returns every candidate, so nothing is ruled out.
    return candidates
