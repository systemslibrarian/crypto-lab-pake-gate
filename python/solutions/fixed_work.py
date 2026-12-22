import secrets


def fixed_count(password, target, address) -> int:
    """The fixed-work method always runs 40 iterations. It does not stop at the first point."""
    return 40


def recover(oracle) -> list[str]:
    info = oracle.info()
    remaining, target = info["candidates"], info["target_address"]

    # The same attack as before, with three new addresses.
    for number in range(3):
        address = f"02:00:00:00:00:{number:02x}"
        observed = oracle.observe(address)
        remaining = [password for password in remaining if fixed_count(password, target, address) == observed]
        print("iteration count:", observed, " candidates left:", len(remaining))

    # Every candidate still fits, so the counts ruled out none of them. The program can only guess.
    return [secrets.choice(remaining)]
