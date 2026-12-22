"""The password partition game: rule out passwords with the hunt-and-peck iteration count.

Every game invents a target device and gives it one password from wordlist.txt. Your program sends
invented device addresses, and for each address it receives the iteration count of the target device.
Your job is to rule out candidates until only the password is left. In the exercise fixed-work the
target device uses the fixed-work method, and the count says nothing about the password.

This file is a separate Python version of the game on the page. It uses only the Python standard
library. The count is a simulated number. Nothing here measures time or uses a network.
"""

import hashlib
import hmac
import re
import secrets
from collections import namedtuple
from pathlib import Path

EXERCISES = ("legacy-early-exit", "fixed-work")
CANDIDATES = tuple(Path(__file__).with_name("wordlist.txt").read_text(encoding="utf-8").split())

OBSERVATION_LIMIT = 16
INFO_LIMIT = 8
FIXED_ITERATIONS = 40

# The curve P-256: y^2 = x^3 - 3x + B, calculated modulo the prime P.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
LABEL = b"Dragonfly-PAKE-Gate-PE-v1"

Plan = namedtuple("Plan", "target_address password")
Result = namedtuple("Result", "won title detail")


def new_plan():
    """An invented target address and one password from the list."""
    tail = secrets.token_bytes(5)
    return Plan(":".join(f"{byte:02x}" for byte in b"\x02" + tail), secrets.choice(CANDIDATES))


def gives_point(password, target, address, counter):
    """One iteration: does this counter value give an x-coordinate of a point on P-256?"""
    names = [len(name).to_bytes(2, "big") + name.encode("ascii") for name in (target, address)]
    base = hashlib.sha256(max(names) + min(names) + password.encode("utf-8") + bytes([counter])).digest()
    # The key derivation function of NIST SP 800-108 in counter mode: 320 bits, so two HMAC values.
    stream = b"".join(
        hmac.new(base, number.to_bytes(4, "big") + LABEL + b"\x00" + (320).to_bytes(4, "big"), hashlib.sha256).digest()
        for number in (1, 2)
    )
    x = int.from_bytes(stream[:40], "big") % (P - 1) + 1
    # Euler's criterion: this power is 1 exactly when y^2 has a square root modulo P.
    return pow(x * x * x - 3 * x + B, (P - 1) // 2, P) == 1


def count_iterations(exercise, plan, address):
    """Count the iterations of the target device, as its method really runs them."""
    found = False
    for counter in range(1, 256):
        # The fixed-work method does the full calculation in every iteration, even after the first point.
        found = gives_point(plan.password, plan.target_address, address, counter) or found
        if exercise == "legacy-early-exit" and found:
            return counter
        if exercise == "fixed-work" and counter == FIXED_ITERATIONS:
            return counter
    raise RuntimeError("no point was found")


def judge(answer, exercise, plan, addresses=()):
    """Check one list of candidates and say in plain words what happened."""
    password = plan.password
    seen = f"Observations: {len(addresses)}. Different addresses: {len(set(addresses))}."
    note = f"The fixed-work method runs {FIXED_ITERATIONS} iterations for every password, so its count rules out no candidate."
    if password in answer and len(answer) == 1:
        if exercise == "fixed-work":
            luck = f"So this was luck: a guess is right in about 1 of {len(CANDIDATES)} games."
            return Result(True, "The guess was right", f'"{password}" is the password of the target device. {note} {luck} {seen}')
        return Result(True, "Only the password is left", f'"{password}" is the password of the target device. {seen}')
    if exercise == "fixed-work":
        seen = f"{note} {seen}"
    if not answer:
        return Result(
            False, "No candidate is left",
            f'Your program ruled out every candidate, so it also ruled out the password "{password}". '
            f"The password always fits its own counts, so look at how your program calculates a count. {seen}",
        )
    size = f"Candidates in your list: {len(answer)}."
    if password not in answer:
        return Result(False, "The password is not in your list", f'The password was "{password}", but it is not in your list. {size} {seen}')
    return Result(False, "Too many candidates are left", f"The password is in your list, but it must be the only one there. {size} {seen}")


def _receive_call(arguments):
    """As on the page, one argument arrives as itself, and any other number of them as a list."""
    value = arguments[0] if len(arguments) == 1 else arguments
    return list(value) if isinstance(value, tuple) else value


class Game:
    """One fresh game. Your program receives its methods as `oracle`, all except finish()."""

    def __init__(self, exercise, plan=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._plan = plan or new_plan()
        self._info_calls = 0
        self._observations = 0
        self._addresses = []

    def info(self, *arguments):
        """info(): the 100 candidates and the address of the target device."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to info().")
        if _receive_call(arguments) != []:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"candidates": list(CANDIDATES), "target_address": self._plan.target_address}

    def observe(self, *arguments):
        """observe(address): the iteration count of the target device for your invented address."""
        self._observations += 1
        if self._observations > OBSERVATION_LIMIT:
            raise RuntimeError(
                f"Over budget: this game allows {OBSERVATION_LIMIT} oracle calls, "
                f"and your program made call number {self._observations} (oracle.observe)."
            )
        address = _receive_call(arguments)
        if not isinstance(address, str) or not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", address):
            raise TypeError(
                'oracle.observe needs one device address as text, for example "02:00:00:00:00:01". An address has six '
                "pairs of characters with a colon between the pairs. Each character is a digit 0-9 or a small letter a-f."
            )
        self._addresses.append(address)
        return count_iterations(self._exercise, self._plan, address)

    def finish(self, answer):
        """Check the answer of your program. run_game.py calls this after your program has ended."""
        if isinstance(answer, str):
            raise TypeError(
                "recover(oracle) must return a list of candidates (list[str]), but it returned one text. "
                "Put the text into a list: return [password]."
            )
        if not isinstance(answer, (list, tuple)):
            raise TypeError("recover(oracle) must return a list of candidates (list[str]), for example return remaining.")
        checked = []
        for item in answer:
            if not isinstance(item, str) or item not in CANDIDATES:
                raise ValueError('Every item of the returned list must be a candidate, written exactly as in oracle.info()["candidates"].')
            if item in checked:
                raise ValueError("The returned list has the same candidate twice.")
            checked.append(item)
        return judge(checked, self._exercise, self._plan, self._addresses)


def create_game(exercise):
    return Game(exercise)
