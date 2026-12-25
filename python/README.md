# PAKE Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-pake-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/legacy_early_exit.py` and read it. It observes one iteration count and prints it.
2. Run it. It returns every candidate, so it wins no games yet.

   ```sh
   python3 run_game.py starters/legacy_early_exit.py
   ```

3. Change the program until it wins. Then continue with `starters/fixed_work.py`.

On Windows, type `py` instead of `python3`.

## The game

Dragonfly turns a password into a point of the elliptic curve P-256. It tries counter 1, 2, 3 and so
on until one of them gives a point. This search is called hunt-and-peck, and the number of tries is
the iteration count.

Every game invents a target device with a new address and gives it one of the 100 passwords in
`wordlist.txt`. Every password is equally likely. Your program sends device addresses that it invents,
and receives the iteration counts of the target device.

| File | How the target device searches |
| --- | --- |
| `legacy_early_exit.py` | It stops at the first counter that gives a point. |
| `fixed_work.py` | It always runs 40 iterations, even after it has found a point. |

In both exercises, return the list of candidates that are left, for example `["rapid-puzzle"]`. You win
when the password is in this list and nothing else is. So the whole list loses, and an empty list loses.

A program that guesses one candidate wins 1 game in 100 on average. You cannot do better than that in the
second exercise. The task there is to find out why.

## The oracle

| Call | What it does |
| --- | --- |
| `oracle.info()` | returns a dictionary with `"candidates"`, the list of 100 passwords, and `"target_address"`, the address of the target device. |
| `oracle.observe(address)` | takes a device address that you invent, and returns the iteration count as a number. |

An address has six pairs of characters with a colon between the pairs, for example `"02:00:00:00:00:01"`.
Each character is a digit `0-9` or a small letter `a-f`. In one game you may call `oracle.observe` 16 times
and `oracle.info` 8 times.

A wrong address, too many calls, a text that is not a candidate, or the same candidate twice stops the
run as an error, as on the page. This happens even when your program catches the error.

## One iteration

The function `gives_point()` in the starters runs one iteration for you. It returns `True` when a
counter value gives a point of the curve:

1. It writes the length of each device address in front of the address, as 2 bytes, and joins the two results.
   The larger one comes first.
2. It hashes the addresses, the password and the counter (1 byte) with SHA-256.
3. It stretches the hash to 320 bits with HMAC-SHA256 and turns them into an x-coordinate.
4. It tests if the curve has a point with this x-coordinate. That is true for about half of all values.

Both addresses go into the hash. With a new address, the target device starts a new search, with a new
count.

The count is a number that `oracle.py` calculates. Nothing here measures time. A real attacker would have
to estimate the count from the response time.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `wordlist.txt`: the 100 invented passwords.
- `oracle.py`: the hunt-and-peck loop and the rules of the game.
- `run_game.py`: plays the games and counts the wins. It prints your success rate with a 95% interval.
  Add `--trials 100` to play more games.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need them here.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

Your program runs in a separate Python process. The game keeps its secret values in the runner and
exposes the oracle methods through the game interface. That process boundary is a classroom control.
The kit itself runs offline. The file you select still has your local account’s file and network
permissions. Run only your own or trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends the
whole run. Stopped games are excluded from the win and loss counts.

Use this code only with classroom passwords.
