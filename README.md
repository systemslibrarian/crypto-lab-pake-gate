# PAKE Gate

**SRP-6a · J-PAKE · CPace · Dragonfly (RFC 7664) — the PAKE family, side by side.**

A live, in-browser tour of Password-Authenticated Key Exchange: how two parties turn a
shared, low-entropy **password** into a strong shared key **without sending the password
itself**. A passive transcript gives an observer no direct offline password test; a
stolen server verifier can still permit per-user offline guesses, depending on the
PAKE. In SRP, it also lets someone impersonate the server to that user while the
record remains valid. The verifier alone does not let them log in as the client
to the legitimate server ([RFC 5054 §§3.3–3.4](https://www.rfc-editor.org/rfc/rfc5054.html#section-3.3)). A compromised endpoint is a separate case. Real group
arithmetic and real hash primitives — SHA-1/256/512, HMAC and HKDF come from
`@noble/hashes` rather than WebCrypto's async SubtleCrypto (same primitives,
synchronous, so the engines and KATs stay deterministic); session randomness comes from
the platform CSPRNG (WebCrypto in the browser). No backend, no network, nothing
persisted.

> [!WARNING]
> **This is a teaching/demo lab, not production authentication code.** The engines are
> hand-rolled so every step is inspectable; browser TypeScript is **not** constant-time,
> session keys are exposed in the UI on purpose, and randomness/parameters are chosen for
> clarity. Do not lift this code into a real auth system — use a reviewed library.

## What it demonstrates

The one lesson: **a PAKE is not "hash the password and send it."** Each tab runs a real
handshake one wire message or local operation at a time. The two private scratchpads show
participant-local values. The **Wire** shows the message contents available to a passive
observer in the simulation. Opening the observer keeps the current inputs and wire unchanged. The literal-encoding audit reports a result after the exchange has produced wire fields. It does not capture network traffic or model traffic timing.
The green verdict reports matching derived key bytes and successful confirmation on both sides. On a balanced tab, Step uses the entered pair, with the defaults shown below the fields. The two guided launchers set Peer B’s value for their chosen example.
Both peers run in the same browser page. Use only a made-up password.

**Built for two audiences at once.** The lab opens in a guided *Start here* view — SRP-6a
only, plain-language scratchpad rows (“my private nonce”, “my public share”), and just
*Honest run* / *Wrong password* — so a newcomer meets one handshake, not four dense tabs. The SRP form starts with a registered classroom password. To use a different made-up password, enter it and choose **Register SRP credential** before **Honest run**. Clearing the field pauses registration and login until you enter a password. The stand-alone SRP profile normalizes passwords to Unicode NFC before UTF-8 encoding and hashing. Canonically equivalent spellings, such as the single character é and e followed by a combining acute accent, therefore produce the same password bytes. [RFC 5054 §2.3](https://www.rfc-editor.org/rfc/rfc5054.html#section-2.3) uses SASLprep for TLS-SRP text preparation.
Each message that crosses **animates lifting out of the sender's box and settling on the
Wire while the secret rows stay put and pulse their lock**, and carries a one-sentence
plain-language caption. In SRP, the client sends the public value `A = g^a mod N`,
which the server uses to compute its premaster secret. The exponent `a` stays with the
client. The hex copy controls report whether copying succeeded and keep the bytes available
if the clipboard is unavailable. Pressing **Go deeper** reveals the full notation, in-context glossary tooltips
(scalar, verifier `v`, premaster `S`, Schnorr NIZK, salt…), the tamper / observer / breach
panels, and the other three protocols. Nothing is dumbed down — the clarity is layered on
top of the same profile-explicit, test-verified crypto.

| Protocol | Family | What's distinctive | Standard |
| --- | --- | --- | --- |
| **SRP-6a** | augmented | the simulated server record contains the user identity, salt, and verifier. The shared browser controller retains the registered password separately for the teaching client. | RFC 5054 (Informational); RFC 2945 is the earlier SRP-3 |
| **J-PAKE** | balanced | each peer sends two public elements with Schnorr proofs in Round 1, then uses its password to form a new element in Round 2 | RFC 8236 (+ RFC 8235) |
| **CPace** | balanced | one round to exchange public shares; the lab then exchanges and verifies two explicit confirmation tags | draft-irtf-cfrg-cpace-21 (Internet-Draft, **not** an RFC) |
| **Dragonfly** | balanced | hunting-and-pecking password→point (the surface Dragonblood attacked) | RFC 7664 (family behind WPA3 SAE) |

The standalone SRP-6a/SHA-256 profile uses the 4096-bit prime and generator 5 from [RFC 5054 Appendix A](https://www.rfc-editor.org/rfc/rfc5054.html#appendix-A). The same prime appears in [RFC 3526 group 16](https://www.rfc-editor.org/rfc/rfc3526.html#section-5), which specifies generator 2.

The Dragonfly scratchpads show the local password-element iteration counts. This profile retains the first valid point and runs at least 40 iterations. The counts are sensitive local diagnostics. The simulated wire carries the Commit and Confirm messages. [RFC 7664 §§3.2–3.4](https://www.rfc-editor.org/rfc/rfc7664.html#section-3.2)

In this CPace profile, both public shares and their associated data form the transcript used to derive the intermediate session key ISK. The derivation also uses the session identifier and the shared point K. The lab then exchanges confirmation tags computed with a key derived from ISK. The scratchpads display K and ISK for teaching. Both values stay private in a real protocol. The draft recommends deriving higher-level protocol keys from ISK with a KDF. [CPace draft-21 §§7.2, 10.3–10.4](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#section-7.2)

Plus a family **taxonomy matrix** (with an [OPAQUE / RFC 9807 §§3–6](https://www.rfc-editor.org/rfc/rfc9807.html#section-3) reference row and a deep link to
the sibling [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/) lab), a
curated **tamper** menu, an **offline-grind** simulator contrasting balanced-transcript vs
stolen-SRP-verifier breach economics, and the **Dragonblood** side-channel comparison — whose
bars are now **click-to-explain**: pick a candidate to see *why* it took that many
hunt-and-peck iterations and exactly what the legacy timing difference leaks to an attacker.

The last tab is the **Challenge**. It is open from the start. Students write their own Python program
that finds a password from these iteration counts, and measure how often it works. See
[Challenge: find the password from iteration counts](#challenge-find-the-password-from-iteration-counts).

The OPAQUE row is a reference. Registration stores a client public key, masking key and
envelope. Login combines an oblivious pseudorandom function and credential recovery with
mutual authentication using 3DH in RFC 9807. A leaked registration record exposes fewer
secrets than a full server compromise. In the single-server profile, exposure of the
record and the matching OPRF secret permits offline password guessing even when the
server's 3DH private key remains protected. [RFC 9807 §§10.2, 10.11–10.12](https://www.rfc-editor.org/rfc/rfc9807.html#section-10.11)

## Run it

The post-quantum research section distinguishes KEM/EKE-style, direct lattice
reconciliation, and lattice proof-based PAKE families, following [Alnahawi et al.,
*SoK: PQC PAKEs* (2025; revised 11 September 2026)](https://eprint.iacr.org/2025/119).
The reserved KEM/password interface models only the first family; no post-quantum
PAKE runs in this lab. Each candidate needs a construction-specific security argument,
including password-guessing and server-compromise assumptions. The linked October
2026 EKE/OEKE research is model-conditional and does not break these classical engines.


```bash
npm ci
npm run dev        # local dev server
npm run build      # static build → dist/  (deployed to GitHub Pages)
```

[Open the live PAKE Gate lesson](https://systemslibrarian.github.io/crypto-lab-pake-gate/).

## Challenge: find the password from iteration counts

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-pake-gate/#challenge) asks students to
write the attack themselves, in Python, on the page or on their own computer. Every game invents a
target device with a new address and gives it one of 100 invented passwords.

- **The program receives** the 100 candidates and the address of the target device. It may send 16
  invented device addresses. For each one it receives the iteration count of the target device, which is
  counted by this lab's own `legacyEarlyExit()` or `fixedWork()`. The count is a simulated number. No
  clock and no network is used to make it.
- **The program returns** the list of candidates that are left.
- **A game is won** when the password is in this list and nothing else is. So the whole list loses, and
  an empty list loses.

| Exercise | What the student finds out | Predicted result |
| --- | --- | --- |
| Legacy early-exit | A wrong candidate has the same count as the password in 1 of 3 cases. Every new address rules out about two thirds of the wrong candidates. | Close to 100%. With 16 addresses, fewer than 1 game in 100,000 is lost. |
| Fixed work | Every password has the count 40, so the count rules out no candidate. | 1%, the chance of one guess. No program can do better. |

Sending the same address 16 times wins only about 1 game in 69, because the count is always the same.
The game is about the count only. The lab's fixed-work loop does not take the same time for every password, so
the page holds back every fixed-work reply until 25 milliseconds have passed. This way a stopwatch in the
student's program does not help.

The take-home kit in [`python/`](python/README.md) plays the same games without a browser. It needs Python
3.10 or newer and nothing else. Run only your own or trusted Python files. The native kit executes
them with your local account’s permissions.

```bash
python3 python/run_game.py python/starters/legacy_early_exit.py
```

The kit has its own Python version of the hunt-and-peck loop. Its expected counts in
`python/fixtures/dragonblood.json` were made with a third program that uses OpenSSL. The page and the kit
must both reproduce them.

## Test & verify

```bash
npm test           # the tests of the Python kit, then the full Vitest suite
npm run test:python               # only the 23 tests of the Python kit
npm run test:challenge-mutations  # puts 60 deliberate mistakes into the Challenge; the tests must catch each one
npm run test:e2e   # browser tests (Playwright), with the Challenge
npm run test:fast  # skips the slow big-integer primality/grind tests
npm run coverage   # coverage; enforces a floor on the crypto core (src/pake/**)
npm run typecheck  # tsc --noEmit
npm run lint       # eslint (bans unsafe casts in src/pake — the password barrier)
```

ESLint 10 reads `eslint.config.mjs`. The migration retains the previous enabled rules, password-core assertion selectors, ECMAScript 2022/module parser mode, effective global names and writability, and tracked TypeScript/ignore boundaries. The previous transitive `globals` 13.24.0 is declared directly to preserve that environment footprint. It also retains the three rules dropped from newer recommended presets and explicitly preserves constant-loop and block-function checks whose defaults became less strict. The older `.eslintrc.cjs` remains a historical reference.

`npm run lint` also runs `npm run test:lint`: seven Node controls compare the captured ESLint 8 baseline at `8cfae8ec5f15f2889f934e87a2d7a9dd77f36d4b` and exercise unsafe assertion, ordinary-branding, scope, constant-loop, block-function, semicolon and indentation cases. `tests/fixtures/lint-baseline.json` records that historical configuration and dependency versions; it is not a new source-review claim.

Every engine is validated against **published test vectors where they exist** (SRP RFC 5054
Appendix B; CPace draft-21 ristretto255/SHA-512) and against **independent from-scratch
Python KAT generators** where the RFC publishes none (SRP Track 2, J-PAKE, Dragonfly). Group
primes are derived from first principles and verified as safe primes. Full provenance is in
[`tests/vectors/README.md`](tests/vectors/README.md).

## How it's built

- `src/pake/` — the four headless engines, shared group arithmetic, the `Wire` transport,
  branded types (the compile-time `Hex`-vs-`Password` barrier that keeps the password off the
  wire), and the taxonomy data.
- `src/ui/` — vanilla-DOM UI (no framework): tabbed split view, wire transcript, key panel,
  attacker/breach/Dragonblood panels.
- `src/challenge/`, `src/student-challenge.ts` — the rules of the Challenge game and its panel.
- `python/` — the take-home kit of the Challenge.
- `tests/` — 150+ tests: published vectors, independent KATs, round-trips, security invariants,
  fail-closed edge cases, tamper-aborts-pre-key, offline-grind asymmetry, plus jsdom render +
  axe-core accessibility + runner interaction tests.

**Accessibility & mobile:** WCAG 2.1 AA — state is conveyed by icon + text + color (never color
alone), all controls are keyboard-operable with focus rings, inputs are labeled, contrast is AA
in both light and dark themes, and `prefers-reduced-motion` is respected. The layout stacks
below 640px.

---

*Part of the Crypto Lab suite. This build produces the demo logic, UI, and content; a separate
standardization pass owns the shared header and footer.*

## Deployment examples

Apple documents [SRP in iCloud Keychain escrow recovery](https://support.apple.com/en-ae/guide/security/sec3e341e75d/web) to verify the iCloud security code. [RFC 5054](https://www.rfc-editor.org/rfc/rfc5054.html#appendix-A) lists the TLS-SRP cipher suites. The [Thread commissioning white paper, p. 10](https://www.threadgroup.org/Portals/0/documents/support/CommissioningWhitePaper_658_2.pdf#page=10) specifies EC J-PAKE over P-256. The J-PAKE panel here uses a 3072-bit finite-field group.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Survey of PAKE protocols.** F. Hao, P. C. van Oorschot. SoK: Password-Authenticated Key Exchange – Theory, Practice, Standardization and Real-World Lessons. ACM Asia Conference on Computer and Communications Security (ASIA CCS), 2022. [doi:10.1145/3488932.3523256](https://doi.org/10.1145/3488932.3523256). Reviews three decades of PAKE research since the 1992 Encrypted Key Exchange, with a taxonomy of protocols, a performance comparison and lessons from real deployments such as Wi-Fi; read it beside the lab’s taxonomy matrix.
- **Origin of the augmented PAKE.** S. M. Bellovin, M. Merritt. Augmented Encrypted Key Exchange: A Password-Based Protocol Secure Against Dictionary Attacks and Password File Compromise. ACM Conference on Computer and Communications Security (CCS), 1993. [doi:10.1145/168588.168618](https://doi.org/10.1145/168588.168618). Changes EKE so the host stores a one-way verifier instead of the password: whoever steals that file can pose as the host to the user and run dictionary attacks, but cannot log in as the user, the trade-off that the lab’s SRP server-breach panel shows.
- **SRP reference profile.** D. Taylor, T. Wu, N. Mavrogiannopoulos, T. Perrin. Using the Secure Remote Password (SRP) Protocol for TLS Authentication. RFC 5054, 2007. [doi:10.17487/RFC5054](https://doi.org/10.17487/RFC5054). The published TLS-SRP profile for comparison with the lab’s separately identified stand-alone profile.
- **J-PAKE specification.** F. Hao (ed.). J-PAKE: Password-Authenticated Key Exchange by Juggling. RFC 8236, 2017. [doi:10.17487/RFC8236](https://doi.org/10.17487/RFC8236). The published J-PAKE protocol specification, with its editor attribution.
- **Dragonfly specification.** D. Harkins (ed.). Dragonfly Key Exchange. RFC 7664, 2015. [doi:10.17487/RFC7664](https://doi.org/10.17487/RFC7664). The published Dragonfly protocol reference, with its editor attribution.
- **Dragonblood side-channel attack on Dragonfly.** M. Vanhoef, E. Ronen. Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd. IEEE Symposium on Security and Privacy (S&P), 2020. [doi:10.1109/sp40000.2020.00031](https://doi.org/10.1109/sp40000.2020.00031). Finds timing leaks in WPA3 and EAP-pwd implementations and side-channel attacks on Dragonfly’s password encoding (its hash-to-curve step), and works out what it costs to brute-force the password from the leaked information: the leak behind the Dragonblood panel and the Challenge.
- **Original OPAQUE paper.** S. Jarecki, H. Krawczyk, J. Xu. OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-computation Attacks. Advances in Cryptology – EUROCRYPT 2018, 2018. [doi:10.1007/978-3-319-78372-7_15](https://doi.org/10.1007/978-3-319-78372-7_15). Introduces OPAQUE, an asymmetric PAKE built to resist pre-computation attacks, to set beside the per-user offline grind against a stolen SRP verifier in this lab; RFC 9807, the next entry, specifies it.
- **OPAQUE comparison.** D. Bourdrez, H. Krawczyk, K. Lewi, C. A. Wood. The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol. RFC 9807, 2025. [doi:10.17487/RFC9807](https://doi.org/10.17487/RFC9807). The protocol specification for the separate OPAQUE comparison entry.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [SPAKE Gate](https://systemslibrarian.github.io/crypto-lab-spake-gate/)
- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
