// The PAKE family property matrix. Data only — the UI renders it. The OPAQUE row is
// a REFERENCE (this lab does not rebuild OPAQUE) and carries the deep link to the
// sibling lab. `constructionFamily` is a per-row field so a future PQ-PAKE row's
// different shape (KEM-EKE / OPRF) is visible in the matrix, not hidden (see the
// extension seam). All standardization claims are per-row so each reads accurately.

export type PakeKind = "balanced" | "augmented" | "augmented (aPAKE)";
export type ConstructionFamily = "DH-group" | "KEM-EKE" | "OPRF + credential recovery + AKE";

export interface TaxonomyRow {
  readonly id: string;
  readonly name: string;
  readonly kind: PakeKind;
  /** what the server stores (the balanced-vs-augmented crux). */
  readonly serverStored: string;
  readonly rounds: string;
  readonly quantumResistant: boolean;
  readonly constructionFamily: ConstructionFamily;
  readonly standardization: string;
  /**
   * What THIS lab's engine actually runs, stated beside the standard so the tab
   * never implies the panel is a literal reproduction of the RFC/draft. Absent on
   * reference-only rows (OPAQUE), which run nothing here.
   */
  readonly profile?: string;
  readonly deployment: string;
  /** one-line "reach for it when…". */
  readonly reachFor: string;
  readonly reference?: boolean;
  readonly deepLink?: { href: string; label: string };
  readonly notes?: string;
}

export const TAXONOMY: TaxonomyRow[] = [
  {
    id: "srp6a",
    name: "SRP-6a",
    kind: "augmented",
    serverStored: "simulated server record: user identity, salt, and verifier v = g^x. The browser demo keeps the registered password separately.",
    rounds: "2 (client hello / server hello, then mutual proof)",
    quantumResistant: false,
    constructionFamily: "DH-group",
    standardization:
      "RFC 5054 (Informational) — its k = H(N | PAD(g)) is the SRP-6a arithmetic this lab runs; RFC 2945 (Proposed Standard) is the earlier SRP-3 with SHA_Interleave",
    profile:
      "This panel runs the PAKE-Gate Track-2 profile: RFC 5054 arithmetic (vector-tested), with a custom 4096-bit/SHA-256 construction for K, M1 and M2 — not an RFC-specified K/M1/M2.",
    deployment: "iCloud Keychain escrow recovery (SRP); TLS-SRP cipher suites (RFC 5054)",
    reachFor:
      "an augmented PAKE with wide deployment history where the server must not hold the password.",
    notes:
      "Exposure of a valid SRP verifier compromises the server role for that user and permits per-user offline guessing. The verifier alone does not let someone authenticate as the client to the legitimate server. See RFC 5054 §§3.3–3.4.",
  },
  {
    id: "jpake",
    name: "J-PAKE",
    kind: "balanced",
    serverStored:
      "no augmented verifier record — but BOTH peers still hold the shared password/credential",
    rounds: "2 rounds + key confirmation",
    quantumResistant: false,
    constructionFamily: "DH-group",
    standardization: "RFC 8236 (Informational), Schnorr NIZK per RFC 8235; ISO/IEC 11770-4",
    profile:
      "This panel runs a PAKE-Gate profile: RFC 8236 algebra with a pinned 3072-bit MODP group, password-to-scalar mapping, HKDF and confirmation encoding. For browser performance, live ephemeral exponents and Schnorr nonces use a uniform 384-bit window rather than RFC 8236's full subgroup intervals; deterministic local KATs validate the arithmetic, not that live sampling distribution.",
    deployment: "Thread commissioning (EC J-PAKE over P-256); Pale Moon Sync; Firefox Sync 1.1 (retired 2015). This lab uses a 3072-bit finite-field group.",
    reachFor:
      "a symmetric/balanced setting (two peers, same secret) with no asymmetric verifier database.",
    notes:
      "Balanced ≠ 'nothing stored': compromise of a peer's secret storage can expose the password directly.",
  },
  {
    id: "cpace",
    name: "CPace",
    kind: "balanced",
    serverStored:
      "no augmented verifier record — both peers hold the shared password (balanced)",
    rounds: "1 round (+ pinned confirmation)",
    quantumResistant: false,
    constructionFamily: "DH-group",
    standardization:
      "draft-irtf-cfrg-cpace-21 — an ACTIVE CFRG Internet-Draft (intended Informational RFC); NOT yet an RFC (never 'RFC 9836')",
    profile:
      "This panel runs the draft-21 CPace-ristretto255-SHA-512 core (matched byte-for-byte to the published vectors through ISK) plus a pinned §10.4-style confirmation the draft leaves open.",
    deployment: "Balanced PAKE selected by the CFRG for use in IETF protocols; reference implementations exist",
    reachFor:
      "a balanced PAKE for peers that share a password and an application with a defined confirmation profile.",
    notes: "Password-and-context-derived generator + ephemeral DH + transcript-bound ISK.",
  },
  {
    id: "dragonfly",
    name: "Dragonfly / SAE",
    kind: "balanced",
    serverStored:
      "balanced — both peers hold an identical password representation; a stolen SALTED database still permits impersonation (RFC 7664 §4)",
    rounds: "2 exchanges after PE derivation: Commit, then Confirm",
    quantumResistant: false,
    constructionFamily: "DH-group",
    standardization: "RFC 7664 (Informational); IEEE 802.11 SAE builds 802.11 framing on top",
    profile:
      "This panel runs a PAKE-Gate profile DERIVED from RFC 7664, not a literal reproduction: the identity encoding, y-parity source and KDF label deviate from §3.2.1 (documented in the vector provenance).",
    deployment: "WPA3 personal (SAE)",
    reachFor:
      "network access authentication where the two peers share one secret; the family behind WPA3.",
    notes:
      "Hunting-and-pecking password mapping is the surface Dragonblood (2019) attacked via iteration-count timing / cache side-channels.",
  },
  {
    id: "opaque",
    name: "OPAQUE",
    kind: "augmented (aPAKE)",
    serverStored:
      "RegistrationRecord {client_public_key, masking_key, envelope}; the server also needs access to OPRF and server key material",
    rounds: "registration request / response / record; login KE1 / KE2 / KE3",
    quantumResistant: false,
    constructionFamily: "OPRF + credential recovery + AKE",
    standardization: "RFC 9807 (Informational, July 2025)",
    deployment: "WhatsApp (end-to-end encrypted backups); facebook/opaque-ke reference impl",
    reachFor:
      "an augmented PAKE that hides the password from the server and resists password precomputation. RFC 9807 instantiates the authenticated key exchange with 3DH. Protect the OPRF secret as well as the registration records. Exposure of both permits offline password guessing even if the 3DH private key stays protected.",
    reference: true,
    deepLink: {
      href: "https://systemslibrarian.github.io/crypto-lab-opaque-gate/",
      label: "Take the next step → OPAQUE Gate",
    },
    notes:
      "A registration record and the matching OPRF secret enable offline password guessing in the single-server profile even when the server’s 3DH private key remains protected. An unpredictable OPRF secret protects against reusable precomputation. Key stretching raises the cost per guess.",
  },
];

/** The three distinct breach economics the offline-grind simulator teaches. */
export const BREACH_ECONOMICS = {
  balancedTranscript:
    "Passive balanced-PAKE transcript (correctly executed): gives a passive attacker NO direct offline password test — guesses must go online.",
  srpVerifier:
    "Stolen SRP verifier: permits per-user offline password guessing and compromises the server role while the record remains valid. This exercise demonstrates only the guessing risk.",
  opaqueServer:
    "In single-server OPAQUE, a registration record and the matching OPRF secret enable offline password guessing even when the server’s 3DH private key remains protected. The server’s 3DH key protects a separate authentication function. An unpredictable OPRF secret protects against reusable precomputation, and key stretching raises the cost per guess.",
} as const;
