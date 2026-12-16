// In-context glossary. One plain sentence per notation symbol actually on screen,
// so a newcomer meeting g^a / a scalar / a verifier / a NIZK for the first time has
// an anchor without the labels being dumbed down. Definitions are attached where the
// symbol appears (scratchpad rows), surfaced on hover AND keyboard focus.

export interface GlossaryEntry {
  /** short human title shown as the tooltip heading. */
  readonly title: string;
  /** one-sentence, plain-language definition. */
  readonly text: string;
}

export const GLOSSARY: Record<string, GlossaryEntry> = {
  scalar: {
    title: "scalar",
    text: "Just a big secret number. Multiplying a group element by a scalar is the one-way 'lock' step: easy to do, effectively impossible to undo without the number.",
  },
  gpow: {
    title: "public group value",
    text: "A public group element. The protocol determines how the peers compute and use it.",
  },
  srpClientShare: {
    title: "A — the SRP client share",
    text: "The client computes A = g^a mod N. Recovering the private exponent a from A is a discrete-log problem in this group.",
  },
  srpServerShare: {
    title: "B — the SRP server share",
    text: "The server computes B = (k·v + g^b) mod N. The public share includes the stored verifier term k·v, while the private exponent b stays on the server.",
  },
  passwordScalar: {
    title: "x — the password-derived scalar",
    text: "The client uses the salt, identity and password to derive x. It uses x to account for the verifier term in the server share.",
  },
  nonce: {
    title: "private nonce",
    text: "A private random exponent sampled for this run. It changes the public share with high probability. The protocol's confirmation also checks the key derived from this exchange.",
  },
  verifier: {
    title: "verifier v",
    text: "A one-way fingerprint of the password the server stores instead of the password. It can CHECK a login but can't be turned back into the password without an offline guessing attack.",
  },
  salt: {
    title: "salt",
    text: "A public random value mixed in before hashing the password, so two users with the same password get different stored records and precomputed 'rainbow' tables don't apply.",
  },
  premaster: {
    title: "premaster secret S",
    text: "The raw shared secret both sides compute independently. It never crosses the wire; the actual session key is hashed from it.",
  },
  nizk: {
    title: "Schnorr NIZK proof",
    text: "A zero-knowledge proof: 'I know the secret exponent behind this public value' — convincing to check, but revealing nothing about the exponent itself.",
  },
  confirmtag: {
    title: "confirmation tag",
    text: "A MAC computed from the derived key. Each side sends one so the other can verify 'we really did land on the same key' before trusting it.",
  },
  huntpeck: {
    title: "hunting-and-pecking",
    text: "The loop keeps the first valid password-derived curve point and runs at least 40 iterations in this profile. The local count is sensitive because the work depends on the password.",
  },
  isk: {
    title: "intermediate session key (ISK)",
    text: "The private output of CPace. Give it to the application’s key derivation function as secret input. Keep it off the wire and out of logs.",
  },
  sessionkey: {
    title: "session key",
    text: "Secret key material for a session. Both peers derive the same value in a successful exchange.",
  },
};

export function glossaryTip(term: string | undefined): GlossaryEntry | undefined {
  return term ? GLOSSARY[term] : undefined;
}
