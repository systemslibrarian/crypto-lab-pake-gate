// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { BREACH_ECONOMICS, TAXONOMY } from "../src/pake/taxonomy";
import { TabView } from "../src/ui/tabView";

function row(id: string) {
  const found = TAXONOMY.find((candidate) => candidate.id === id);
  expect(found).toBeDefined();
  return found!;
}

describe("catalog claim boundaries", () => {
  it("discloses the browser controller's retained SRP teaching state", () => {
    const view = new TabView("srp6a", { startDeep: true });
    const explanation = Array.from(view.root.querySelectorAll(".explainer__what")).map(
      (paragraph) => paragraph.textContent,
    ).join(" ");
    expect(explanation).toContain(
      "single-page teaching controller separately retains the password you registered",
    );
    expect(explanation).toContain(
      "simulated server record contains the user identity, salt, and verifier",
    );
  });

  it("labels Dragonfly operations and its two exchanges accurately", () => {
    expect(row("dragonfly").rounds).toBe("2 exchanges after PE derivation: Commit, then Confirm");
    const view = new TabView("dragonfly", { startDeep: true });
    const step = Array.from(view.root.querySelectorAll<HTMLButtonElement>("button"))
      .find((candidate) => candidate.textContent === "Step ▸");
    expect(step?.title).toContain("protocol operation");
    expect(step?.title).toContain("local computation");
  });

  it("states the J-PAKE sampler and deterministic-vector limits", () => {
    expect(row("jpake").profile).toContain("uniform 384-bit window");
    expect(row("jpake").profile).toContain("rather than RFC 8236's full subgroup intervals");
    expect(row("jpake").profile).toContain("not that live sampling distribution");
    const provenance = readFileSync(resolve("tests/vectors/README.md"), "utf8");
    expect(provenance).toContain("does **not** test the live sampler's");
    expect(provenance).toContain("not RFC 8236's full subgroup");
  });

  it("separates OPAQUE records, phases, and full server compromise", () => {
    const opaque = row("opaque");
    expect(opaque.serverStored).toContain("client_public_key, masking_key, envelope");
    expect(opaque.serverStored).toContain("OPRF and server key material");
    expect(opaque.rounds).toContain("registration request / response / record");
    expect(opaque.rounds).toContain("login KE1 / KE2 / KE3");
    for (const claim of [opaque.notes, BREACH_ECONOMICS.opaqueServer]) {
      expect(claim).toContain("matching OPRF secret");
      expect(claim).toContain("even when the server’s 3DH private key remains protected");
    }
  });

  it("locks the patched minimatch dependency", () => {
    const lock = JSON.parse(
      readFileSync(resolve("package-lock.json"), "utf8"),
    ) as { packages: Record<string, { version?: string }> };
    const version = lock.packages["node_modules/minimatch"]?.version;
    expect(version).toBeDefined();
    const parsed = /^(\d+)\.(\d+)\.(\d+)/.exec(version!);
    expect(parsed).not.toBeNull();
    const major = Number(parsed![1]);
    const minor = Number(parsed![2]);
    const patch = Number(parsed![3]);
    expect(major > 11 || (major === 11 && (minor > 0 || patch >= 1))).toBe(true);
  });
});
