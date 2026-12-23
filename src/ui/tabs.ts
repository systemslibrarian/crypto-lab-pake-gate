// The four-tab surface (SRP-6a · J-PAKE · CPace · Dragonfly). The tab list is the shared
// exhibit strip: one numbered cell per tab, two columns on a phone. Each tab lazily builds its TabView once.
// The fifth and last tab is the student Challenge. Its panel is mounted once, the first
// time it opens, and it is only hidden afterwards, so a student's program is never lost.

import { el } from "./dom.ts";
import type { ProtocolId } from "./model.ts";
import { TabView } from "./tabView.ts";
import { renderTaxonomyPanel } from "./taxonomyPanel.ts";

type TabId = ProtocolId | "challenge";

interface TabDef {
  readonly id: TabId;
  readonly label: string;
}

const TABS: TabDef[] = [
  { id: "srp6a", label: "SRP-6a" },
  { id: "jpake", label: "J-PAKE" },
  { id: "cpace", label: "CPace" },
  { id: "dragonfly", label: "Dragonfly" },
  { id: "challenge", label: "Challenge" },
];

/** The Challenge link and two older names for it. A shared program (#share=…) opens the tab as well. */
const CHALLENGE_HASHES = ["#challenge", "#student-adversary", "#attack-challenge"];
const isShareLink = (): boolean => location.hash.startsWith("#share=");
const isChallengeLink = (): boolean => isShareLink() || CHALLENGE_HASHES.includes(location.hash);

export interface AppOptions {
  /** Fills the Challenge panel. It is called once, when the Challenge tab opens for the first time. */
  readonly mountChallenge?: (panel: HTMLElement) => void;
}

export function mountApp(root: HTMLElement, options: AppOptions = {}): void {
  const app = el("div", { class: "app" });

  const intro = el("section", { class: "intro" }, [
    el("header", { class: "cl-hero" }, [
      el("div", { class: "cl-hero-main" }, [
        el("h1", { class: "cl-hero-title", text: "PAKE Gate" }),
        el("p", { class: "cl-hero-sub", text: "PAKE · SRP-6a · J-PAKE · CPace · Dragonfly" }),
        el("p", {
          class: "cl-hero-desc",
          text: "Run four password-authenticated key exchanges for real in your browser and watch each side derive a session key without ever sending the password itself. A passive transcript gives no direct offline password test; compromised server storage is a separate, protocol-specific question.",
        }),
      ]),
      el("aside", { class: "cl-hero-why", "aria-label": "Why it matters" }, [
        el("span", { class: "cl-hero-why-label", text: "WHY IT MATTERS" }),
        el("p", {
          class: "cl-hero-why-text",
          text: "A PAKE does more than hash and send a password. A passive transcript does not give an eavesdropper a direct offline password test. A server breach is different: a stolen SRP verifier supports per-user offline password guessing and can let someone impersonate the server to that user. A balanced PAKE has no separate server verifier. It still depends on protecting the shared password. Compare that difference below before choosing a design.",
        }),
      ]),
    ]),
    el("aside", { class: "challenge-callout", "aria-label": "Student challenge" }, [
      el("a", { href: "#challenge", text: "🎯 Challenge — write your own attack in Python and measure it →" }),
    ]),
    el("p", { class: "intro__how" }, [
      el("strong", { text: "Start here: " }),
      "the lab opens on ",
      el("em", { text: "SRP-6a" }),
      " with a classroom password already registered. To use a different made-up password, enter it and choose ",
      el("em", { text: "Register SRP credential" }),
      " before pressing ",
      el("em", { text: "Honest run" }),
      ". When the entered password matches the registration, both peers confirm the key. The ",
      el("em", { text: "Wrong password" }),
      " button tries a different password for one run using the same registration. Press ",
      el("em", { text: "Go deeper" }),
      " to reveal the full notation, the tamper / observer / breach panels, and the other three protocols. ",
      el("em", { text: "Step ▸" }),
      " advances one protocol operation. A message appears on the Wire only when a peer sends it. Other steps are local calculations or checks.",
    ]),
    el("ul", { class: "legend", "aria-label": "how to read the split view" }, [
      el("li", { class: "legend__item" }, [el("b", { text: "Left & Right — " }), "each peer's private scratchpad: secrets that never touch the wire."]),
      el("li", { class: "legend__item" }, [el("b", { text: "Center — the Wire: " }), "simulated message fields visible to an observer. Both peers run on this page."]),
      el("li", { class: "legend__item" }, [el("b", { text: "Below — the key: " }), "each side's derived session key, shown as a short fingerprint; it lights green only when both match and confirm."]),
    ]),
  ]);
  app.append(intro);

  // The exhibit strip. It keeps the class "tabs", which the browser tests use.
  const tablist = el("div", { class: "tabs exhibit-strip", role: "tablist", "aria-label": "PAKE protocols and Challenge" });
  const panelHost = el("div", { class: "tabs__panels" });
  // Guided default: only the first protocol (SRP-6a) is available. The other three
  // stay gated behind a "Go deeper" reveal so a newcomer meets one handshake, not
  // four dense peer tabs at once. Clicking "Go deeper" inside SRP unlocks them.
  const gateNote = el("p", { class: "tabs__gate", role: "note" }, [
    "Starting with ",
    el("strong", { text: "SRP-6a" }),
    ". The other three protocols unlock when you press ",
    el("em", { text: "Go deeper" }),
    " below.",
  ]);
  app.append(tablist, gateNote, panelHost);

  const views = new Map<ProtocolId, TabView>();
  const buttons = new Map<TabId, HTMLButtonElement>();
  const panels = new Map<TabId, HTMLElement>();
  let selectedPanel: HTMLElement | undefined;
  let unlocked = false;
  const challenge = el("div", { id: "challenge" });
  let challengeMounted = false;

  const GATED: TabId[] = ["jpake", "cpace", "dragonfly"];

  const applyGate = (): void => {
    for (const id of GATED) {
      const btn = buttons.get(id);
      if (!btn) continue;
      btn.disabled = !unlocked;
      btn.setAttribute("aria-disabled", String(!unlocked));
      btn.title = unlocked ? "" : "Press “Go deeper” in the SRP-6a tab to unlock the other protocols";
    }
    gateNote.hidden = unlocked || selectedPanel === panels.get("challenge");
  };

  const unlock = (): void => {
    if (unlocked) return;
    unlocked = true;
    applyGate();
  };

  const hideSelectedPanel = (): void => {
    if (!selectedPanel) return;
    selectedPanel.hidden = true;
    // The Challenge stays in the page: taking it out would stop Python and lose the program.
    if (selectedPanel !== panels.get("challenge")) selectedPanel.replaceChildren();
  };

  const showChallenge = (): void => {
    hideSelectedPanel();
    selectedPanel = panels.get("challenge")!;
    selectedPanel.hidden = false;
    applyGate();
    if (challengeMounted) return;
    challengeMounted = true;
    options.mountChallenge?.(challenge);
  };

  const select = (id: TabId): void => {
    if (!unlocked && GATED.includes(id)) return; // gated: ignore
    for (const [pid, btn] of buttons) {
      const on = pid === id;
      btn.classList.toggle("is-active", on);
      btn.setAttribute("aria-selected", String(on));
      btn.tabIndex = on ? 0 : -1;
    }
    if (id === "challenge") {
      if (selectedPanel !== panels.get(id)) showChallenge();
      return;
    }
    let view = views.get(id);
    if (!view) {
      // A gated protocol can only ever be reached after unlock, so it opens directly
      // in deep mode; SRP opens in the guided simple view.
      view = new TabView(id, { startDeep: unlocked && id !== "srp6a" });
      view.onGoDeeper = unlock;
      views.set(id, view);
    }
    const panel = panels.get(id)!;
    if (selectedPanel !== panel) {
      hideSelectedPanel();
      panel.append(view.root);
      panel.hidden = false;
      selectedPanel = panel;
      applyGate();
    }
  };

  /** Open a tab by hand. The Challenge puts #challenge into the address, and any other tab takes it out. */
  const openTab = (id: TabId): void => {
    select(id);
    const plain = `${location.pathname}${location.search}`;
    if (id === "challenge") {
      if (location.hash !== "#challenge") history.replaceState(null, "", `${plain}#challenge`);
    } else if (isChallengeLink()) {
      history.replaceState(null, "", plain);
    }
  };

  /** Open the Challenge when the address asks for it. The older names become #challenge. */
  const openFromAddress = (): boolean => {
    if (!isChallengeLink()) return false;
    if (!isShareLink() && location.hash !== "#challenge") {
      history.replaceState(null, "", `${location.pathname}${location.search}#challenge`);
    }
    select("challenge");
    // The panel scrolls to itself for a share link.
    if (!isShareLink()) requestAnimationFrame(() => challenge.scrollIntoView({ block: "start" }));
    return true;
  };

  TABS.forEach((t, i) => {
    const btn = el("button", {
      type: "button",
      class: "tab exhibit-strip-item",
      role: "tab",
      id: `tab-${t.id}`,
      "aria-selected": "false",
      "aria-controls": `panel-${t.id}`,
      tabindex: "-1",
    }, [
      // The number is hidden from screen readers, so each tab is named by its title alone.
      el("span", { class: "exhibit-strip-num", "aria-hidden": "true", text: String(i + 1).padStart(2, "0") }),
      ` ${t.label}`,
    ]) as HTMLButtonElement;
    btn.addEventListener("click", () => {
      openTab(t.id);
      // A click also brings the panel's top to just under the sticky top bar (its scroll-margin-top).
      panels.get(t.id)?.scrollIntoView?.({ block: "start" });
    });
    btn.addEventListener("keydown", (e) => {
      if (e.key === "Home" || e.key === "End") {
        // The first and the last tab are never locked.
        e.preventDefault();
        const next = TABS[e.key === "Home" ? 0 : TABS.length - 1]!;
        buttons.get(next.id)?.focus();
        openTab(next.id);
      } else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const dir = e.key === "ArrowRight" ? 1 : -1;
        // Skip gated tabs while locked.
        let step = 1;
        let next = TABS[(i + dir + TABS.length) % TABS.length]!;
        while (!unlocked && GATED.includes(next.id) && step < TABS.length) {
          step++;
          next = TABS[(i + dir * step + TABS.length * step) % TABS.length]!;
        }
        buttons.get(next.id)?.focus();
        openTab(next.id);
      }
    });
    buttons.set(t.id, btn);
    tablist.append(btn);
    const panel = el("div", {
      id: `panel-${t.id}`,
      role: "tabpanel",
      "aria-labelledby": btn.id,
      tabindex: "0",
      hidden: true,
    });
    if (t.id === "challenge") panel.append(challenge);
    panels.set(t.id, panel);
    panelHost.append(panel);
  });

  applyGate();

  app.append(renderTaxonomyPanel());

  app.append(
    el("section", { class: "seam" }, [
      el("h2", { class: "seam__title", text: "The post-quantum seam" }),
      el("p", { class: "seam__text", text: "These four runnable PAKEs use classical group arithmetic. Quantum computers already exist. A fault-tolerant machine can still be too small or slow to undermine these groups at real key sizes. That practical capability would mark Q-Day for the affected protocol. Post-quantum PAKE research takes several approaches: some combine a KEM with a password-based EKE-style step; others build the exchange directly from lattice problems or use lattice-based proof machinery. A post-quantum KEM alone is not a PAKE. The KEM + password interface reserved in this code supports only one proposed design family and is not implemented." }),
      el("div", { class: "taxonomy__scroll", tabindex: "0", role: "region", "aria-label": "Post-quantum PAKE research families (scrollable)" }, [
        el("table", { class: "matrix" }, [
          el("caption", { text: "Research families, not standardized or implemented PAKEs in this lab" }),
          el("thead", {}, [el("tr", {}, [
            el("th", { scope: "col", text: "Approach" }),
            el("th", { scope: "col", text: "How the password enters" }),
            el("th", { scope: "col", text: "Question to check" }),
          ])]),
          el("tbody", {}, [
            el("tr", {}, [el("th", { scope: "row", text: "KEM + EKE-style wrapper" }), el("td", { text: "Password masks or encrypts an exchange element." }), el("td", { text: "Can the public-key format or a malicious message test a password offline?" })]),
            el("tr", {}, [el("th", { scope: "row", text: "Direct lattice / reconciliation" }), el("td", { text: "Password influences the lattice-based exchange and reconciliation." }), el("td", { text: "What is proven about guesses, key agreement, and leaked reconciliation signals?" })]),
            el("tr", {}, [el("th", { scope: "row", text: "Lattice proof-based design" }), el("td", { text: "Password is checked within a protocol using additional proof machinery." }), el("td", { text: "Which proof model, server-compromise model, and side channels are covered?" })]),
          ]),
        ]),
      ]),
      el("p", { class: "seam__text" }, ["Based on ", el("a", { href: "https://eprint.iacr.org/2025/119", target: "_blank", rel: "noopener noreferrer", text: "Alnahawi et al., SoK: PQC PAKEs (revised 11 September 2026)" }), ". This maps research directions, not a performance ranking, implementation, or standardization claim."]),
      el("p", { class: "seam__text", text: "Research update, 13 October 2026: a post-quantum KEM plus a password wrapper is not by itself a quantum security guarantee. A preprint revised 9 October shows that EKE/OEKE can lose universal composability (security when composed with other protocols) under quantum access to idealized symmetric primitives, while certain game-based guarantees still hold. This is a model-conditional theoretical result, not a practical break of the classical engines above." }),
      el("p", { class: "seam__text" }, [
        el("a", { href: "https://eprint.iacr.org/2026/2280", target: "_blank", rel: "noreferrer", text: "Bartusek and Januzelli — Natural Barriers to Quantum Extraction (preprint)" }),
        " · ",
        el("a", { href: "https://mailarchive.ietf.org/arch/msg/cfrg/wCtFcJB8X3IhmA20mYTLyy-TnqU/", target: "_blank", rel: "noreferrer", text: "Author’s CFRG disclosure, 12 October 2026" }),
        ". The disclosure reports no concrete OQUAKE attack currently known. Any future PQ-PAKE implementation needs a construction-specific security argument in the intended model.",
      ]),
    ]),
  );

  root.replaceChildren(app);
  if (!openFromAddress()) select("srp6a");
  window.addEventListener("hashchange", openFromAddress);
}
