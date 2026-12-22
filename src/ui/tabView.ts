// A single protocol tab: shared split view (peers / wire / keys) + password controls,
// scripted launchers, the curated tamper menu, and the attacker / breach / dragonblood
// auxiliary panels.

import { makePassword, srpRegister } from "../pake/factories.ts";
import type { Password, WireMsg } from "../pake/types.ts";
import type { SrpVerifierRecord } from "../pake/srp6a.ts";
import { button, clear, el, labeledInput } from "./dom.ts";
import {
  DEMO_ID_A,
  DEMO_ID_B,
  type ProtocolId,
  type Runner,
  type TamperOp,
  type WireCard,
} from "./model.ts";
import { SrpRunner } from "./runners/srpRunner.ts";
import { JPakeRunner } from "./runners/jpakeRunner.ts";
import { CPaceRunner } from "./runners/cpaceRunner.ts";
import { DragonflyRunner } from "./runners/dragonflyRunner.ts";
import { renderPeerPanel } from "./peerPanel.ts";
import { renderWirePanel } from "./wirePanel.ts";
import { renderKeyPanel, type KeyPanelState } from "./keyPanel.ts";
import { launchersFor, type LauncherId } from "./launchers.ts";
import {
  renderObserverPanel,
  renderSrpBreachPanel,
  renderBalancedBreachNote,
} from "./attacker.ts";
import { renderDragonbloodPanel } from "./dragonbloodPanel.ts";
import { TAXONOMY } from "../pake/taxonomy.ts";

const ID_A = DEMO_ID_A;
const ID_B = DEMO_ID_B;

// Per-tab "what you are actually watching here" — the concrete demonstration, not the
// abstract definition (that lives in the taxonomy matrix below the tabs).
const DEMONSTRATES: Record<ProtocolId, string> = {
  srp6a:
    "The simulated server record contains the user identity, salt, and verifier. This single-page teaching controller separately retains the password you registered to run the client and audit the demo. Watch the exchange end in a mutually confirmed key. A stolen verifier can let someone impersonate the SRP server to that user while the record remains valid. It also allows offline password guessing. The “Server breach” exercise covers the guessing risk.",
  jpake:
    "In Round 1 the peers each send two public group elements and a zero-knowledge proof for each exponent. Round 2 uses the password to form a new element on each side. The peers keep their shared password and store no verifier. The lab then verifies a confirmation tag in each direction.",
  cpace:
    "CPace derives a generator from the password and session context for a one-round Diffie–Hellman exchange. Its intermediate session key binds the session identifier, shared point, both public shares and their associated data. The lab then sends and verifies separate confirmation tags.",
  dragonfly:
    "The family behind WPA3’s SAE: the password is mapped to a curve point by “hunting and pecking.” That search loop is exactly what the Dragonblood attack timed — open the Dragonblood panel to see the leak, and why the honest run uses a minimum-iteration derivation.",
};

const TRY_HINT: Record<ProtocolId, string> = {
  srp6a: "Type a password, click Register, then Honest run — both keys match and confirm (green). Try Wrong password to watch it fail (red).",
  jpake: "Click Honest run for matching passwords or Wrong password for a preset mismatch. To test your own pair, type both passwords and use Step.",
  cpace: "Click Honest run for matching passwords or Wrong password for a preset mismatch. To test your own pair, type both passwords and use Step.",
  dragonfly: "Click Honest run → both peers derive the same key from the shared password. Then open the Dragonblood side-channel panel.",
};

type Aux = "none" | "observer" | "breach" | "dragonblood";

export class TabView {
  readonly root: HTMLElement;
  private runner: Runner;
  private cards: WireCard[] = [];
  private wireOnly = false;
  private keyState: KeyPanelState = { reveal: false };
  private armedTamper: TamperOp | null = null;
  private aux: Aux = "none";
  private activeLauncher: LauncherId | null = null;

  // Progressive disclosure. "simple" is the guided Start-here view: plain-language
  // rows, only Honest run + Wrong password, and the observer/tamper/breach/Dragonblood
  // panels gated behind "Go deeper". "deep" reveals the full notation and all panels.
  private depth: "simple" | "deep" = "simple";
  // Index of the most-recently-added card, for the derivation→wire lift animation.
  private newestIndex = -1;
  // "A" | "B" | "client" | "server" that published the newest card — that peer's
  // secret rows pulse their lock to show the secret stayed home while a public value
  // crossed. Cleared after a beat so the pulse is a one-shot, not permanent.
  private publisher: WireCard["msg"]["from"] | null = null;
  private pulseTimer: number | null = null;

  // SRP-only registration state. The server record stores the identity, salt, and verifier; the plaintext it
  // was registered with is kept alongside so the observer audit can scan the wire
  // for the REGISTERED password too, not just the client-entered one (they differ
  // after a wrong-password run).
  private srpRecord: SrpVerifierRecord | null = null;
  private srpRegisteredPw: string | null = null;
  // Scripted wrong-password runs must not rewrite the learner's visible input or
  // registration state. This one-run client credential is deliberately separate.
  private srpClientPasswordOverride: string | null = null;

  // password inputs (values kept live).
  private pwPrimary = "";
  private pwSecondary = "";

  // True when a completed/in-flight run was discarded because a password field
  // changed under it. Drives the "previous result discarded" note; cleared the
  // moment a new run starts.
  private invalidated = false;
  private runInterrupted = false;

  // element handles for partial re-render.
  private stepBtn: HTMLButtonElement | null = null;
  private resetBtn: HTMLButtonElement | null = null;
  private peerLeftHost!: HTMLElement;
  private peerRightHost!: HTMLElement;
  private wireHost!: HTMLElement;
  private keyHost!: HTMLElement;
  private auxHost!: HTMLElement;
  private tamperHost!: HTMLElement;
  private statusHost!: HTMLElement;
  private controlsHost!: HTMLElement;
  private primaryPasswordInput!: HTMLInputElement;

  /** Notified the first time this tab enters "deep" mode, so the tab surface can
      reveal the other three protocols (gated for the newcomer until then). */
  onGoDeeper?: () => void;

  constructor(readonly protocol: ProtocolId, opts?: { startDeep?: boolean }) {
    this.root = el("div", { class: "tabview" });
    if (opts?.startDeep) this.depth = "deep";
    if (protocol === "srp6a") this.pwPrimary = "hunter2";
    this.runner = this.freshRunner();
    this.build();
    this.rerender();
  }

  // --- runner lifecycle ---

  private readyForPasswordAction(): boolean {
    if (this.protocol !== "srp6a" || this.pwPrimary.length > 0) return true;
    this.primaryPasswordInput.focus();
    return false;
  }

  private freshRunner(): Runner {
    const pwA = makePassword(this.pwPrimary || "hunter2");
    const pwB = makePassword((this.pwSecondary || this.pwPrimary) || "hunter2");
    switch (this.protocol) {
      case "srp6a": {
        if (!this.srpRecord) this.srpRegisteredPw = this.pwPrimary;
        const record = this.srpRecord ?? srpRegister(ID_A, makePassword(this.pwPrimary));
        this.srpRecord = record;
        const clientPassword = this.srpClientPasswordOverride ?? this.pwPrimary;
        return new SrpRunner(ID_A, makePassword(clientPassword), record);
      }
      case "jpake":
        return new JPakeRunner(ID_A, ID_B, pwA, pwB);
      case "cpace":
        return new CPaceRunner(ID_A, ID_B, pwA, pwB);
      case "dragonfly":
        return new DragonflyRunner(ID_A, ID_B, pwA, pwB);
    }
  }

  private reset(keepRecord = true): void {
    if (!keepRecord && this.protocol === "srp6a") { this.srpRecord = null; this.srpRegisteredPw = null; }
    this.srpClientPasswordOverride = null;
    this.cards = [];
    this.aux = "none";
    this.activeLauncher = null;
    this.invalidated = false;
    this.runner = this.freshRunner();
    this.runner.setTamper(this.armedTamper);
    this.runInterrupted = false;
    this.rerender();
  }

  private transcript(): WireMsg[] {
    return this.cards.map((c) => c.msg);
  }

  private truePassword(): Password {
    return makePassword(
      this.protocol === "srp6a"
        ? (this.srpRegisteredPw ?? this.pwPrimary)
        : (this.pwPrimary || "hunter2"),
    );
  }

  /** Every credential in play for the run on screen, labeled, for the observer audit. */
  private auditTargets(): { label: string; password: Password }[] {
    if (this.protocol === "srp6a") {
      return [
        { label: "the registered password", password: makePassword(this.srpRegisteredPw ?? this.pwPrimary) },
        { label: "the client-entered password", password: makePassword(this.srpClientPasswordOverride ?? this.pwPrimary) },
      ];
    }
    return [
      { label: "Peer A's password", password: makePassword(this.pwPrimary || "hunter2") },
      { label: "Peer B's password", password: makePassword((this.pwSecondary || this.pwPrimary) || "hunter2") },
    ];
  }

  // --- build static layout ---

  private build(): void {
    this.root.append(this.buildExplainer());
    this.root.append(this.buildControls());

    this.statusHost = el("div", { class: "status", role: "status", "aria-live": "polite" });
    this.root.append(this.statusHost);

    this.tamperHost = el("div", { class: "tamper" });
    this.root.append(this.tamperHost);

    const split = el("div", { class: "split" });
    this.peerLeftHost = el("div", { class: "split__peer" });
    this.wireHost = el("div", { class: "split__wire", role: "region", "aria-label": "the wire (transcript)" });
    this.peerRightHost = el("div", { class: "split__peer" });
    const keyCol = el("aside", { class: "split__keys" });
    this.keyHost = keyCol;
    split.append(this.peerLeftHost, this.wireHost, this.peerRightHost);
    this.root.append(split);
    this.root.append(keyCol);

    this.auxHost = el("div", { class: "aux" });
    this.root.append(this.auxHost);
  }

  private buildExplainer(): HTMLElement {
    const row = TAXONOMY.find((r) => r.id === this.protocol)!;
    const family = row.kind === "balanced" ? "balanced PAKE" : "augmented PAKE";
    const badgeClass = row.kind === "balanced" ? "badge badge--balanced" : "badge badge--augmented";
    return el("section", { class: "explainer", "aria-label": `About ${row.name}` }, [
      el("div", { class: "explainer__head" }, [
        el("h2", { class: "explainer__title", text: row.name }),
        el("span", { class: badgeClass, text: family }),
        el("span", { class: "explainer__std", text: row.standardization }),
      ]),
      el("p", { class: "explainer__what", text: "Both peers run in this browser page. The Wire shows simulated protocol messages. Use a made-up password." }),
      row.profile ? el("p", { class: "explainer__profile", text: row.profile }) : undefined,
      el("p", { class: "explainer__what", text: DEMONSTRATES[this.protocol] }),
      el("p", { class: "explainer__try" }, [
        el("strong", { text: "Try it: " }),
        TRY_HINT[this.protocol],
      ]),
    ]);
  }

  private buildControls(): HTMLElement {
    this.controlsHost = el("div", { class: "controls" });
    this.renderControls();
    return this.controlsHost;
  }

  private renderControls(): void {
    clear(this.controlsHost);

    // Password fields.
    const fields = el("div", { class: "controls__fields" });
    const primaryLabel = this.protocol === "srp6a" ? "Client password" : "Peer A password";
    const passwordHelpId = `${this.protocol}-password-help`;
    const demoWarningId = `${this.protocol}-password-demo-warning`;
    const passwordDescription = `${demoWarningId} ${passwordHelpId}`;
    const p = labeledInput(primaryLabel, {
      id: `${this.protocol}-pw1`,
      type: "text",
      value: this.pwPrimary,
      placeholder: "hunter2",
      autocomplete: "off",
      "aria-describedby": passwordDescription,
    });
    this.primaryPasswordInput = p.input;
    p.input.addEventListener("input", () => { this.pwPrimary = p.input.value; this.invalidateRun(); });
    fields.append(p.wrap);

    if (this.protocol === "srp6a") {
      const reg = button("Register SRP credential", () => {
        if (!this.readyForPasswordAction()) return;
        const password = this.pwPrimary;
        let record: SrpVerifierRecord;
        try {
          record = srpRegister(ID_A, makePassword(password));
        } catch {
          this.renderStatus();
          this.statusHost.append(el("span", {
            id: "srp6a-registration-status",
            class: "status__expect",
            text: "Registration could not finish. The previous registration is still active. Try registering again.",
          }));
          return;
        }
        this.srpRecord = record;
        this.srpRegisteredPw = password;
        try {
          this.reset(true);
          this.statusHost.append(el("span", {
            id: "srp6a-registration-status",
            class: "status__expect",
            text: "SRP credential registered. The handshake is ready. No key is confirmed yet.",
          }));
        } catch {
          this.resetInterruptedRun();
          this.statusHost.replaceChildren(el("span", {
            id: "srp6a-registration-status",
            class: "status__expect",
            text: "The new SRP credential was registered, but the next handshake could not be prepared. No key is confirmed. Start the handshake again.",
          }));
        }
      }, { id: `${this.protocol}-register`, class: "btn--secondary", title: "One-time: derive and store the verifier record" });
      fields.append(el("div", { class: "field field--action" }, [reg]));
    } else {
      const s = labeledInput("Peer B password", {
        id: `${this.protocol}-pw2`,
        type: "text",
        value: this.pwSecondary,
        placeholder: "(same as A)",
        autocomplete: "off",
        "aria-describedby": passwordDescription,
      });
      s.input.addEventListener("input", () => { this.pwSecondary = s.input.value; this.invalidateRun(); });
      fields.append(s.wrap);
    }
    this.controlsHost.append(fields);
    if (this.protocol === "srp6a") {
      this.controlsHost.append(el("p", {
        class: "controls__pw-note",
        id: passwordHelpId,
        text: "This SRP profile normalizes passwords to Unicode NFC before hashing their UTF-8 bytes. A single é and an e followed by a combining acute accent therefore count as the same password.",
      }));
    } else {
      this.controlsHost.append(el("p", {
        class: "controls__pw-note",
        id: passwordHelpId,
        text: "Step uses the entered pair. A blank Peer A uses hunter2, and a blank Peer B follows Peer A. Honest run and Wrong password replace Peer B’s value with a matching or different classroom value.",
      }));
    }

    // Launcher buttons. In the guided "simple" view only Honest run + Wrong password
    // are shown; the observer / tamper / breach / Dragonblood launchers are gated
    // behind "Go deeper" so the core lesson lands before the taxonomy does.
    const SIMPLE_LAUNCHERS = new Set<LauncherId>(["honest", "wrong-password"]);
    const launchers = el("div", { class: "controls__launchers", role: "group", "aria-label": "scripted scenarios" });
    for (const l of launchersFor(this.protocol)) {
      if (this.depth === "simple" && !SIMPLE_LAUNCHERS.has(l.id)) continue;
      const b = button(l.label, () => this.runLauncher(l.id), {
        id: `${this.protocol}-launcher-${l.id}`,
        class: "btn--launcher" + (this.activeLauncher === l.id ? " is-active" : ""),
        title: l.expect,
      });
      launchers.append(b);
    }
    this.controlsHost.append(launchers);

    // Progressive-disclosure toggle.
    const deeper = el("div", { class: "controls__depth" });
    if (this.depth === "simple") {
      deeper.append(
        el("p", { class: "controls__depth-note", text: "Start here: run the honest handshake, then a wrong password. When it clicks, go deeper." }),
        button("Go deeper ▾", () => { this.depth = "deep"; this.onGoDeeper?.(); this.rerender(); }, {
          class: "btn--secondary",
          id: `${this.protocol}-depth`,
          title: "Reveal full notation, the observer / tamper / breach panels, and the other protocols",
        }),
      );
    } else {
      deeper.append(
        button("◂ Back to simple view", () => { this.depth = "simple"; this.aux = "none"; this.rerender(); }, {
          class: "btn--ghost",
          id: `${this.protocol}-depth`,
          title: "Return to the plain-language guided view",
        }),
      );
    }
    this.controlsHost.append(deeper);

    // Stepper + view toggles.
    const stepper = el("div", { class: "controls__stepper" });
    const stepBtn = button("Step ▸", () => this.doStep(), {
      class: "btn--primary",
      disabled: !this.runInterrupted && !this.runner.hasNext(),
      title: "Advance exactly one protocol operation (a wire message or local computation)",
    });
    this.stepBtn = stepBtn;
    const resetBtn = button("Reset", () => {
      try { this.reset(true); } catch { this.resetInterruptedRun(); }
    }, { id: `${this.protocol}-reset`, class: "btn--ghost" });
    const wireToggle = el("label", { class: "toggle" }, [
      (() => {
        const cb = el("input", { type: "checkbox", id: `${this.protocol}-wire-only`, class: "toggle__cb", "aria-label": "Wire only — hide both peer scratchpads" }) as HTMLInputElement;
        cb.checked = this.wireOnly;
        cb.addEventListener("change", () => { this.wireOnly = cb.checked; this.rerender(); });
        return cb;
      })(),
      el("span", { text: "Wire only (hide scratchpads)" }),
    ]);
    this.resetBtn = resetBtn;
    stepper.append(stepBtn, resetBtn, wireToggle);
    this.controlsHost.append(stepper);

    // The password fields are deliberately type="text": this lab displays passwords
    // in the scratchpads as part of the lesson, so masking the input would be
    // theater. The honest move is to say so and steer real credentials away.
    this.controlsHost.append(
      el("p", { class: "controls__pw-note", id: demoWarningId, text: "Demo input — anything typed here is shown on screen by design. Use a throwaway phrase, never a real password." }),
    );
  }

  // --- actions ---

  private addCard(card: WireCard | null): void {
    // A step may return an already-recorded card (e.g. an abort attributed to the
    // message being received). Only append genuinely new cards.
    if (card && !this.cards.includes(card)) {
      this.cards.push(card);
      this.markPublished(card);
    }
  }

  /** Flag the newest card + the peer that sent it so the UI can play the lift +
      lock-pulse (the public value crosses, the secret stays home). One-shot. */
  private markPublished(card: WireCard): void {
    this.newestIndex = this.cards.indexOf(card);
    this.publisher = card.msg.from;
    const senderPanel = this.publisher === "client" || this.publisher === "A"
      ? this.peerLeftHost
      : this.peerRightHost;
    if (this.pulseTimer !== null) window.clearTimeout(this.pulseTimer);
    this.pulseTimer = window.setTimeout(() => {
      this.publisher = null;
      this.pulseTimer = null;
      // Remove the animation without replacing the focused glossary or scratchpad controls.
      senderPanel.querySelector(".scratch--stayed")?.classList.remove("scratch--stayed");
    }, 1400);
  }

  /**
   * A verdict must never outlive the input it was computed from.
   *
   * Editing a password field after a run used to leave the whole result surface
   * intact — the green "✓ Confirmed" pill, the "Key confirmed" badge, both
   * "✓ confirmed" key flags and both fingerprints kept describing a handshake
   * for a password that was no longer in the box. The runner captures the
   * password at construction, so the only honest response to an edit is to
   * throw the run away and say so.
   *
   * Controls are deliberately NOT rebuilt here: `renderControls` recreates the
   * input elements, which would drop focus on every keystroke.
   */
  private invalidateRun(): void {
    const discardedVisibleState =
      this.cards.length > 0 ||
      this.runner.status().kind !== "idle" ||
      this.activeLauncher !== null ||
      this.aux !== "none";
    this.cards = [];
    this.aux = "none";
    this.activeLauncher = null;
    this.newestIndex = -1;
    this.publisher = null;
    if (this.pulseTimer !== null) window.clearTimeout(this.pulseTimer);
    this.pulseTimer = null;
    this.srpClientPasswordOverride = null;
    // An untouched idle runner still captured the constructor defaults. Refresh
    // it silently so a first manual step uses the values now visible in the
    // inputs; show the discard notice only when something had actually run.
    if (discardedVisibleState) this.invalidated = true;
    try {
      this.runner = this.freshRunner();
      this.runner.setTamper(this.armedTamper);
      this.runInterrupted = false;
    } catch {
      this.resetInterruptedRun();
      return;
    }
    for (const b of this.controlsHost.querySelectorAll(".btn--launcher")) {
      b.classList.remove("is-active");
    }
    if (this.stepBtn) this.stepBtn.disabled = !this.runner.hasNext();
    this.renderBody();
  }

  private doStep(): void {
    if (!this.readyForPasswordAction() || (!this.runInterrupted && !this.runner.hasNext())) return;
    const stepHadFocus = document.activeElement === this.stepBtn;
    this.invalidated = false;
    try {
      if (this.runInterrupted) this.runner = this.freshRunner();
      const { card } = this.runner.step();
      this.runInterrupted = false;
      this.addCard(card);
    } catch {
      this.resetInterruptedRun();
      if (stepHadFocus) this.stepBtn?.focus();
      return;
    }
    this.rerender();
    if (stepHadFocus) (this.stepBtn?.disabled ? this.resetBtn : this.stepBtn)?.focus();
  }

  private resetInterruptedRun(): void {
    this.publisher = null;
    this.newestIndex = -1;
    if (this.pulseTimer !== null) window.clearTimeout(this.pulseTimer);
    this.pulseTimer = null;
    this.srpClientPasswordOverride = null;
    this.cards = [];
    this.aux = "none";
    this.activeLauncher = null;
    this.armedTamper = null;
    this.runInterrupted = true;
    this.rerender();
  }

  private runAll(): void {
    let guard = 0;
    this.newestIndex = -1;
    this.publisher = null;
    while (this.runner.hasNext() && guard++ < 64) {
      const { card } = this.runner.step();
      this.addCard(card);
      if (this.runner.status().kind === "aborted") break;
    }
  }

  private runGuided(): void {
    try {
      this.runner = this.freshRunner();
      this.runAll();
      this.runInterrupted = false;
    } catch {
      this.resetInterruptedRun();
    }
  }

  private runLauncher(id: LauncherId): void {
    if (id === "observer") {
      this.activeLauncher = id;
      this.aux = "observer";
      this.rerender();
      return;
    }
    if (!this.readyForPasswordAction()) return;
    this.activeLauncher = id;
    this.invalidated = false;
    switch (id) {
      case "honest": {
        const exact = this.pwPrimary || "hunter2";
        if (this.protocol === "srp6a") {
          // Registration and authentication are separate. Reuse the existing
          // {salt, v} record and submit the exact visible credential.
          this.srpClientPasswordOverride = null;
        } else {
          this.pwPrimary = exact;
          this.pwSecondary = exact;
        }
        this.armedTamper = null;
        this.aux = "none";
        this.cards = [];
        this.runGuided();
        break;
      }
      case "wrong-password": {
        const exact = this.pwPrimary || "hunter2";
        if (this.protocol === "srp6a") {
          // Keep the registered record and visible credential intact. The
          // scripted mismatch exists only as this run's client input.
          const demoPassword = "classroom wrong password";
          this.srpClientPasswordOverride = this.srpRegisteredPw?.normalize("NFC") === demoPassword
            ? `${demoPassword}!`
            : demoPassword;
        } else {
          this.pwPrimary = exact;
          this.pwSecondary = `${exact} — wrong-password demo`;
        }
        this.armedTamper = null;
        this.aux = "none";
        this.cards = [];
        this.runGuided();
        break;
      }
      case "tamper": {
        // Show the curated menu; the user picks an op, then steps/runs.
        this.aux = "none";
        this.rerender();
        return;
      }
      case "breach": {
        this.aux = "breach";
        if (this.protocol === "srp6a" && !this.srpRecord) {
          this.srpRegisteredPw = this.pwPrimary;
          this.srpRecord = srpRegister(ID_A, makePassword(this.srpRegisteredPw));
        }
        break;
      }
      case "dragonblood": {
        this.aux = "dragonblood";
        break;
      }
    }
    this.rerender();
  }

  private armTamper(op: TamperOp | null): void {
    if (!this.readyForPasswordAction()) return;
    this.armedTamper = op;
    this.invalidated = false;
    // arming requires a fresh run so the target step is still ahead.
    this.cards = [];
    this.aux = "none";
    this.runner = this.freshRunner();
    this.runner.setTamper(op);
    if (op) this.runAll();
    this.rerender();
  }

  // --- render ---

  private labelMode(): "plain" | "notation" {
    return this.depth === "simple" ? "plain" : "notation";
  }

  /** left peer is client/A, right peer is server/B — map publisher to a side. */
  private renderPeers(): void {
    const leftFrom = this.protocol === "srp6a" ? "client" : "A";
    const rightFrom = this.protocol === "srp6a" ? "server" : "B";
    const mode = this.labelMode();
    renderPeerPanel(this.peerLeftHost, this.runner.leftPeer(), {
      hideScratch: this.wireOnly,
      labelMode: mode,
      justPublished: this.publisher === leftFrom,
    });
    renderPeerPanel(this.peerRightHost, this.runner.rightPeer(), {
      hideScratch: this.wireOnly,
      labelMode: mode,
      justPublished: this.publisher === rightFrom,
    });
  }

  private rerender(): void {
    const active = document.activeElement;
    const focusId = active && this.controlsHost.contains(active) ? active.id : "";
    this.renderControls();
    this.renderBody();
    if (focusId) this.controlsHost.querySelector<HTMLElement>(`#${CSS.escape(focusId)}`)?.focus();
  }

  /** Everything except the controls row — safe to run while an input has focus. */
  private renderBody(): void {
    this.renderStatus();
    if (this.runInterrupted) {
      for (const host of [this.peerLeftHost, this.peerRightHost, this.wireHost, this.keyHost, this.auxHost, this.tamperHost]) {
        clear(host);
      }
      return;
    }
    this.renderTamperMenu();
    this.renderPeers();
    renderWirePanel(this.wireHost, this.cards, { rawBytes: false, newestIndex: this.newestIndex });
    renderKeyPanel(
      this.keyHost,
      this.runner.leftKey(),
      this.runner.rightKey(),
      this.runner.status(),
      this.keyState,
      () => { this.keyState.reveal = !this.keyState.reveal; this.rerender(); },
    );
    this.renderAux();
  }

  private renderStatus(): void {
    clear(this.statusHost);
    const needsPassword = this.protocol === "srp6a" && this.pwPrimary.length === 0;
    if (this.runInterrupted && !needsPassword) {
      this.statusHost.append(el("span", {
        class: "status__expect",
        text: "Handshake could not finish. No key was confirmed for this attempt. Start the handshake again.",
      }));
      return;
    }
    const st = this.runner.status();
    const next = this.runner.hasNext() ? `Step ${this.runner.nextIndex() + 1} of ${this.runner.totalSteps()} ready.` : "All steps complete.";
    let cls = "status__pill";
    let text = next;
    if (st.kind === "confirmed") { cls += " status__pill--ok"; text = "✓ Confirmed — both peers verified the shared key."; }
    else if (st.kind === "aborted") { cls += " status__pill--alarm"; text = `⚠ Aborted — ${st.message}`; }
    else if (st.kind === "mismatch") { cls += " status__pill--alarm"; text = `⚠ ${st.message}`; }
    if (needsPassword) {
      text = "Enter a client password before registering or running SRP.";
    }
    this.statusHost.append(el("span", { class: cls, text, ...(needsPassword && { id: "srp6a-password-error" }) }));
    if (this.protocol === "srp6a") {
      const help = "srp6a-password-demo-warning srp6a-password-help";
      if (needsPassword) {
        this.primaryPasswordInput.setAttribute("aria-invalid", "true");
        this.primaryPasswordInput.setAttribute("aria-describedby", `srp6a-password-error ${help}`);
      } else {
        this.primaryPasswordInput.removeAttribute("aria-invalid");
        this.primaryPasswordInput.setAttribute("aria-describedby", help);
      }
    }
    if (this.invalidated) {
      this.statusHost.append(
        el("span", {
          class: "status__expect status__expect--stale",
          text: "Password changed — the previous result was discarded. Run it again.",
        }),
      );
    }
    if (this.activeLauncher) {
      const l = launchersFor(this.protocol).find((x) => x.id === this.activeLauncher);
      if (l) this.statusHost.append(el("span", { class: "status__expect", text: `Expected: ${l.expect}` }));
    }
  }

  private renderTamperMenu(): void {
    clear(this.tamperHost);
    if (this.activeLauncher !== "tamper") return;
    const menu = el("div", { class: "tamper__menu", role: "group", "aria-label": "curated tamper operations" }, [
      el("h3", { class: "tamper__title", text: "Active tamper — curated menu" }),
      el("p", { class: "tamper__lead", text: "Each op flips one hex nibble in one field at one step, then delivers it. The documented expected result follows." }),
    ]);
    for (const op of this.runner.tamperMenu()) {
      const active = this.armedTamper?.id === op.id;
      menu.append(
        el("div", { class: "tamper__op" + (active ? " is-active" : "") }, [
          button(active ? "✓ armed" : "Arm & run", () => this.armTamper(active ? null : op), { class: "btn--attack" }),
          el("div", { class: "tamper__op-body" }, [
            el("strong", { text: op.label }),
            el("span", { class: "tamper__expect", text: op.expect }),
          ]),
        ]),
      );
    }
    this.tamperHost.append(menu);
  }

  private renderAux(): void {
    clear(this.auxHost);
    switch (this.aux) {
      case "observer":
        this.auxHost.append(renderObserverPanel(this.protocol, this.transcript(), this.auditTargets()));
        break;
      case "breach":
        if (this.protocol === "srp6a") {
          const record = this.srpRecord ?? srpRegister(ID_A, makePassword(this.pwPrimary));
          this.auxHost.append(renderSrpBreachPanel(record, this.truePassword(), this.transcript()));
        } else {
          this.auxHost.append(renderBalancedBreachNote(this.protocol));
        }
        break;
      case "dragonblood":
        this.auxHost.append(renderDragonbloodPanel(ID_A, ID_B));
        break;
      case "none":
        break;
    }
  }
}
