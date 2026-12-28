import './style.css';
import {
  createRsaIssuer,
  createBlindRequest,
  unblindSignature,
  verifySignature,
  verifyMessageSignature,
  runToyBlindSignature,
  randomToyBlinding,
  modPow,
  TOY_KEY,
  type RsaIssuer,
  type BlindRequest,
  type ToyBlindStep
} from './blind';
import { runEcBlindSignatureDemo, verifyEcBlindSignature, type EcBlindTranscript } from './ecblind';
import {
  createRfc9474Issuer,
  prepare as rfcPrepare,
  blind as rfcBlind,
  finalize as rfcFinalize,
  verify as rfcVerify,
  bytesToHex,
  VARIANTS,
  type Rfc9474Variant,
  type Rfc9474Issuer,
  type BlindResult
} from './rfc9474';
import { getIssuers } from './challenge/which-check-stops-it';
import { mountBlindSignChallenge } from './student-challenge';

const state = {
  ecash: {
    bank: null as RsaIssuer | null,
    coin: null as { serial: string; signature: bigint } | null,
    spent: new Set<string>()
  },
  voting: {
    authority: null as RsaIssuer | null,
    token: null as { id: string; signature: bigint } | null,
    consumed: new Set<string>()
  },
  credential: {
    issuer: null as RsaIssuer | null,
    credential: null as { claim: string; signature: bigint } | null
  },
  ec: null as EcBlindTranscript | null
};

// ── Tabs ──────────────────────────────────────────────────────
const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const panels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));

function activateTab(tab: HTMLButtonElement): void {
  const panelId = tab.dataset.panel;
  if (!panelId) return;

  for (const t of tabs) {
    t.classList.remove('active');
    t.setAttribute('aria-selected', 'false');
    t.setAttribute('tabindex', '-1');
  }
  for (const p of panels) {
    p.classList.remove('active');
  }

  tab.classList.add('active');
  tab.setAttribute('aria-selected', 'true');
  tab.removeAttribute('tabindex');
  tab.focus();

  document.getElementById(panelId)?.classList.add('active');
}

/** Bring a shown panel's top to just under the sticky site bar. */
function scrollPanelUnderBar(tab: HTMLButtonElement): void {
  const panel = tab.dataset.panel ? document.getElementById(tab.dataset.panel) : null;
  if (!panel) return;
  const bar = document.querySelector<HTMLElement>('.cl-topbar');
  const offset = (bar ? bar.getBoundingClientRect().height : 0) + 8;
  window.scrollTo({ top: panel.getBoundingClientRect().top + window.scrollY - offset });
}

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    activateTab(tab);
    scrollPanelUnderBar(tab);
  });
}

const tablist = document.querySelector<HTMLElement>('[role="tablist"]');
if (tablist) {
  tablist.addEventListener('keydown', (e: KeyboardEvent) => {
    const current = tabs.findIndex((t) => t.getAttribute('aria-selected') === 'true');
    let next = -1;

    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      e.preventDefault();
      next = (current + 1) % tabs.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      e.preventDefault();
      next = (current - 1 + tabs.length) % tabs.length;
    } else if (e.key === 'Home') {
      e.preventDefault();
      next = 0;
    } else if (e.key === 'End') {
      e.preventDefault();
      next = tabs.length - 1;
    }

    if (next >= 0) {
      activateTab(tabs[next]);
    }
  });
}

renderExhibits();
wireProtocolExhibit();
wireRfc9474Exhibit();
wireCashExhibit();
wireVotingExhibit();
wireCredentialExhibit();
wireSchnorrExhibit();
wireCompareExhibit();

const challengeTab = document.querySelector<HTMLButtonElement>('#tab-challenge')!;
// The Challenge needs three long-lived issuers. Make them when its tab opens, so that the first game
// does not wait. If that fails, the first game tries again and reports the error.
challengeTab.addEventListener('click', () => void getIssuers().catch(() => undefined));
mountBlindSignChallenge(document.querySelector<HTMLElement>('#challenge')!, () => challengeTab.click());

// ── Shared helpers ────────────────────────────────────────────
function announce(message: string): void {
  const region = document.getElementById('aria-live-polite');
  if (region) {
    region.textContent = '';
    void region.offsetWidth;
    region.textContent = message;
  }
}

/** Renders a colored PASS / FAIL verdict into a verdict element. */
function setVerdict(id: string, ok: boolean | null, label: string): void {
  const el = document.getElementById(id);
  if (!el) return;
  if (ok === null) {
    el.className = 'verdict';
    el.textContent = '';
    return;
  }
  el.className = `verdict ${ok ? 'pass' : 'fail'}`;
  el.textContent = label;
}

function enable(id: string, on: boolean): void {
  const el = document.getElementById(id) as HTMLButtonElement | null;
  if (el) el.disabled = !on;
}

/** Guards an async click handler against double-fire and toggles aria-busy. */
function withBusy(btn: HTMLButtonElement, fn: () => Promise<void>): () => Promise<void> {
  return async (): Promise<void> => {
    if (btn.disabled || btn.hasAttribute('aria-busy')) return;
    btn.setAttribute('aria-busy', 'true');
    try {
      await fn();
    } finally {
      btn.removeAttribute('aria-busy');
    }
  };
}

// ── Exhibit markup ────────────────────────────────────────────
function renderExhibits(): void {
  setHtml(
    'protocol',
    `
    <div class="card">
      <h2>Exhibit 1 &mdash; The Protocol</h2>
      <p>Run blind &rarr; sign &rarr; unblind &rarr; verify one real step at a time. Each button actually executes its
        arithmetic — the signer only ever touches blinded values. Then tamper with the result to watch verification reject it.</p>

      <details class="primer">
        <summary>New to RSA? Read this first</summary>
        <div class="primer-body">
          <p>RSA gives a signer two matched exponents modulo a big number <strong>n</strong>:</p>
          <ul>
            <li><strong>n</strong> — the <em>modulus</em>, public. All arithmetic is "mod n" (wrap around after n).</li>
            <li><strong>e</strong> — the <em>public</em> exponent, published to everyone. Used to <em>verify</em>.</li>
            <li><strong>d</strong> — the <em>private</em> exponent, known only to the signer. Used to <em>sign</em>.</li>
          </ul>
          <p>They are inverses under exponentiation, so <code>(x^d)^e = x^(d·e) = x (mod n)</code>. That single fact drives everything:</p>
          <ul>
            <li><strong>Sign</strong> a value m: raise it to <code>d</code> &nbsp;→&nbsp; <code>s = m^d mod n</code>.</li>
            <li><strong>Verify</strong> a signature s: raise it to <code>e</code> and check it lands back on m &nbsp;→&nbsp; <code>s^e mod n == m</code>.</li>
          </ul>
          <p>The signer uses <code>d</code> to compute signatures; anyone with <code>e</code> and <code>n</code> can verify them. Passing this check shows a signature is valid, not that every forgery attack is impossible. The raw signing oracle exposed by blind RSA has its own security limits, explained in Exhibit 2.</p>
        </div>
      </details>

      <div class="why-callout" role="note" aria-label="Why blinding works">
        <h3 class="why-title">Why does blinding work?</h3>
        <p>Before sending your message <strong>m</strong> to the signer you multiply it by <code>r^e</code> for a secret random <strong>r</strong>. The signer signs that blinded value by raising it to their private <code>d</code>:</p>
        <p class="why-math"><code>Sign(m · r^e) = (m · r^e)^d = m^d · r^(e·d) = m^d · r&nbsp;&nbsp;(mod n)</code></p>
        <p>Because <code>e</code> and <code>d</code> are inverses, <code>r^(e·d)</code> collapses to just <code>r</code>. So the blinded signature is <code>m^d · r</code>. You divide out your own secret <code>r</code>:</p>
        <p class="why-math"><code>(m^d · r) · r^-1 = m^d&nbsp;&nbsp;(mod n)</code></p>
        <p class="why-punch">The signer's private exponentiation slides <em>straight through</em> your blinding factor, so the signature you unwrap is a genuine signature on <strong>m</strong> that the signer never saw.</p>
      </div>

      <div class="mode-row" role="group" aria-label="Value display mode">
        <span class="mode-label" id="protocol-mode-label">Numbers:</span>
        <label class="mode-opt"><input type="radio" name="protocol-mode" value="real" checked /> Real 2048-bit (truncated hex)</label>
        <label class="mode-opt"><input type="radio" name="protocol-mode" value="toy" /> Small numbers (readable, verify by hand)</label>
      </div>

      <div class="button-row" role="group" aria-label="Protocol steps">
        <button class="btn primary" id="protocol-blind" aria-label="Step 1: Blind the message">1 · Blind</button>
        <button class="btn" id="protocol-sign" aria-label="Step 2: Signer signs blinded message" disabled>2 · Sign</button>
        <button class="btn" id="protocol-unblind" aria-label="Step 3: Unblind the signature" disabled>3 · Unblind</button>
        <button class="btn" id="protocol-verify" aria-label="Step 4: Verify the unblinded signature" disabled>4 · Verify</button>
        <button class="btn danger" id="protocol-tamper" aria-label="Tamper with the signature and re-verify" disabled>Tamper &amp; re-verify</button>
      </div>
      <div class="protocol-grid">
        <div class="card inset" id="requester-view">
          <h3>Requester (Alice) View</h3>
          <pre id="requester-log" tabindex="0" role="region" aria-label="Requester protocol transcript">Click 1 · Blind to start.</pre>
        </div>
        <div class="card inset" id="signer-view">
          <h3>Signer (Bank) View</h3>
          <pre id="signer-log" tabindex="0" role="region" aria-label="Signer protocol transcript">Signer has not received a blinded request yet.</pre>
        </div>
      </div>

      <figure class="envelope-figure">
        <figcaption id="envelope-caption" class="envelope-caption">The blinding factor <span class="r-swatch" aria-hidden="true"></span> <strong>r</strong> seals the message; the same <strong>r</strong> unseals the signature.</figcaption>
        <svg class="envelope-svg" viewBox="0 0 340 120" role="img" aria-labelledby="envelope-caption" data-stage="idle">
          <!-- Requester side -->
          <g class="env-msg" transform="translate(40,60)">
            <circle class="msg-shape" r="16"></circle>
            <text class="msg-label" y="5" text-anchor="middle">m</text>
          </g>
          <!-- Envelope (r) that wraps the message -->
          <g class="env-wrap" transform="translate(40,60)">
            <rect class="wrap-body" x="-22" y="-20" width="44" height="40" rx="6"></rect>
            <text class="wrap-label" y="5" text-anchor="middle">m·r&#7497;</text>
          </g>
          <!-- Signer's d-stamp -->
          <g class="env-stamp" transform="translate(170,60)">
            <circle class="stamp-ring" r="20"></circle>
            <text class="stamp-label" y="6" text-anchor="middle">^d</text>
          </g>
          <!-- Recovered signature -->
          <g class="env-sig" transform="translate(300,60)">
            <circle class="sig-shape" r="16"></circle>
            <text class="sig-label" y="5" text-anchor="middle">m&#7496;</text>
          </g>
        </svg>
      </figure>

      <div class="result-row">
        <span class="status-line" id="protocol-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="protocol-verdict" aria-live="polite"></span>
      </div>
    </div>
  `
  );

  setHtml(
    'rfc9474',
    `
    <div class="card">
      <h2>Exhibit 2 &mdash; RFC 9474 Blind RSA</h2>
      <p>RFC 9474 is an IRTF/CFRG Informational specification for the blind-RSA construction used in <strong>Privacy Pass</strong> and <strong>Apple Private Access
        Tokens</strong>. Where the textbook exhibit signs a bare <code>H(m) mod n</code>, RFC 9474 signs a full
        <strong>EMSA-PSS</strong> encoding (SHA-384 + MGF1 + salt). The finished signature is an ordinary RSASSA-PSS
        signature, so step 3 verifies it with the browser's own <code>crypto.subtle.verify</code> — an independent,
        standards-compliant check. This engine reproduces the RFC's official Appendix&nbsp;A test vectors byte-for-byte.</p>

      <div class="why-callout" role="note" aria-label="Why padding is added">
        <h3 class="why-title">Why the extra padding?</h3>
        <p>Exhibit 1 signs a bare hash <code>H(m) mod n</code>. That textbook form is <em>malleable</em> — multiply two signatures and you get a third — and is not what real systems deploy. RFC 9474 first wraps the message in <strong>EMSA-PSS</strong>, so the finished result is a normal RSA-PSS signature any library accepts. Blinding still makes the issuer apply raw RSA to a client-chosen blinded integer; PSS encoding of the eventual message does not remove that oracle.</p>
        <dl class="jargon-legend">
          <dt>SHA-384</dt><dd>the hash that compresses the message to a fixed-size digest.</dd>
          <dt>MGF1</dt><dd>a mask-generation function that stretches that digest to fill the padding.</dd>
          <dt>salt</dt><dd>fresh random bytes mixed in so signing the same message twice looks different (the "randomized" variant).</dd>
          <dt>message prefix</dt><dd>32 random bytes the requester prepends so the signer cannot recognize a chosen message.</dd>
        </dl>
      </div>

      <div class="why-callout" role="note" aria-label="Blind RSA delayed-target attack model">
        <h3 class="why-title">What changed in 2026?</h3>
        <p><a href="https://eprint.iacr.org/2026/2131" target="_blank" rel="noopener">Shea and colleagues (2026, ePrint 2026/2131)</a> used temporary access to a raw RSA signing oracle to forge later signatures without factoring the modulus. Blind RSA issuance supplies such an oracle: the issuer signs blinded values without seeing what they encode. The authors demonstrated a 1024-bit attack using 2<sup>32</sup> oracle queries and 1,380 CPU core-years; results for 2048- and 4096-bit keys are extrapolations, not demonstrated forgeries.</p>
        <p>This is a delayed-target, offline-forgery setting. It does not show that ordinary padded RSA-PSS signing exposes a raw oracle, and it does not invalidate the one-more-RSA proof for its stated model. That proof alone does not give a concrete security margin for this separate attack model. This teaching demo cannot run the full-scale attack; see <a href="https://systemslibrarian.github.io/crypto-lab-rsa-forge/#oracle-without-factoring" target="_blank" rel="noopener">RSA Forge</a> for an interactive model.</p>
      </div>

      <fieldset class="variant-group">
        <legend>Variant</legend>
        <label><input type="radio" name="rfc-variant" value="RSABSSA-SHA384-PSS-Randomized" checked />
          Randomized &mdash; SHA-384 PSS, 48-byte salt + 32-byte message prefix (recommended)</label>
        <label><input type="radio" name="rfc-variant" value="RSABSSA-SHA384-PSSZERO-Deterministic" />
          Deterministic &mdash; PSSZERO, zero-length salt, no prefix</label>
      </fieldset>
      <div class="button-row" role="group" aria-label="RFC 9474 steps">
        <button class="btn primary" id="rfc-blind" aria-label="Step 1: Prepare and blind the message">1 · Prepare &amp; Blind</button>
        <button class="btn" id="rfc-sign" aria-label="Step 2: Issuer blind-signs" disabled>2 · Blind-Sign</button>
        <button class="btn" id="rfc-finalize" aria-label="Step 3: Finalize and verify natively" disabled>3 · Finalize &amp; Verify</button>
        <button class="btn danger" id="rfc-tamper" aria-label="Tamper with the signature and re-verify" disabled>Tamper &amp; re-verify</button>
      </div>
      <div class="protocol-grid">
        <div class="card inset">
          <h3>Requester (Alice) View</h3>
          <pre id="rfc-requester-log" tabindex="0" role="group" aria-label="RFC 9474 requester transcript">Click 1 · Prepare &amp; Blind to start.</pre>
        </div>
        <div class="card inset">
          <h3>Signer (Issuer) View</h3>
          <pre id="rfc-signer-log" tabindex="0" role="group" aria-label="RFC 9474 signer transcript">Signer has not received a blinded request yet.</pre>
        </div>
      </div>
      <div class="result-row">
        <span class="status-line" id="rfc-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="rfc-verdict" aria-live="polite"></span>
      </div>
    </div>
  `
  );

  setHtml(
    'cash',
    `
    <div class="card">
      <h2>Exhibit 3 &mdash; Chaum's E-Cash</h2>
      <p>Issue a blind-signed coin, then spend it. The merchant runs <strong>two independent checks</strong>: the bank's
        signature must verify (authenticity check) <em>and</em> the serial must be unseen (no double spend). This single-mint model holds one signing key and its spent serials in memory. Reloading starts a new mint. Chaum's DigiCash
        made its first ecash payment over a computer network in 1994; the privacy worked, the economics did not.</p>
      <div class="button-row" role="group" aria-label="E-Cash actions">
        <button class="btn primary" id="cash-issue" aria-label="Issue a new blind-signed coin">Issue Coin</button>
        <button class="btn" id="cash-spend" aria-label="Spend the coin at a merchant" disabled>Spend Coin</button>
        <button class="btn" id="cash-respend" aria-label="Attempt to spend the same coin again" disabled>Attempt Double Spend</button>
        <button class="btn danger" id="cash-forge" aria-label="Attempt to spend a forged coin" disabled>Spend Forged Coin</button>
      </div>
      <div class="result-row">
        <span class="status-line" id="cash-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="cash-verdict" aria-live="polite"></span>
      </div>
      <pre id="cash-log" tabindex="0" role="log" aria-label="E-Cash transaction log"></pre>
    </div>
  `
  );

  setHtml(
    'voting',
    `
    <div class="card">
      <h2>Exhibit 4 &mdash; Anonymous Voting</h2>
      <p>The authority issues one blind-signed ballot token. The ballot box verifies the authority's signature
        (eligibility) and that the token is unused (one-person-one-vote) — without ever linking the token to a voter.</p>
      <div class="form-row">
        <label for="vote-choice">Ballot choice</label>
        <select id="vote-choice" aria-describedby="vote-hint">
          <option value="Option A">Option A</option>
          <option value="Option B">Option B</option>
        </select>
        <span id="vote-hint" class="sr-only">Select which option to vote for</span>
      </div>
      <div class="button-row" role="group" aria-label="Voting actions">
        <button class="btn primary" id="vote-issue" aria-label="Request a blind-signed ballot token from the authority">Issue Ballot Token</button>
        <button class="btn" id="vote-submit" aria-label="Submit anonymous vote with the token" disabled>Submit Anonymous Vote</button>
        <button class="btn danger" id="vote-forge" aria-label="Submit a vote with a forged token" disabled>Submit Forged Token</button>
      </div>
      <div class="result-row">
        <span class="status-line" id="vote-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="vote-verdict" aria-live="polite"></span>
      </div>
      <pre id="vote-log" tabindex="0" role="log" aria-label="Voting transcript"></pre>
    </div>
  `
  );

  setHtml(
    'credentials',
    `
    <div class="card">
      <h2>Exhibit 5 &mdash; Self-Asserted Bearer Claims</h2>
      <p>The requester supplies <code>over18=true</code>. The issuer signs the blinded message without checking anyone’s age.
        The verifier checks the signature on those bytes. Anyone who holds a copy can present it. Editing the signed claim invalidates the signature.</p>
      <div class="button-row" role="group" aria-label="Credential actions">
        <button class="btn primary" id="cred-issue" aria-label="Sign a self-asserted over-18 claim">Sign over-18 claim</button>
        <button class="btn" id="cred-present" aria-label="Present credential to verifier" disabled>Present signed claim</button>
        <button class="btn danger" id="cred-forge" aria-label="Present a forged credential claiming a different attribute" disabled>Present Forged Claim</button>
      </div>
      <div class="result-row">
        <span class="status-line" id="cred-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="cred-verdict" aria-live="polite"></span>
      </div>
      <pre id="cred-log" tabindex="0" role="log" aria-label="Credential transcript"></pre>
      <p class="compare-note">Verified eligibility would require an issuance policy that checks the attribute and binds the issued token to the approved statement.</p>
    </div>
  `
  );

  setHtml(
    'schnorr',
    `
    <div class="card">
      <h2>Exhibit 6 &mdash; Schnorr Blind Signature (Ed25519)</h2>
      <p>The elliptic-curve cousin of RSA blinding. The requester blinds the signer's commitment with random scalars
        &alpha;, &beta; so the signer never sees the final challenge or signature. The pair (R&prime;, s) still verifies
        as <code>s·G = R&prime; + H(R&prime;,P,m)·P</code>. Run it, then tamper to see verification fail.</p>

      <div class="why-callout" role="note" aria-label="How this maps back to RSA">
        <h3 class="why-title">Same idea, different group</h3>
        <p>In RSA one multiplicative blinder <code>r</code> hid a single value. Schnorr's signature has <em>two</em>
          moving parts — a commitment <code>R</code> and a challenge <code>c</code> — so it needs <em>two</em> additive
          blinders: <code>&alpha;</code> shifts the commitment (<code>R&prime; = R0 + &alpha;G + &beta;P</code>) and
          <code>&beta;</code> shifts the challenge (<code>c&prime; = c + &beta;</code>). Blind, sign, unblind, verify —
          the same four moves as Exhibit 1, done with point addition instead of modular multiplication. When you unblind
          <code>s = s0 + &alpha;</code>, the blinders cancel exactly as <code>r</code> did.</p>
      </div>

      <div class="ros-callout" role="note" aria-label="The textbook blind Schnorr protocol shown here is vulnerable under concurrent issuance">
        <h3 class="why-title">The textbook blind Schnorr protocol shown here is vulnerable under concurrent issuance</h3>
        <p>This exhibit runs <strong>one</strong> signing session at a time. It checks a signature equation. A successful run does not establish security under concurrent issuance.
          But this textbook protocol's unforgeability does <em>not</em> reduce to the discrete logarithm problem &mdash; it
          reduces to the <strong>ROS assumption</strong>, and
          <a href="https://eprint.iacr.org/2020/945" target="_blank" rel="noopener noreferrer">Benhamouda, Lepoint,
          Loss, Orr&ugrave; and Raykova (EUROCRYPT 2021)</a> solve ROS in polynomial time. An adversary allowed
          roughly <strong>256 concurrent sessions</strong> against an Ed25519 signer walks away with
          <strong>257 valid signatures</strong> &mdash; one more than the signer issued &mdash; using linear algebra
          and no search. Exhibit 7 explains the assumption and the attack in full.</p>
      </div>

      <div class="button-row" role="group" aria-label="Schnorr blind actions">
        <button class="btn primary" id="schnorr-run" aria-label="Run the blind Schnorr signature flow">Run Blind Schnorr</button>
        <button class="btn danger" id="schnorr-tamper" aria-label="Tamper with the signature scalar and re-verify" disabled>Tamper &amp; re-verify</button>
      </div>
      <div class="result-row">
        <span class="status-line" id="schnorr-status" role="status" aria-live="polite"></span>
        <span class="verdict" id="schnorr-verdict" aria-live="polite"></span>
      </div>
      <pre id="schnorr-log" tabindex="0" role="group" aria-label="Schnorr blind signature transcript">Click Run Blind Schnorr to start.</pre>
    </div>
  `
  );

  setHtml(
    'compare',
    `
    <div class="card">
      <h2>Exhibit 7 &mdash; RSA vs EC Blind</h2>
      <p>Run both engines end to end and compare measured timings, key sizes, and security assumptions.</p>
      <div class="button-row">
        <button class="btn primary" id="compare-run" aria-label="Run RSA and EC blind signature timing comparison">Run Timing Comparison</button>
      </div>
      <div class="table-wrap">
        <table class="compare-table" aria-label="Comparison of RSA and EC blind signature characteristics">
          <thead>
            <tr><th scope="col">Metric</th><th scope="col">RSA Blind</th><th scope="col">Textbook Schnorr Blind (Ed25519)</th></tr>
          </thead>
          <tbody>
            <tr><td>Total demo runtime</td><td id="cmp-rsa-time">&mdash;</td><td id="cmp-ec-time">&mdash;</td></tr>
            <tr><td>Public key size</td><td>~256 bytes modulus</td><td>32 bytes</td></tr>
            <tr><td>Security margin model</td><td>One-more-RSA proof in its stated model; separate delayed-target raw-oracle attack has lower estimated concrete margins (<a href="https://eprint.iacr.org/2026/2131" target="_blank" rel="noopener">ePrint 2026/2131</a>)</td><td><strong>Not</strong> discrete log. Blind Schnorr unforgeability rests on the <strong>ROS assumption</strong>, which is <em>false</em> &mdash; solvable in polynomial time.</td></tr>
            <tr><td>Unforgeable under concurrent signing?</td><td>Under the one-more-RSA assumption in its proof model; the 2026 delayed-target attack uses temporary raw-oracle access and later offline forgery, so concurrency alone is not a complete security assessment</td><td class="cell-alarm"><strong>No</strong> &mdash; broken by the ROS attack. See the note below.</td></tr>
            <tr><td>Verification result</td><td id="cmp-rsa-ok">&mdash;</td><td id="cmp-ec-ok">&mdash;</td></tr>
          </tbody>
        </table>
      </div>

      <div class="ros-callout" role="note" aria-label="The ROS attack breaks concurrent issuance in the textbook protocol shown here">
        <h3 class="why-title">The assumption behind the Schnorr column &mdash; and why it does not hold</h3>
        <p>It is tempting to write "discrete log" in that row, because that is what plain, non-blind Schnorr
          rests on. <strong>This textbook blind Schnorr protocol's unforgeability does not follow from the discrete logarithm
          assumption.</strong> Blinding hands the adversary something plain Schnorr never does: they choose
          <code>&alpha;</code> and <code>&beta;</code> <em>after</em> seeing the signer's commitment
          <code>R0</code>, and they may keep many signing sessions open at once. Forgery then reduces to the
          <strong>ROS problem</strong> &mdash; Random inhomogeneities in an Overdetermined Solvable system of
          linear equations &mdash; so blind Schnorr is unforgeable only if ROS is hard.</p>
        <p>ROS is not hard. <a href="https://eprint.iacr.org/2020/945" target="_blank" rel="noopener noreferrer">Benhamouda,
          Lepoint, Loss, Orr&ugrave; and Raykova, "On the (in)security of ROS" (EUROCRYPT 2021, best-paper
          award)</a> solve ROS in <strong>polynomial time</strong> for any dimension greater than
          <code>log p</code>. On Ed25519 that is on the order of <strong>256 concurrent signing sessions</strong>,
          and it involves no search whatsoever &mdash; the forgery falls out of linear algebra. The headline result
          is <strong>&#8467; sessions in, &#8467;+1 signatures out</strong>: one more signature than the signer
          ever issued, which is exactly what a one-more-forgery is. Before that, Wagner's generalised-birthday
          algorithm already gave a sub-exponential attack when enough sessions are open. The 2021 algorithm needs only polynomial time.</p>
        <p class="why-punch">The honest version of that cell reads: <em>blind Schnorr as shown here is
          unforgeable only if signing sessions are strictly sequential, or capped far below the ROS
          dimension.</em> Limiting concurrency changes the attack model; it is not a general production-security
          guarantee. Exhibit 6
          runs a <strong>single, non-concurrent</strong> session, which is precisely the case ROS leaves alone.</p>
        <p class="ros-sibling">The ROS attack implemented and run for real, at the full 256-bit width with
          nothing reduced, is the centrepiece of the sibling demo
          <a href="https://systemslibrarian.github.io/crypto-lab-musig-gate/" target="_blank" rel="noopener noreferrer">crypto-lab-musig-gate</a>.</p>
      </div>

      <div class="why-callout" role="note" aria-label="Research variants of blind Schnorr with conditional concurrent-security proofs">
        <h3 class="why-title">Research update: different protocols can support concurrent issuance</h3>
        <p><a href="https://eprint.iacr.org/2026/2276" target="_blank" rel="noopener noreferrer">Fuchsbauer,
          Regen and Sulyok, ePrint 2026/2276</a> (September 30, 2026, <strong>preprint</strong>) introduce
          <strong>Schnorr<sup>2</sup></strong> and <strong>Okamoto-Schnorr<sup>2</sup></strong>, with conditional
          proofs of concurrent one-more unforgeability. Both proofs use the <strong>algebraic group model</strong>
          (the adversary supplies algebraic representations of its group elements) and the
          <strong>random oracle model</strong> (hashing is idealized). Schnorr<sup>2</sup> additionally assumes
          algebraic one-more discrete-logarithm hardness; Okamoto-Schnorr<sup>2</sup> assumes discrete-logarithm hardness.</p>
        <p>These are different protocols: the signer sends two commitments and computes a nonlinear response.
          <strong>This lab does not implement either variant.</strong> Their proofs do not repair the textbook
          protocol above, establish a new standard, or certify an implementation for deployment. The ROS warning
          remains applicable to the one-commitment protocol actually run in Exhibit 6.</p>
      </div>

      <pre id="compare-log" tabindex="0" role="log" aria-label="Comparison output log"></pre>
    </div>
  `
  );
}

// ── Exhibit 1: real step-by-step protocol ─────────────────────
function protocolMode(): 'real' | 'toy' {
  const checked = document.querySelector<HTMLInputElement>('input[name="protocol-mode"]:checked');
  return checked?.value === 'toy' ? 'toy' : 'real';
}

/** Drive the envelope SVG through its four stages. */
function envelopeStage(stage: 'idle' | 'wrapped' | 'stamped' | 'unwrapped'): void {
  const svg = document.querySelector<SVGElement>('.envelope-svg');
  if (svg) svg.setAttribute('data-stage', stage);
}

function wireProtocolExhibit(): void {
  const requesterLog = byId('requester-log');
  const signerLog = byId('signer-log');
  const status = byId('protocol-status');

  // Per-run protocol state. Reset on every Blind. Either a real 2048-bit run or
  // a toy run; both execute the SAME blind/sign/unblind/verify primitives.
  let run:
    | { mode: 'real'; issuer: RsaIssuer; request: BlindRequest; blindedSignature?: bigint; signature?: bigint }
    | { mode: 'toy'; m: bigint; r: bigint; toy: ToyBlindStep; signed?: boolean; unblinded?: boolean }
    | null = null;

  let revision = 0;
  const resetRun = (): void => {
    revision++;
    run = null;
    envelopeStage('idle');
    setVerdict('protocol-verdict', null, '');
    enable('protocol-sign', false);
    enable('protocol-unblind', false);
    enable('protocol-verify', false);
    enable('protocol-tamper', false);
    requesterLog.textContent = 'Click 1 · Blind to start.';
    signerLog.textContent = 'Signer has not received a blinded request yet.';
    status.textContent = '';
  };

  for (const radio of document.querySelectorAll<HTMLInputElement>('input[name="protocol-mode"]')) {
    radio.addEventListener('change', resetRun);
  }

  const blindBtn = byId('protocol-blind') as HTMLButtonElement;
  blindBtn.addEventListener(
    'click',
    withBusy(blindBtn, async () => {
      resetRun();
      const started = revision;

      if (protocolMode() === 'toy') {
        // Toy modulus n=3233 (=61·53), e=17, d=2753. A readable message and a
        // random valid blinding factor, run through the identical primitives.
        const m = (BigInt(new Date().getSeconds()) % 40n) + 20n; // small, < n, coprime-safe
        const r = randomToyBlinding();
        const toy = runToyBlindSignature(m, r);
        run = { mode: 'toy', m, r, toy };
        requesterLog.textContent = [
          'Toy key (verify by hand): n = 61·53 = 3233,  e = 17,  d = 2753',
          '',
          `m  = message              = ${toy.m}`,
          `r  = random, gcd(r,n)=1   = ${toy.r}`,
          `r^e mod n                 = ${toy.re}`,
          `m' = m · r^e mod n        = ${toy.blinded}   ← handed to signer`
        ].join('\n');
        signerLog.textContent = [
          `Signer receives only: m' = ${toy.blinded}`,
          'Signer has not seen m or r.'
        ].join('\n');
        status.textContent = 'Blind complete. Hand m′ to the signer.';
        announce('Blind step complete. Message is now blinded.');
      } else {
        status.textContent = 'Generating RSA keypair and blinding message…';
        announce('Generating RSA keypair and blinding message');
        const issuer = await createRsaIssuer();
        if (started !== revision) return;
        const request = await createBlindRequest('Chaum blind signature request', issuer.publicKey);
        if (started !== revision) return;
        run = { mode: 'real', issuer, request };
        requesterLog.textContent = [
          `m  = H(message) mod n = ${shortHex(request.messageRepresentative)}`,
          `r  = random, gcd(r,n)=1 = ${shortHex(request.blindingFactor)}`,
          `m' = m · r^e mod n     = ${shortHex(request.blindedMessage)}`
        ].join('\n');
        signerLog.textContent = [
          `Signer receives only: m' = ${shortHex(request.blindedMessage)}`,
          'Signer has not seen m or r.'
        ].join('\n');
        status.textContent = 'Blind complete. Hand m′ to the signer.';
        announce('Blind step complete. Message is now blinded.');
      }

      envelopeStage('wrapped');
      enable('protocol-sign', true);
      enable('protocol-unblind', false);
      enable('protocol-verify', false);
      enable('protocol-tamper', false);
    })
  );

  byId('protocol-sign').addEventListener('click', () => {
    if (!run) return;
    if (run.mode === 'toy') {
      run.signed = true;
      signerLog.textContent = [
        `Signer input:  m' = ${run.toy.blinded}`,
        `Signer output: s' = (m')^d mod n = ${run.toy.blindedSig}`,
        '(modulus n = 3233)'
      ].join('\n');
    } else {
      const { n } = run.issuer.publicKey;
      run.blindedSignature = run.issuer.signBlinded(run.request.blindedMessage);
      signerLog.textContent = [
        `Signer input:  m' = ${shortHex(run.request.blindedMessage)}`,
        `Signer output: s' = (m')^d mod n = ${shortHex(run.blindedSignature)}`,
        `(modulus n = ${shortHex(n)})`
      ].join('\n');
    }
    envelopeStage('stamped');
    status.textContent = 'Sign complete. Blinded signature s′ returned.';
    announce('Sign step complete. Blinded signature produced.');
    enable('protocol-unblind', true);
  });

  byId('protocol-unblind').addEventListener('click', () => {
    if (!run) return;
    if (run.mode === 'toy') {
      const t = run.toy;
      run.unblinded = true;
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `r^-1 mod n                = ${t.rInv}   (since r·r^-1 ≡ 1 mod n)`,
        `s = s' · r^-1 mod n       = ${t.signature}   ← blinding cancels`,
        `check m^d mod n directly  = ${t.directSig}   ← identical, r is gone`,
        'The same r that sealed m unseals the signature.'
      ].join('\n');
      status.textContent = 'Unblind complete. Watch r cancel, then verify.';
    } else {
      if (run.blindedSignature === undefined) return;
      const { n } = run.issuer.publicKey;
      run.signature = unblindSignature(run.blindedSignature, run.request.blindingFactor, n);
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `s = s' · r^-1 mod n = ${shortHex(run.signature)}`,
        'Requester removed r. The signer never saw this value.'
      ].join('\n');
      status.textContent = 'Unblind complete. Now verify it.';
    }
    envelopeStage('unwrapped');
    announce('Unblind step complete. Valid signature recovered.');
    enable('protocol-verify', true);
  });

  byId('protocol-verify').addEventListener('click', () => {
    if (!run) return;
    let ok: boolean;
    if (run.mode === 'toy') {
      const t = run.toy;
      ok = t.ok;
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `verify: s^e mod n         = ${t.verify}`,
        `        equals m (${t.m})?  →  ${ok}`,
        'Unlinkability: the signer only ever held (m′, s′). Without r they',
        'cannot map the public (m, s) back to this issuance.'
      ].join('\n');
    } else {
      if (run.signature === undefined) return;
      const { n, e } = run.issuer.publicKey;
      ok = verifySignature(run.signature, run.request.messageRepresentative, e, n);
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `verify: s^e mod n == m  →  ${ok}`,
        'Unlinkability: the signer only ever held (m′, s′). Without r they',
        'cannot map the public (m, s) back to this issuance.'
      ].join('\n');
    }
    setVerdict('protocol-verdict', ok, ok ? 'VALID' : 'INVALID');
    status.textContent = `Verify complete — signature is ${ok ? 'valid' : 'invalid'}.`;
    announce(`Verification ${ok ? 'passed' : 'failed'}. Signer cannot link signature to original message.`);
    enable('protocol-tamper', true);
  });

  byId('protocol-tamper').addEventListener('click', () => {
    if (!run) return;
    let ok: boolean;
    if (run.mode === 'toy') {
      const t = run.toy;
      const forged = (t.signature + 1n) % TOY_KEY.n;
      const check = modPow(forged, TOY_KEY.e, TOY_KEY.n);
      ok = check === t.m % TOY_KEY.n;
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `Tampered signature s+1    = ${forged}`,
        `verify: (s+1)^e mod n     = ${check}  (needed ${t.m})  →  ${ok}`,
        'A single altered value breaks the equation: forgery is rejected.'
      ].join('\n');
    } else {
      if (run.signature === undefined) return;
      const { n, e } = run.issuer.publicKey;
      const forged = (run.signature + 1n) % n;
      ok = verifySignature(forged, run.request.messageRepresentative, e, n);
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `Tampered signature s+1 = ${shortHex(forged)}`,
        `verify: (s+1)^e mod n == m  →  ${ok}`,
        'A single altered bit breaks the equation: forgery is rejected.'
      ].join('\n');
    }
    setVerdict('protocol-verdict', ok, ok ? 'VALID' : 'REJECTED');
    status.textContent = ok
      ? 'Tampered signature ACCEPTED — the verification equation did not reject it.'
      : 'Tampered signature rejected — this checks one invalid input, not every forgery attack.';
    announce(
      ok
        ? 'Tampered signature accepted. Verification did not fail.'
        : 'Tampered signature rejected. Verification failed as expected.'
    );
  });
}

// ── Exhibit 2: RFC 9474 production blind RSA ───────────────────
function selectedRfcVariant(): Rfc9474Variant {
  const checked = document.querySelector<HTMLInputElement>('input[name="rfc-variant"]:checked');
  return (checked?.value as Rfc9474Variant) ?? 'RSABSSA-SHA384-PSS-Randomized';
}

function wireRfc9474Exhibit(): void {
  const requesterLog = byId('rfc-requester-log');
  const signerLog = byId('rfc-signer-log');
  const status = byId('rfc-status');

  let run: {
    variant: Rfc9474Variant;
    issuer: Rfc9474Issuer;
    inputMsg: Uint8Array;
    prefix: Uint8Array;
    blinded: BlindResult;
    blindSig?: Uint8Array;
    signature?: Uint8Array;
  } | null = null;

  const resetSteps = (): void => {
    enable('rfc-sign', false);
    enable('rfc-finalize', false);
    enable('rfc-tamper', false);
  };

  let revision = 0;
  // Changing the variant invalidates even a request still waiting on WebCrypto.
  for (const radio of document.querySelectorAll<HTMLInputElement>('input[name="rfc-variant"]')) {
    radio.addEventListener('change', () => {
      revision++;
      run = null;
      resetSteps();
      setVerdict('rfc-verdict', null, '');
      requesterLog.textContent = 'Variant changed. Click 1 · Prepare & Blind to start.';
      signerLog.textContent = 'Signer has not received a blinded request yet.';
      status.textContent = '';
    });
  }

  const blindBtn = byId('rfc-blind') as HTMLButtonElement;
  blindBtn.addEventListener(
    'click',
    withBusy(blindBtn, async () => {
      const started = ++revision;
      run = null;
      resetSteps();
      signerLog.textContent = 'Signer has not received a blinded request yet.';
      requesterLog.textContent = 'Preparing the new request…';
      const variant = selectedRfcVariant();
      status.textContent = 'Generating RSA-PSS keypair, EMSA-PSS encoding, and blinding…';
      announce('Preparing and blinding the message');
      setVerdict('rfc-verdict', null, '');

      const issuer = await createRfc9474Issuer();
      if (started !== revision) return;
      const msg = new TextEncoder().encode('Privacy Pass token: redeem-once');
      const prepared = rfcPrepare(msg, variant);
      const blinded = await rfcBlind(issuer.publicKey, prepared.inputMsg, variant);
      if (started !== revision) return;
      run = { variant, issuer, inputMsg: prepared.inputMsg, prefix: prepared.prefix, blinded };

      const saltLen = VARIANTS[variant].saltLen;
      requesterLog.textContent = [
        `variant = ${variant}`,
        VARIANTS[variant].randomize
          ? `prefix (32-byte random) = ${shortStr(bytesToHex(prepared.prefix))}`
          : 'prefix                  = (none — deterministic)',
        `salt (${saltLen}-byte)             = ${saltLen === 0 ? '(empty)' : shortStr(bytesToHex(blinded.salt))}`,
        `encoded_msg (EMSA-PSS)  = ${shortStr(bytesToHex(blinded.encodedMsg))}`,
        `blinded_msg = m·r^e     = ${shortStr(bytesToHex(blinded.blindedMsg))}`
      ].join('\n');

      signerLog.textContent = [
        `Signer receives only blinded_msg = ${shortStr(bytesToHex(blinded.blindedMsg))}`,
        'Signer sees neither the message nor the PSS salt.'
      ].join('\n');

      status.textContent = 'Blinded. Hand blinded_msg to the issuer.';
      announce('Message prepared and blinded.');
      enable('rfc-sign', true);
      enable('rfc-finalize', false);
      enable('rfc-tamper', false);
    })
  );

  byId('rfc-sign').addEventListener('click', () => {
    if (!run) return;
    run.blindSig = run.issuer.blindSign(run.blinded.blindedMsg);
    signerLog.textContent = [
      `Signer input:  blinded_msg = ${shortStr(bytesToHex(run.blinded.blindedMsg))}`,
      `Signer output: blind_sig   = ${shortStr(bytesToHex(run.blindSig))}`,
      'Signed with the RFC fault check (s^e mod n == blinded_msg).'
    ].join('\n');
    status.textContent = 'Blind-signed. Now finalize and verify.';
    announce('Issuer returned the blind signature.');
    enable('rfc-finalize', true);
  });

  const finalizeBtn = byId('rfc-finalize') as HTMLButtonElement;
  finalizeBtn.addEventListener(
    'click',
    withBusy(finalizeBtn, async () => {
      if (!run || !run.blindSig) return;
      const checking = ++revision;
      const { n, modulusLen } = run.issuer.publicKey;
      run.signature = rfcFinalize(run.blindSig, run.blinded.inv, n, modulusLen);
      const ok = await rfcVerify(run.issuer.publicKey, run.inputMsg, run.signature, run.variant);
      if (checking !== revision) return;
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `signature = blind_sig·r^-1 = ${shortStr(bytesToHex(run.signature))}`,
        `native crypto.subtle.verify (RSA-PSS) → ${ok}`,
        ok
          ? 'The browser verified this RSASSA-PSS signature.'
          : 'The browser rejected this RSASSA-PSS signature.'
      ].join('\n');
      setVerdict('rfc-verdict', ok, ok ? 'VALID' : 'INVALID');
      status.textContent = `Finalized — natively verified ${ok ? 'valid' : 'invalid'}.`;
      announce(`Signature natively verified ${ok ? 'valid' : 'invalid'}.`);
      enable('rfc-tamper', true);
    })
  );

  const tamperBtn = byId('rfc-tamper') as HTMLButtonElement;
  tamperBtn.addEventListener(
    'click',
    withBusy(tamperBtn, async () => {
      if (!run || !run.signature) return;
      const checking = ++revision;
      const tampered = run.signature.slice();
      tampered[tampered.length - 1] ^= 0x01; // flip one bit
      const ok = await rfcVerify(run.issuer.publicKey, run.inputMsg, tampered, run.variant);
      if (checking !== revision) return;
      requesterLog.textContent = [
        requesterLog.textContent,
        '',
        `tampered signature (1 bit flipped) = ${shortStr(bytesToHex(tampered))}`,
        `native crypto.subtle.verify → ${ok}`,
        ok
          ? 'The browser ACCEPTED the altered signature — that should be impossible.'
          : 'The browser rejects this altered signature; this check alone is not a security proof.'
      ].join('\n');
      setVerdict('rfc-verdict', ok, ok ? 'VALID' : 'REJECTED');
      status.textContent = ok
        ? 'Tampered signature ACCEPTED by the native verifier — unexpected.'
        : 'Tampered signature rejected by the native verifier.';
      announce(ok ? 'Tampered signature accepted — unexpected.' : 'Tampered signature rejected.');
    })
  );
}

// ── Exhibit 3: e-cash with real signature verification ────────
function wireCashExhibit(): void {
  const status = byId('cash-status');
  const log = byId('cash-log');

  async function bank(): Promise<RsaIssuer> {
    if (!state.ecash.bank) state.ecash.bank = await createRsaIssuer();
    return state.ecash.bank;
  }

  const issueBtn = byId('cash-issue') as HTMLButtonElement;
  issueBtn.addEventListener(
    'click',
    withBusy(issueBtn, async () => {
      status.textContent = 'Issuing blind-signed coin…';
      announce('Issuing blind-signed coin');
      setVerdict('cash-verdict', null, '');

      const issuer = await bank();
      const serial = randomToken('COIN');
      const request = await createBlindRequest(serial, issuer.publicKey);
      const blindedSig = issuer.signBlinded(request.blindedMessage);
      const signature = unblindSignature(blindedSig, request.blindingFactor, issuer.publicKey.n);
      state.ecash.coin = { serial, signature };

      status.textContent = 'Bank issued a blind-signed coin.';
      announce('Coin issued. Bank signed a blinded serial and cannot link it to you.');
      log.textContent = [
        `Coin serial:  ${serial}`,
        `Signature:    ${shortHex(signature)}`,
        'The bank signed a blinded serial; it never saw this serial in the clear.'
      ].join('\n');

      enable('cash-spend', true);
      enable('cash-respend', true);
      enable('cash-forge', true);
    })
  );

  const spendBtn = byId('cash-spend') as HTMLButtonElement;
  spendBtn.addEventListener(
    'click',
    withBusy(spendBtn, async () => {
      const coin = state.ecash.coin;
      if (!coin) return;
      const issuer = await bank();
      const sigOk = await verifyMessageSignature(issuer.publicKey, coin.serial, coin.signature);
      const fresh = !state.ecash.spent.has(coin.serial);

      if (sigOk && fresh) {
        state.ecash.spent.add(coin.serial);
        setVerdict('cash-verdict', true, 'ACCEPTED');
        status.textContent = 'Merchant accepted the coin.';
        announce('Coin accepted. Signature valid and serial unseen.');
        log.textContent = appendLines(log.textContent, [
          `Spend ${coin.serial}`,
          `  signature valid?  ${sigOk}  (bank's key authorizes it)`,
          `  serial unseen?    ${fresh}  (no double spend)`,
          '  → accepted, payer anonymity preserved.'
        ]);
      } else {
        setVerdict('cash-verdict', false, 'REJECTED');
        status.textContent = 'Merchant rejected the coin.';
        announce('Coin rejected.');
        log.textContent = appendLines(log.textContent, [
          `Spend ${coin.serial} → rejected`,
          `  signature valid?  ${sigOk}`,
          `  serial unseen?    ${fresh}`
        ]);
      }
    })
  );

  const respendBtn = byId('cash-respend') as HTMLButtonElement;
  respendBtn.addEventListener(
    'click',
    withBusy(respendBtn, async () => {
      const coin = state.ecash.coin;
      if (!coin) return;
      const issuer = await bank();
      const sigOk = await verifyMessageSignature(issuer.publicKey, coin.serial, coin.signature);
      const fresh = !state.ecash.spent.has(coin.serial);

      if (!fresh) {
        setVerdict('cash-verdict', false, 'DOUBLE SPEND');
        status.textContent = 'Double-spend detected — serial already redeemed.';
        announce('Double spend detected. Serial already redeemed.');
        log.textContent = appendLines(log.textContent, [
          `Re-spend ${coin.serial}`,
          `  signature valid?  ${sigOk}  (still a genuine coin!)`,
          `  serial unseen?    ${fresh}  (already in the spent registry)`,
          '  → blocked. A valid signature is not enough; freshness is enforced too.'
        ]);
      } else {
        status.textContent = 'Spend the coin once before attempting a double spend.';
        announce('Spend the coin first before attempting a double spend.');
      }
    })
  );

  const forgeBtn = byId('cash-forge') as HTMLButtonElement;
  forgeBtn.addEventListener(
    'click',
    withBusy(forgeBtn, async () => {
      const issuer = await bank();
      // A counterfeiter mints a fresh serial but has no access to the bank's key d,
      // so they can only attach a bogus signature.
      const serial = randomToken('FAKE');
      const signature = randomBigIntBelow(issuer.publicKey.n);
      const sigOk = await verifyMessageSignature(issuer.publicKey, serial, signature);
      setVerdict('cash-verdict', sigOk, sigOk ? 'ACCEPTED' : 'REJECTED');
      status.textContent = sigOk
        ? 'Forged coin ACCEPTED — the signature check passed on a coin the bank never signed.'
        : 'Forged coin rejected — signature does not verify.';
      announce(sigOk ? 'Forged coin accepted — unexpected.' : 'Forged coin rejected. Signature invalid.');
      log.textContent = appendLines(log.textContent, [
        `Spend forged ${serial}`,
        `  signature valid?  ${sigOk}  (no bank key → cannot forge)`,
        sigOk
          ? '  → ACCEPTED. That should be impossible without the bank key.'
          : '  → rejected before the serial is even checked.'
      ]);
    })
  );
}

// ── Exhibit 3: anonymous voting ───────────────────────────────
function wireVotingExhibit(): void {
  const status = byId('vote-status');
  const log = byId('vote-log');
  const select = byId('vote-choice') as HTMLSelectElement;

  async function authority(): Promise<RsaIssuer> {
    if (!state.voting.authority) state.voting.authority = await createRsaIssuer();
    return state.voting.authority;
  }

  const issueBtn = byId('vote-issue') as HTMLButtonElement;
  issueBtn.addEventListener(
    'click',
    withBusy(issueBtn, async () => {
      status.textContent = 'Issuing ballot token…';
      announce('Issuing anonymous ballot token');
      setVerdict('vote-verdict', null, '');

      const issuer = await authority();
      const id = randomToken('BALLOT');
      const request = await createBlindRequest(id, issuer.publicKey);
      const blindedSig = issuer.signBlinded(request.blindedMessage);
      const signature = unblindSignature(blindedSig, request.blindingFactor, issuer.publicKey.n);
      state.voting.token = { id, signature };

      status.textContent = 'Authority issued one blind-signed ballot token.';
      announce('Ballot token issued. Authority cannot link the token to a voter.');
      log.textContent = [
        `Token: ${id}`,
        'Authority signed a blinded token; it cannot link this token to a voter or choice.'
      ].join('\n');

      enable('vote-submit', true);
      enable('vote-forge', true);
    })
  );

  const submitBtn = byId('vote-submit') as HTMLButtonElement;
  submitBtn.addEventListener(
    'click',
    withBusy(submitBtn, async () => {
      const token = state.voting.token;
      if (!token) return;
      const issuer = await authority();
      const sigOk = await verifyMessageSignature(issuer.publicKey, token.id, token.signature);
      const fresh = !state.voting.consumed.has(token.id);
      const choice = select.value;

      if (sigOk && fresh) {
        state.voting.consumed.add(token.id);
        setVerdict('vote-verdict', true, 'COUNTED');
        status.textContent = `Anonymous vote for ${choice} accepted.`;
        announce(`Vote for ${choice} accepted anonymously.`);
        log.textContent = appendLines(log.textContent, [
          `Submit vote "${choice}" with ${token.id}`,
          `  token signature valid?  ${sigOk}  (eligible voter)`,
          `  token unused?           ${fresh}  (one person, one vote)`,
          '  → counted; the ballot box cannot tell who cast it.'
        ]);
      } else {
        setVerdict('vote-verdict', false, fresh ? 'REJECTED' : 'ALREADY VOTED');
        status.textContent = fresh ? 'Vote rejected: invalid token.' : 'Vote rejected: token already used.';
        announce(fresh ? 'Vote rejected. Token invalid.' : 'Vote rejected. Token already used.');
        log.textContent = appendLines(log.textContent, [
          `Submit vote "${choice}" with ${token.id}`,
          `  token signature valid?  ${sigOk}`,
          `  token unused?           ${fresh}`,
          '  → rejected.'
        ]);
      }
    })
  );

  const forgeBtn = byId('vote-forge') as HTMLButtonElement;
  forgeBtn.addEventListener(
    'click',
    withBusy(forgeBtn, async () => {
      const issuer = await authority();
      const id = randomToken('FAKE');
      const signature = randomBigIntBelow(issuer.publicKey.n);
      const sigOk = await verifyMessageSignature(issuer.publicKey, id, signature);
      setVerdict('vote-verdict', sigOk, sigOk ? 'COUNTED' : 'REJECTED');
      status.textContent = sigOk
        ? 'Forged token COUNTED — the eligibility check passed on an unsigned token.'
        : 'Forged token rejected — not signed by the authority.';
      announce(sigOk ? 'Forged ballot token accepted — unexpected.' : 'Forged ballot token rejected.');
      log.textContent = appendLines(log.textContent, [
        `Submit vote with forged ${id}`,
        `  token signature valid?  ${sigOk}  (no authority key → cannot forge)`,
        sigOk
          ? '  → COUNTED. Ballot stuffing was not prevented.'
          : '  → rejected; ballot stuffing prevented.'
      ]);
    })
  );
}

// ── Exhibit 4: anonymous credentials ──────────────────────────
function wireCredentialExhibit(): void {
  const status = byId('cred-status');
  const log = byId('cred-log');
  const VALID_CLAIM = 'attribute:over18=true';

  async function issuer(): Promise<RsaIssuer> {
    if (!state.credential.issuer) state.credential.issuer = await createRsaIssuer();
    return state.credential.issuer;
  }

  const issueBtn = byId('cred-issue') as HTMLButtonElement;
  issueBtn.addEventListener(
    'click',
    withBusy(issueBtn, async () => {
      status.textContent = 'Signing self-asserted claim…';
      announce('Signing the requester’s self-asserted claim');
      setVerdict('cred-verdict', null, '');

      const iss = await issuer();
      const request = await createBlindRequest(VALID_CLAIM, iss.publicKey);
      const blindedSig = iss.signBlinded(request.blindedMessage);
      const signature = unblindSignature(blindedSig, request.blindingFactor, iss.publicKey.n);
      state.credential.credential = { claim: VALID_CLAIM, signature };

      status.textContent = 'Issuer signed the claim. Age was not checked.';
      announce('Blind-signed claim issued. Age was not checked.');
      log.textContent = [
        'Requester supplied: over18=true',
        'Issuer signed the blinded request without checking age or identity.'
      ].join('\n');

      enable('cred-present', true);
      enable('cred-forge', true);
    })
  );

  const presentBtn = byId('cred-present') as HTMLButtonElement;
  presentBtn.addEventListener(
    'click',
    withBusy(presentBtn, async () => {
      const cred = state.credential.credential;
      if (!cred) return;
      const iss = await issuer();
      const ok = await verifyMessageSignature(iss.publicKey, cred.claim, cred.signature);
      setVerdict('cred-verdict', ok, ok ? 'VALID' : 'INVALID');
      status.textContent = ok ? 'Signature valid. Age and holder identity remain unverified.' : 'Verifier rejected the claim.';
      announce(ok ? 'Signature verified. Age and holder identity remain unverified.' : 'Credential rejected.');
      log.textContent = appendLines(log.textContent, [
        `Present "${cred.claim}"`,
        `  issuer signature valid?  ${ok}`,
        ok
          ? '  → signature accepted on the presented bytes. Age and holder identity remain unverified.'
          : '  → claim rejected; the issuer signature did not verify.'
      ]);
    })
  );

  const forgeBtn = byId('cred-forge') as HTMLButtonElement;
  forgeBtn.addEventListener(
    'click',
    withBusy(forgeBtn, async () => {
      const cred = state.credential.credential;
      const iss = await issuer();
      // The holder edits the claim they actually want, but the issuer only ever
      // signed over18=true — the signature no longer matches the altered claim.
      const forgedClaim = 'attribute:over21=true';
      const signature = cred ? cred.signature : randomBigIntBelow(iss.publicKey.n);
      const ok = await verifyMessageSignature(iss.publicKey, forgedClaim, signature);
      setVerdict('cred-verdict', ok, ok ? 'VALID' : 'REJECTED');
      status.textContent = ok
        ? 'Altered claim ACCEPTED — the signature was not bound to the exact attribute.'
        : 'Altered claim rejected — signature is bound to the exact attribute.';
      announce(ok ? 'Forged credential claim accepted — unexpected.' : 'Forged credential claim rejected.');
      log.textContent = appendLines(log.textContent, [
        `Present altered "${forgedClaim}" reusing the over18 signature`,
        `  issuer signature valid?  ${ok}  (signature is bound to the signed claim)`,
        ok
          ? '  → ACCEPTED. The attribute was successfully upgraded.'
          : '  → rejected; this signature does not verify the edited claim.'
      ]);
    })
  );
}

// ── Exhibit 5: blind Schnorr over Ed25519 ─────────────────────
function wireSchnorrExhibit(): void {
  const status = byId('schnorr-status');
  const log = byId('schnorr-log');

  const runBtn = byId('schnorr-run') as HTMLButtonElement;
  runBtn.addEventListener(
    'click',
    withBusy(runBtn, async () => {
      status.textContent = 'Running blind Schnorr over Ed25519…';
      announce('Running blind Schnorr signature');
      setVerdict('schnorr-verdict', null, '');

      const t = await runEcBlindSignatureDemo('Schnorr blind signature request');
      state.ec = t;

      log.textContent = [
        'Signer secret x is private; public P is shared.',
        `P  (public key)      = ${shortStr(t.publicKeyHex)}`,
        `R0 (signer commit)   = ${shortStr(t.signerNonceCommitmentHex)}`,
        '— requester blinds with random scalars —',
        `α                    = ${shortStr(t.alphaHex)}`,
        `β                    = ${shortStr(t.betaHex)}`,
        `R' = R0 + αG + βP    = ${shortStr(t.blindedCommitmentHex)}`,
        `c  = H(R',P,m)       = ${shortStr(t.challengeHex)}`,
        `c' = c + β  (to signer) = ${shortStr(t.blindedChallengeHex)}`,
        `s0 = k + c'·x (signer) = ${shortStr(t.partialSignatureHex)}`,
        `s  = s0 + α  (unblind) = ${shortStr(t.signatureSHex)}`,
        '',
        `verify: s·G == R' + c·P  →  ${t.verified}`,
        'The signer only saw (R0, c′, s0) — never m, R′, or s.'
      ].join('\n');

      setVerdict('schnorr-verdict', t.verified, t.verified ? 'VALID' : 'INVALID');
      status.textContent = `Blind Schnorr complete — signature is ${t.verified ? 'valid' : 'invalid'}.`;
      announce(`Blind Schnorr verification ${t.verified ? 'passed' : 'failed'}.`);
      enable('schnorr-tamper', true);
    })
  );

  byId('schnorr-tamper').addEventListener('click', () => {
    const t = state.ec;
    if (!t) return;
    // Flip the signature scalar s by one and re-verify.
    const tampered = (BigInt(`0x${t.signatureSHex}`) + 1n).toString(16).padStart(64, '0');
    const ok = verifyEcBlindSignature(t.signatureRHex, t.publicKeyHex, t.messageText, tampered);
    log.textContent = appendLines(log.textContent, [
      `Tampered s+1 = ${shortStr(tampered)}`,
      `verify: (s+1)·G == R' + c·P  →  ${ok}`,
      ok
        ? 'The curve equation still held after altering the scalar — that should be impossible.'
        : 'Altering the scalar breaks the curve equation: rejected.'
    ]);
    setVerdict('schnorr-verdict', ok, ok ? 'VALID' : 'REJECTED');
    status.textContent = ok
      ? 'Tampered Schnorr signature ACCEPTED — unexpected.'
      : 'Tampered Schnorr signature rejected.';
    announce(ok ? 'Tampered Schnorr signature accepted — unexpected.' : 'Tampered Schnorr signature rejected.');
  });
}

// ── Exhibit 6: timing comparison ──────────────────────────────
function wireCompareExhibit(): void {
  const log = byId('compare-log');

  const compareBtn = byId('compare-run') as HTMLButtonElement;
  compareBtn.addEventListener(
    'click',
    withBusy(compareBtn, async () => {
      log.textContent = 'Running RSA blind and EC blind demos for timing…';
      announce('Running timing comparison between RSA and EC blind signatures');

      const rsaStart = performance.now();
      const issuer = await createRsaIssuer();
      const request = await createBlindRequest('timing sample', issuer.publicKey);
      const blindedSig = issuer.signBlinded(request.blindedMessage);
      const sig = unblindSignature(blindedSig, request.blindingFactor, issuer.publicKey.n);
      const rsaOk = verifySignature(sig, request.messageRepresentative, issuer.publicKey.e, issuer.publicKey.n);
      const rsaMs = performance.now() - rsaStart;

      const ecStart = performance.now();
      const ec = await runEcBlindSignatureDemo('timing sample');
      const ecMs = performance.now() - ecStart;

      byId('cmp-rsa-time').textContent = `${rsaMs.toFixed(2)} ms`;
      byId('cmp-ec-time').textContent = `${ecMs.toFixed(2)} ms`;
      byId('cmp-rsa-ok').textContent = rsaOk ? 'valid' : 'invalid';
      byId('cmp-ec-ok').textContent = ec.verified ? 'valid' : 'invalid';

      log.textContent = [
        `RSA verify: ${rsaOk}`,
        `EC verify:  ${ec.verified}`,
        '',
        'RSA blind signatures need a large 2048-bit modulus and modular exponentiation.',
        'Ed25519 blind Schnorr uses 32-byte keys and fast curve-scalar multiplication.',
        'Most RSA time is keypair generation; both verify in well under a millisecond.'
      ].join('\n');

      const bothOk = rsaOk && ec.verified;
      announce(
        `Comparison complete. RSA: ${rsaMs.toFixed(0)}ms, EC: ${ecMs.toFixed(0)}ms. ` +
          (bothOk
            ? 'Both verified.'
            : `RSA verified: ${rsaOk}. EC verified: ${ec.verified}.`)
      );
    })
  );
}

// ── DOM / formatting utilities ────────────────────────────────
function setHtml(id: string, html: string): void {
  const target = document.getElementById(id);
  if (target) target.innerHTML = html;
}

function byId(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element: ${id}`);
  return el;
}

function appendLines(existing: string, lines: string[]): string {
  return [existing, '', ...lines].join('\n');
}

function shortHex(value: bigint): string {
  return `0x${shortStr(value.toString(16))}`;
}

function shortStr(hex: string): string {
  if (hex.length <= 28) return hex;
  return `${hex.slice(0, 12)}…${hex.slice(-12)}`;
}

function randomToken(prefix: string): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}-${hex}`;
}

function randomBigIntBelow(modulus: bigint): bigint {
  const bytes = new Uint8Array(256);
  crypto.getRandomValues(bytes);
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return (value % (modulus - 1n)) + 1n;
}
