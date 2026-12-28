# crypto-lab-blind-sign

## What It Is
This browser lab demonstrates blind signature workflows across three engines: a textbook RSA blind signature (`BigInt` modular arithmetic for blinding/unblinding), the **RFC 9474 blind RSA** construction specified by the IRTF Crypto Forum Research Group (full EMSA-PSS encoding with SHA-384, finalized signatures verified by the browser's native `crypto.subtle.verify`), and a Schnorr blind signature flow over `Ed25519`. The demo walks the full blind, sign, unblind, and verify lifecycle one real step at a time, with concrete transcripts for requester and signer views, an explicit "why blinding works" derivation, an optional small-numbers mode that runs the same primitives over a readable toy RSA key so learners can watch the blinding factor cancel, and an envelope animation of the blind/stamp/unblind mechanism. It also includes applied exhibits for Chaum-style e-cash, anonymous voting tokens, and self-asserted blind-signed bearer claims in which the merchant, ballot box, and verifier each perform a genuine signature check against the issuer's persistent public key. Blind signatures solve the problem of obtaining a valid signature on a message without revealing the message to the signer at issuance time. The code shows issuance unlinkability and concrete signature-verification checks; rejecting the demonstrated tampering does not establish security against every forgery attack.

The e-cash exhibit has one mint, one signing key and an in-memory set of spent serials. Reloading the page starts a fresh mint. Deployed payment systems need persistent redemption state and their own issuance, settlement and privacy rules.

The RFC 9474 engine is checked **byte-for-byte against the official Appendix A test vectors** for both the `RSABSSA-SHA384-PSS-Randomized` and `RSABSSA-SHA384-PSSZERO-Deterministic` variants. (Note: RFC 9474 §4.2 writes `EMSA-PSS-ENCODE(msg, bit_len(n))`, but the official vectors and the `RSASSA-PSS-VERIFY` it invokes require `emBits = bit_len(n) - 1`, which is what this implementation uses.)

## When to Use It
- Use blind signatures for e-cash issuance when a bank must authorize spendable tokens without learning which token a user will later spend.
- Use blind-signed voting tokens when an authority must enforce one-person-one-token while staying unable to link token issuance to a specific ballot.
- Compare a signed bearer claim with verified eligibility. The requester supplies `over18=true`. The issuer signs a blinded message without checking age or binding the token to a person. Presentation verifies the signature on those bytes.
- Use blind signatures for anti-abuse access tokens when services need issuer-approved tokens but want separation between issuer logs and redemption logs.
- Do not use blind signatures when accountability and signer-side auditability of exact signed content are mandatory, because the signer intentionally does not see the final message.
- Do NOT treat this as production code — it is a teaching demo and the textbook RSA/Schnorr engines are written for clarity, not for hardened or constant-time deployment.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-blind-sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/)**

The protocol exhibit runs blind → sign → unblind → verify **one real step at a time**: each button executes its own modular arithmetic, the signer view only ever holds blinded values, and a *Tamper & re-verify* action flips one bit of the signature to show verification rejecting it. To build intuition it layers three teaching aids on top of the real math: a **"Why does blinding work?"** callout that walks the homomorphic identity `Sign(m·r^e) = m^d·r` explicitly and shows the blinding factor cancelling under `r^-1`; a **"Small numbers" mode** that runs the identical primitives over a genuine toy RSA key (`n = 61·53 = 3233`, `e = 17`, `d = 2753`) so every value — `m`, `r`, `m·r^e`, `s'`, `s` — is a short integer you can read in full and watch `r` cancel by hand; and an **envelope animation** in which the blinding factor `r` (shown as a colored envelope) seals `m`, the signer applies a `^d` stamp, and the same envelope peels away to reveal the recovered signature. A **"New to RSA?"** disclosure defines `n`, `e`, `d`, and the sign/verify exponentiations before the transcript equations appear. The applied exhibits are cryptographically real, not mocked — the e-cash merchant, ballot box, and credential verifier each call `verifySignature` against the issuer's persistent public key. Every exhibit includes a negative case: altered coins and ballot tokens fail the signature check, a re-spent coin fails the freshness check (no double spend), and an altered credential claim fails because the signature is bound to the exact attribute. The RFC 9474 exhibit adds a **"Why the extra padding?"** note bridging the textbook model to EMSA-PSS with a one-line gloss on SHA-384, MGF1, salt, and the message prefix, followed by the 2026 delayed-target RSA attack model. A dedicated Schnorr-blind (Ed25519) exhibit walks the elliptic-curve variant with its α/β blinding scalars — mapped back to RSA's single `r` as "same idea, different group" — and the RSA vs EC panel reports measured timings for both engines.

The last tab is a Python **Challenge**. Students predict which check stops each attempt.

## Challenge: Which Check Stops It?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-blind-sign/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| three places with the key that each trusts and whether it keeps a ledger, six signatures, and eight attempts in order | a list of eight answers: `"accepted"`, `"signature"` or `"ledger"` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes every signature with its own textbook blind RSA, under three fresh RSA-2048 keys, and lets the three places check the attempts in order.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks the signature check first and then the ledger. |
| The starter, which answers `"accepted"` for everything | none | In every game at least three attempts are stopped. |
| A program that asks for a valid signature only | none | In every game the ledger stops at least one attempt. |
| The best guess without the facts | 1 in 1,044 | The answers are drawn first, and the 1,044 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The game uses the textbook scheme of exhibits 1, 3, 4 and 5, not RFC 9474. The three keys are made once for a page and serve all its games, as an issuer's key does.

The rules of the game are in `src/challenge/which-check-stops-it.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `blind-sign-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, with keys of 1,024 bits, because plain Python is slow. Its source is in [`python/`](python/), with its own [README](python/README.md).

## Blind RSA and the 2026 delayed-target attack

[Shea et al., IACR ePrint 2026/2131](https://eprint.iacr.org/2026/2131) demonstrated that temporary access to a raw RSA signing oracle can enable later offline forgery without factoring the public modulus or recovering its private key. Their **1024-bit** experiment used `2^32` oracle queries and 1,380 CPU core-years. Blind RSA exposes the issuer's raw operation on client-chosen blinded integers even though RFC 9474 uses PSS encoding for the finished signature. The authors extrapolate lower security margins for larger keys; they did **not** demonstrate a 2048- or 4096-bit forgery.

This is a delayed-target RSA setting, distinct from the one-more-RSA assumption used in the RFC 9474 proof. The paper does not invalidate that proof, but the proof does not by itself quantify this separate oracle-assisted threat. Ordinary padded RSA-PSS signing without a raw signing oracle is outside the attack model. For an interactive explanation, see [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/#oracle-without-factoring); this lab shows the issuance primitive, not the full-scale attack. The authors suggest shorter issuer-key epochs, larger keys, and eventually protocols with suitable zero-knowledge proofs or post-quantum replacements; these are deployment considerations, not changes to this educational implementation.

Quantum computers already exist. Fault tolerance keeps errors in check during a calculation. Q-Day would require enough capacity and speed to break a deployed public-key system in practice. The research discussed here concerns a separate risk on ordinary computers.

## Blind Schnorr concurrency and new research

Exhibit 6 implements the textbook, one-commitment blind Schnorr protocol over Ed25519. It remains vulnerable to ROS attacks under concurrent issuance; the comparison table describes this implementation, not every blind Schnorr variant. Limiting concurrency is not a general production-security guarantee.

[Fuchsbauer, Regen and Sulyok, ePrint 2026/2276](https://eprint.iacr.org/2026/2276) (preprint, September 30, 2026) introduce Schnorr² and Okamoto-Schnorr² with conditional proofs of concurrent one-more unforgeability in the algebraic group and random oracle models. Schnorr² assumes algebraic one-more discrete-logarithm hardness; Okamoto-Schnorr² assumes discrete-logarithm hardness. These different protocols use two signer commitments and a nonlinear response. **Neither variant is implemented here.** This research does not repair the textbook protocol or establish a new standard.

## What Can Go Wrong
- Blinding factor reuse: reusing the same `r` across requests can create correlation across blinded messages and erode unlinkability.
- Invalid blinding factor math: if `gcd(r, n) != 1`, unblinding fails and careless recovery logic can leak protocol state or cause signature rejection loops.
- Weak challenge binding in Schnorr blind signatures: if the challenge hash is not bound to commitment, public key, and message together, signature malleability or forgery avenues appear.
- Unsafely signing arbitrary blinded payloads: issuers that do not enforce issuance policy can become signature or token laundering oracles.
- Temporary raw-RSA oracle access: even a policy-compliant blind-RSA issuer signs blinded inputs that can be used for the 2026 delayed-target forgery attack; PSS on the final message does not eliminate this separate attack model.
- Broken double-spend controls in e-cash deployments: if serial uniqueness tracking is missing or inconsistent, the same blind-signed coin can be redeemed multiple times.

## Real-World Usage
- GNU Taler: uses Chaumian blind signatures so exchanges issue digital cash without learning which specific coins customers later spend.
- Cashu: implements Chaumian e-cash mints where blinded outputs are signed by the mint and later redeemed with payer privacy.
- Privacy Pass (blind RSA deployments): uses RFC 9474 blinded token issuance so anti-bot issuers can sign tokens without seeing the final redeemable token value.
- Apple Private Access Tokens: uses the Privacy Pass / RFC 9474 model with blinded token issuance to separate attestation issuance from redemption identity.
- RFC 9474 (RSA Blind Signatures): the [IRTF/CFRG Informational specification](https://www.rfc-editor.org/info/rfc9474/) implemented in the "RFC 9474 Blind RSA" exhibit, defining the EMSA-PSS-based blind RSA variants used above.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-blind-sign
cd crypto-lab-blind-sign
npm install
npm run dev
```

## Tests

Use a supported Node runtime (Node24 is used by CI) and `npm ci` for the locked Noble curves/hashes v2 graph. The custom blind-Schnorr verifier accepts canonical scalars and prime-order points with a nonidentity signer key, contains malformed-input/arithmetic failures, and has an independently derived fixed-transcript control. These checks do not repair the concurrent ROS limitation described above.
- `npm test` — run the Vitest suite ( textbook RSA and Schnorr correctness/unblinding/tamper-rejection, the toy small-numbers blind signature over a genuine RSA key (`e·d ≡ 1 mod φ(n)`, `s == m^d`), the modular-arithmetic helpers, and RFC 9474 byte-exact conformance against the official Appendix A vectors plus native WebCrypto round-trips for both variants)
- `npm run test:a11y` — run the Playwright suite against the production build ( zero axe-core WCAG 2.1 A/AA violations in both themes, plus a **claims suite** (`e2e/claims.spec.ts`) asserting each exhibit's headline verdict against values the page itself computed. The small-numbers exhibit publishes its whole key, so every integer it prints — `r^e`, `m·r^e`, `(m')^d`, `r^-1`, `s'·r^-1`, `s^e` — is re-derived independently and checked, including that the unblinded `s` equals the separately computed `m^d`; the real 2048-bit exhibit is checked for the property it teaches, that the signer's panel holds the blinded message and never the message representative, the blinding factor or the final signature; both tamper actions are checked to be genuine plus-one / one-bit edits of the real signature that the verifier then rejects; the RFC 9474 exhibit is checked to be accepted by the browser's own `crypto.subtle.verify` and rejected after a one-bit flip, in both variants; and the e-cash, voting and credential exhibits are checked to fail on the *right* one of their two independent checks — a double spend on freshness while the signature is still valid, a forged coin on the signature before freshness is reached, and an upgraded claim on a signature bound to the exact attribute)
- `npm run build` — type-check and produce the production bundle

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **RSA blind signatures.** F. Denis, F. Jacobs, C. A. Wood. RSA Blind Signatures. RFC 9474, 2023. [doi:10.17487/RFC9474](https://doi.org/10.17487/RFC9474). The published RSA blind-signature protocol specification.
- **RSA-PSS primitive.** K. Moriarty (editor), B. Kaliski, J. Jonsson, A. Rusch. PKCS #1: RSA Cryptography Specifications Version 2.2. RFC 8017, RFC Editor, 2016. [doi:10.17487/RFC8017](https://doi.org/10.17487/RFC8017). The RSA signature encoding and verification specification used with the blind-signature profile.
- **Original blind-signature construction.** David Chaum. Blind Signatures for Untraceable Payments. Advances in Cryptology — Proceedings of CRYPTO 82, pp. 199–203, 1983. [doi:10.1007/978-1-4757-0602-4_18](https://doi.org/10.1007/978-1-4757-0602-4_18). Chaum’s original blind-signature construction supplies the foundation for obtaining a signature while hiding its message during issuance and for the e-cash learning path. The separate RFC 9474 reference defines the modern blind RSA-PSS profile actually implemented here.
- **Security of Chaum's RSA blind signature.** Mihir Bellare, Chanathip Namprempre, David Pointcheval, Michael Semanko. The Power of RSA Inversion Oracles and the Security of Chaum's RSA-Based Blind Signature Scheme. Financial Cryptography (FC 2001), pp. 319–338, 2002. [doi:10.1007/3-540-46088-8_25](https://doi.org/10.1007/3-540-46088-8_25). Introduces the one-more-RSA-inversion problems and uses them to prove Chaum's RSA-based blind signature secure in the random-oracle model: the blinding that Exhibit 1 walks through, and the source of the one-more-RSA assumption that Exhibits 2 and 7 name.
- **Security proof for blind RSA-PSS (RSA-BSSA).** Anna Lysyanskaya. Security Analysis of RSA-BSSA. Public-Key Cryptography – PKC 2023, pp. 251–280, 2023. [doi:10.1007/978-3-031-31368-4_10](https://doi.org/10.1007/978-3-031-31368-4_10). Analyses RSA-BSSA, the blind RSA-PSS scheme of Denis, Jacobs and Wood that became RFC 9474, and proves it one-more unforgeable in the random-oracle model under the one-more-RSA assumption: the proof model that Exhibits 2 and 7 keep apart from the 2026 delayed-target attack.
- **Interactive attacks on blind Schnorr and the ROS problem.** Claus Peter Schnorr. Security of Blind Discrete Log Signatures against Interactive Attacks. Information and Communications Security (ICICS 2001), pp. 1–12, 2001. [doi:10.1007/3-540-45600-7_1](https://doi.org/10.1007/3-540-45600-7_1). Describes a parallel attack on blind Schnorr and blind Okamoto-Schnorr signatures in which ℓ sessions with the signer yield ℓ + 1 signatures, and ties security against it to the ROS problem: the assumption that Exhibit 7 explains for the textbook protocol of Exhibit 6.
- **ROS attack on concurrent blind Schnorr.** Fabrice Benhamouda, Tancrède Lepoint, Julian Loss, Michele Orrù, Mariana Raykova. On the (in)Security of ROS. Journal of Cryptology 35(4), 2022. [doi:10.1007/s00145-022-09436-0](https://doi.org/10.1007/s00145-022-09436-0). Journal version of the EUROCRYPT 2021 paper that Exhibits 6 and 7 cite: it solves ROS in polynomial time once the number of concurrent sessions exceeds log p, which gives practical one-more forgeries against blind Schnorr signatures and makes the textbook protocol of Exhibit 6 unsafe under concurrent issuance.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-384, used by this lab’s RFC 9474 RSA-PSS encoding. The signature padding and blind-signing protocol are separately specified by RFC 8017 and RFC 9474.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [MuSig Gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Ring Sign](https://systemslibrarian.github.io/crypto-lab-ring-sign/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [PSI Gate](https://systemslibrarian.github.io/crypto-lab-psi-gate/)

<!-- END GENERATED RELATED DEMOS -->
