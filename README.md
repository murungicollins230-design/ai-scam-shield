# AI Scam Shield — East Africa edition

**Paste a suspicious SMS, WhatsApp message, email or link. Get a risk verdict, the exact red flags, the trick being used, and what to do next.**

Live demo: **https://ai-scam-shield-rkjz.onrender.com**

Built for the PromptWars problem statement: *identify and assess digital scams such as phishing messages, fraudulent websites, fake offers, suspicious emails and social-engineering attempts; explain why content appears risky; help users make safer decisions through clear, actionable guidance.*

---

## The problem

Scams in Uganda and the region don't look like scams anymore. They wear the uniform of the thing you already trust:

- "I sent you 250,000 by mistake, please send it back" — mobile money reversal
- "Your MTN line will be deactivated in 24 hours" — fake telco messages
- "Pay 25,000 registration fee for this job" — fake jobs and scholarships
- "Your URA tax refund of 780,000 is waiting" — government impersonation
- "Download this app for an instant loan" — predatory loan apps

Most tools that detect this are built for US email and English banking. They miss `/=`, `UGX`, `*165#`, `0700...` numbers and the specific scripts used here. And most of them just say "phishing" — which tells a first-time smartphone user nothing about what to do in the next sixty seconds.

## What this does

1. **Verdict** — Looks Safe / Suspicious / Likely Scam / Dangerous, with a 0–100 risk score.
2. **Red flags highlighted in your own message** — the exact spans that triggered the score.
3. **The trick, named** — urgency, fear, greed, fake authority, false trust, scarcity.
4. **A checklist** — "do this now" and "don't do this", specific to the scam type.

It works in a few seconds, on a phone, without an account.

## How it works

Two layers, on purpose:

```
message ──▶ rules engine ──────────────────────────────▶ verdict + score + spans
              │  link analysis (offline, string only)
              │  43 weighted phrase signals
              │  structural rules (the shape of a scam)
              │  protective cues (negative weight)
              ▼
            optional LLM ──▶ plainer explanation
              │               (when the rules already found signals)
              └──────────────▶ cautious second opinion
                              (only when the rules found nothing; may raise
                               Looks Safe → Suspicious, never lowers)
```

**Layer 1: the rules engine.** Every signal has a weight; weights sum and are capped at 100. Four bands:

| Score | Verdict |
|---|---|
| 0–14 | Looks Safe |
| 15–39 | Suspicious |
| 40–69 | Likely Scam |
| 70–100 | Dangerous |

Structural rules encode the *shape* of a scam rather than single words: a threat paired with a payment demand, a promise paired with an upfront fee, a request for a PIN or OTP, a payment demanded through a personal mobile number. Each of those floors the score on its own, because each one is disqualifying in isolation.

Protective cues carry **negative** weight. "Do not share your PIN", "no payment is required", "pay to the school account, not to any individual" all lower the score. This is what stops the app from crying wolf on every message that mentions a PIN.

**Layer 2: the LLM.** Gemini rewrites the explanation in plain language. It never decides the verdict, never sets the score, and never produces the highlights. If it times out, errors, or there's no key, the app silently keeps the template text and shows "Rules engine (AI unavailable)". The demo cannot break because of an API.

There is one narrow exception, on purpose: when the rules score a message **below 15**, the LLM is asked for a second opinion. It may raise "Looks Safe" to "Suspicious" and nothing else — it can never lower a verdict, never jump to Dangerous, and if it is unavailable the score stays as it was. This covers brand-new scam wording and Kiswahili/Luganda messages that the pattern list does not know yet.

### Link analysis is fully offline

No URL is ever fetched. The engine parses the string: hostname, TLD, scheme, path, punycode (`xn--`), raw IP addresses, shorteners, suspicious file types, and whether the brand in the domain is actually that brand's official domain. `stanbic-ug.online` is flagged because it contains "stanbic" and is not `stanbicbank.co.ug`.

This is a deliberate trade-off. Fetching user-supplied URLs server-side is an SSRF hole and a privacy leak, and it makes the app slow and dependent on the scammer's server staying up. String analysis is instant, safe, and catches the actual attack here, which is a lie about who owns the domain.

## Scam categories

| Category | Tactic it exploits |
|---|---|
| Mobile money reversal | False trust + urgency |
| Fake telco messages (MTN/Airtel) | Fake authority |
| PIN / OTP / SIM-swap theft | Fear + fake authority |
| Fake jobs and scholarships | Greed + fake authority |
| Predatory and fake loan apps | Greed, then fear |
| Prize and promo scams | Greed + scarcity |
| Bank, URA and government impersonation | Fake authority + fear |
| Phishing links and fraudulent sites | Fear + urgency |
| Advance-fee, romance and gift cards | Greed + a small upfront payment |

Each category ships with its own explanation and its own two-column checklist. Details in [`data/scam_categories.md`](data/scam_categories.md).

## Test results

Two sets, both reported.

**Round 1 — the original 40.** [`data/testset.json`](data/testset.json): 30 scams across all categories, plus 10 **legitimate** hard negatives (a real MTN debit alert, a real URA receipt, a genuine recruiter email, a friend asking for a loan, a real OTP, a real school fees reminder). Split 25 dev / 15 holdout.

**Round 2 — fresh probes.** [`data/testset_round2.json`](data/testset_round2.json): 22 messages written by an independent reviewer after round 1 was built — 14 scams the first version missed (investment fraud, romance, gift cards, a courier link, a bare shortener, a spaced-out PIN, a loan threat, Kiswahili) and 8 legitimate messages it wrongly flagged (a genuine OTP, a friend asking for money, an invoice with an account number, a tax receipt, a courier notice, a bank debit alert, a job offer).

| Set | Flag accuracy | Precision | Recall | Exact band |
|---|---|---|---|---|
| Round 1, all 40 | 40/40 | 100% | 100% | 90.0% |
| Round 1, dev (25) | 25/25 | 100% | 100% | 88.0% |
| Round 1, holdout (15) | 15/15 | 100% | 100% | 93.3% |
| Round 2, fresh probes (22) | 22/22 | 100% | 100% | 100% |

Reproduce it yourself:

```bash
python eval.py
```

**Read this before quoting those numbers.** Round 2 started at 10/22 correct, which is what a fresh set does to a score tuned on its own data. The fixes above were then written against round 2, so round 2 is no longer unseen either. Both sets are small, synthetic and now partially tuned-on: treat the numbers as a regression suite, not a benchmark. The strongest signal is the false-positive column: all 18 legitimate messages across both sets come back clean, including a genuine OTP, a real debit alert and a friend asking for money. The remaining band disagreements are one level apart and mostly over-warning. Real-world validation is future work.

## Limitations

- **Synthetic test data.** 40 messages is a start, not a benchmark.
- **Strong English, basic Kiswahili and Luganda.** Core scam vocabulary is covered in those two languages; Sheng, full Luganda grammar and other regional languages are future work. The LLM second opinion helps with wording the rules have not seen.
- **Text only.** No screenshot/OCR input yet.
- **No link fetching** (deliberate, see above), so a scam site that uses a clean domain and a redirect chain can pass the URL checks. The message-level signals usually still catch it.
- **Free hosting is slow to wake.** The instance sleeps after inactivity; the first load can take ~50 seconds. Open it a few minutes before a demo.
- **Not legal or financial advice.** It gives a risk assessment, not a guarantee.

## Privacy and security

- Message bodies are never written to disk, never logged, never stored in a database.
- With the LLM enabled, the message text is sent to Google for the explanation only. Remove `LLM_API_KEY` and it never leaves the server.
- No URL is fetched, so no SSRF surface.
- User text is escaped before highlights are injected; spans are computed server-side from offsets, never by the LLM.
- Per-IP rate limiting and a daily cap on LLM calls protect the free quota.

## Run it locally

```bash
git clone https://github.com/murungicollins230-design/ai-scam-shield.git
cd ai-scam-shield
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
copy .env.example .env        # then add LLM_API_KEY, or leave blank
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000.

Without a key the app still runs, with template explanations.

| Variable | Purpose |
|---|---|
| `LLM_API_KEY` | Gemini key. Blank = rules + templates only |
| `LLM_BASE_URL` | OpenAI-compatible endpoint |
| `LLM_MODEL` | Verified on the free tier: `gemini-3.1-flash-lite` (`gemini-2.5-flash` is retired for new accounts) |
| `RATE_LIMIT_PER_MINUTE` | Per-IP cap, default 6 |
| `RATE_LIMIT_LLM_PER_DAY` | Global LLM budget, default 300 |
| `MAX_INPUT_CHARS` | Default 4000 |

## Project layout

```
app/
  main.py            FastAPI app, rate limits, static hosting
  llm.py             optional explanation layer, never touches the verdict
  rules/
    engine.py        scoring, spans, structural floors, verdicts
    signals.py       weighted signals, brand table, category copy
static/index.html    single-page frontend, no build step, no CDN
data/
  scam_categories.md the 9 categories and their tactics
  testset.json       40 labelled messages (round 1)
  testset_round2.json 22 fresh probes written after round 1
eval.py              metrics and confusion output
render.yaml          one-click deploy
```

## License

MIT — see [LICENSE](LICENSE).
