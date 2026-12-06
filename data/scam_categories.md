# Scam categories (East Africa)

Eight categories. Each one lists the manipulation tactic it exploits, the
signals the rules engine looks for, and the safe action shown to the user.

Tactic vocabulary (kept small and consistent so the UI can name it):
**urgency**, **fear**, **greed**, **authority**, **trust**, **scarcity**.

---

## 1. Mobile money reversal (`momo_reversal`)

The "I sent you money by mistake" trick, or a fake reversal notice that needs
a PIN to "cancel".

- Tactic: urgency + greed (keep a cut) + trust (polite, apologetic tone)
- Signals: unexpected incoming-money claim, request to return funds to a
  *different* number, overpayment offer, "reverse"/"cancel" plus PIN request,
  unverifiable sender identity
- Safe action: check your own MoMo balance and statement first; never send
  money to a number you were given in a message; report to 100 (MTN) / 100
  (Airtel) if a real reversal is claimed.

## 2. Fake telco messages (`fake_telco`)

Impersonating MTN or Airtel: SIM registration, line deactivation, network
upgrade, "free bundle" activation.

- Tactic: fear (lose your line) + greed (free data)
- Signals: brand name in text but no official short code, request for ID
  number or photo of national ID, threat to deactivate within hours, offer
  well below market price, lookalike domain
- Safe action: dial the official code yourself (*165# MTN, *175# Airtel) or
  visit a service centre; ignore the link.

## 3. PIN / OTP / SIM-swap theft (`credential_theft`)

Any message that wants the secret: PIN, OTP, card number, or a SIM swap
"cancellation".

- Tactic: fear + authority ("fraud desk", "security team")
- Signals: explicit request for PIN/OTP/card/CVV, "read me the code we just
  sent", forward-code-to-agent, SIM swap countdown, login link asking for
  credentials
- Safe action: no bank, telco or government officer ever asks for a PIN or
  OTP. Hang up and call the number on your card.

## 4. Fake jobs and scholarships (`fake_jobs`)

Real-sounding vacancies, internships, UN/NGO placements, study abroad
scholarships — that cost a "registration", "visa" or "processing" fee.

- Tactic: greed (salary) + authority (UN, NGO, big company) + scarcity
- Signals: upfront fee before any interview or contract, pay to a personal
  mobile money number, no company domain in the sender address, urgency
  ("today only", "slot closes Friday"), request for ID/photo early
- Safe action: genuine employers never charge candidates. Verify the
  vacancy on the organisation's own careers page.

## 5. Predatory and fake loan apps (`loan_apps`)

"Instant loan, no collateral" that needs an activation fee, or an overdue
threat that names your contacts.

- Tactic: greed (easy money) + fear (threats, shame, exposure)
- Signals: APK download link, fee before disbursement, threat to contact
  your phonebook or publish your photo, no registered lender name, pressure
  to pay to a personal number
- Safe action: only use lenders licensed by Bank of Uganda; never install an
  app from a link in a message; a real lender never asks for an upfront fee.

## 6. Prize and promo scams (`prizes_promos`)

"You have won" draws, lotteries, promo codes, betting bonuses.

- Tactic: greed + scarcity (claim before midnight) + authority (brand draw)
- Signals: win you never entered, tax or "release fee" to claim, request for
  ID/bank details to receive a prize, shortener link, urgency deadline
- Safe action: you cannot win a draw you never entered. Real prizes never
  require payment to release them.

## 7. Bank, URA and government impersonation (`authority_impersonation`)

Tax refunds, court summons, suspended national ID, relief funds.

- Tactic: authority + fear + urgency (48 hours, arrest)
- Signals: government body named with no official domain, refund that needs
  bank details, threat of arrest or court, payment to avoid legal action,
  request for NIN plus date of birth
- Safe action: verify on the official portal (ura.go.ug, nira.go.ug) or walk
  into the office. Government never collects money over WhatsApp.

## 8. Phishing links and fraudulent websites (`phishing_links`)

Parcel fees, suspended accounts, "verify your login" pages.

- Tactic: fear (account closed, parcel held) + urgency
- Signals: lookalike or hyphenated brand domain, unusual TLD (.top, .xyz,
  .click, .online), punycode/`xn--` host, raw IP address, http:// not https://,
  URL shortener hiding the real destination, credential form on a non-brand
  domain
- Safe action: don't click. Open the official app or type the address
  yourself.

---

## 9. Advance-fee, romance and gift cards (`advance_fee`)

"Invest 100,000, get 300,000 in 7 days." "I am an army captain with 2.5
million dollars to ship to you." "Buy Google Play cards and send me the codes."

- Tactic: greed, plus a small real payment in front of a large imaginary one
- Signals: guaranteed or doubled returns, a stranger with a large sum to move,
  an upfront shipping/customs/clearance fee, gift-card purchase with the codes
  sent to the sender
- Safe action: never pay to receive a larger sum, and never send gift-card
  codes. Check the scheme with a regulator, not through the sender's links.

---

## Scoring model

Every signal carries a weight. Weights are summed, capped at 100, and mapped:

| Score | Verdict |
|---|---|
| 0-14 | Looks Safe |
| 15-39 | Suspicious |
| 40-69 | Likely Scam |
| 70-100 | Dangerous |

A single hard signal (a PIN/OTP request, or a credential form on a lookalike
domain) floors the score at 70 regardless of the total: one of those is
enough on its own.
