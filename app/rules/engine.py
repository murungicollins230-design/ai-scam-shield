"""Deterministic rules engine.

analyze(text) -> verdict, score, flagged spans, tactic, explanation, advice.
No network calls. No storage. Pure function.
"""

import re
from .signals import (
    BAD_TLDS, BRANDS, BRAND_NAMES, CATEGORY_COPY, SHORTENERS,
    SIGNALS, SUSPICIOUS_FILES,
)

# Lowercase + homoglyph folding, length preserving so offsets stay valid.
HOMO = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g", "ο": "o",
    "α": "a", "ε": "e", "ι": "i", "ν": "v", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "κ": "k", "μ": "m", "η": "n", "ᴏ": "o", "ⅼ": "l",
    "０": "0", "１": "1", "３": "3",
}

URL_RE = re.compile(
    r"""(?xi)
    (?:
        https?://[^\s<>"']+
      | www\.[^\s<>"']+
      | \b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*
        \.(?:com|net|org|info|xyz|top|click|online|link|site|shop|icu|cyou|sbs|rest|
             biz|live|club|ug|io|me|app|tk|ml|ga|cf|apk|zip|mov|ke|co|ly)
        (?:/[^\s<>"']*)?
    )
    """
)

NEGATION = re.compile(
    r"(?:\bnot|\bnever|\bdon'?t|\bdoesn'?t|\bdidn'?t|\bcan'?t|\bwon'?t|\bcannot)\s*$"
)
VERDICTS = ((70, "Dangerous"), (40, "Likely Scam"), (15, "Suspicious"), (0, "Looks Safe"))


def normalize(text: str) -> str:
    out = []
    for ch in text.lower():
        ch = ch[0] if len(ch) > 1 else ch
        out.append(HOMO.get(ch, ch))
    return "".join(out)


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:!?)]}\"'")


def _host_of(url: str) -> str:
    u = url.lower().strip()
    u = re.sub(r"^[a-z]+://", "", u)
    u = u.split("/")[0].split("?")[0].split("#")[0]
    if "@" in u:
        u = u.split("@")[-1]
    u = u.split(":")[0]
    return u.strip(".")


def _lev(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brand_hit(host: str) -> str | None:
    """Return the impersonated brand if the host uses a brand without being official.

    Match whole labels only: `ura-refund-ug.top` splits to ura/refund/ug and hits,
    while `natura.com`, `nirajournal.org` and `pricepolice.com` stay clean.
    """
    tokens = re.split(r"[.\-_]", host)
    for brand, official in BRANDS.items():
        if brand not in tokens:
            continue
        if any(host == o or host.endswith("." + o) for o in official):
            continue
        return brand
    return None


def url_flags(url: str) -> list[tuple[str, int, str]]:
    flags: list[tuple[str, int, str]] = []
    host = _host_of(url)
    if not host:
        return flags
    path = url.lower()

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        flags.append(("Link points to a raw IP address", 35, "phishing_links"))
    if "xn--" in host:
        flags.append(("Link uses encoded characters to disguise its name", 30, "phishing_links"))
    if host in SHORTENERS:
        flags.append(("Shortened link hides the real destination", 20, "phishing_links"))
    if url.lower().startswith("http://"):
        flags.append(("Link is not encrypted (http, not https)", 10, "phishing_links"))
    if path.endswith(SUSPICIOUS_FILES) or any(f in path for f in SUSPICIOUS_FILES):
        flags.append(("Link downloads an app or file", 30, "phishing_links"))

    tld = host.rsplit(".", 1)[-1]
    if tld in BAD_TLDS:
        flags.append((f"Unusual domain ending (.{tld})", 18, "phishing_links"))

    brand = _brand_hit(host)
    if brand:
        flags.append((f"Domain imitates {BRAND_NAMES.get(brand, brand.title())}", 42, "phishing_links"))
    else:
        for label in host.split(".")[:-1]:
            if len(label) < 4 or label in BRANDS:
                continue
            for b in list(BRANDS) + ["stanbic", "centenary", "airtel", "mtn"]:
                if b.startswith(label[:3]) and 0 < _lev(label, b) <= 1:
                    flags.append((f"Domain looks like {brand or b.title()}", 30, "phishing_links"))
                    return flags
    if host.count("-") >= 2:
        flags.append(("Domain uses several hyphens to look official", 8, "phishing_links"))
    return flags


def _score_to_verdict(score: int) -> str:
    for floor, name in VERDICTS:
        if score >= floor:
            return name
    return "Looks Safe"


def analyze(text: str) -> dict:
    text = (text or "").strip()
    norm = normalize(text)
    spans: list[dict] = []
    matched: dict[str, int] = {}
    cat_sum: dict[str, int] = {}
    total = 0

    def add(label: str, weight: int, start: int, end: int, cat: str, sid: str) -> None:
        nonlocal total
        total += weight
        matched[sid] = matched.get(sid, 0) + 1
        cat_sum[cat] = cat_sum.get(cat, 0) + max(weight, 0)
        spans.append({
            "start": start, "end": end, "label": label,
            "weight": weight, "category": cat, "text": text[start:end],
        })

    # --- links ---
    impersonated = False
    for m in URL_RE.finditer(norm):
        raw = _clean_url(text[m.start():m.end()])
        if not raw:
            continue
        for label, weight, cat in url_flags(raw):
            if label.startswith(("Domain imitates", "Domain looks like")):
                impersonated = True
            add(label, weight, m.start(), m.start() + len(raw), cat, f"url:{label}")

    # --- phrase signals ---
    for sid, label, weight, cat, pattern in SIGNALS:
        for m in re.finditer(pattern, norm, re.IGNORECASE):
            if weight > 0 and NEGATION.search(norm[max(0, m.start() - 12):m.start()]):
                continue
            if sid in matched:
                break  # count each signal once; repeats inflate the score
            add(label, weight, m.start(), m.end(), cat, sid)

    # --- structural rules (the defining shapes of a scam) ---
    has = lambda *ids: any(i in matched for i in ids)
    urls_present = bool(URL_RE.search(norm))
    phone_present = bool(re.search(r"\b0\d{9}\b|\b07\d{2}\s?\d{3}\s?\d{3}\b", norm))
    has_link_or_number = urls_present or phone_present

    money = has("fee_pay", "pay_money", "pay_to_number")
    promise = has("prize_win", "trust_platform", "easy_money", "refund_bait",
                  "loan_promise") or bool(
        re.search(r"\b(?:job|hiring|vacancy|internship|employment|salary)\b", norm))
    threat = has("threat_block", "threat_arrest", "threat_expose", "sim_swap")

    floors = []
    reason_flags: list[dict] = []
    if has("asks_pin", "asks_pin_rev", "spaced_pin", "asks_bank"):
        floors.append((78, "Asks you to hand over a secret"))
    if promise and money:
        floors.append((72, "Wants payment before delivering a promise"))
    if threat and money:
        floors.append((75, "Pairs a threat with a payment demand"))
    if threat and has("asks_id"):
        floors.append((72, "Demands your ID while threatening you"))
    if has_link_or_number and urls_present and money:
        floors.append((70, "Collects money through a link"))
    if money and phone_present:
        floors.append((55, "Collects money through a personal mobile number"))
    if re.search(r"\.(?:apk|exe|scr|msi)\b", norm):
        floors.append((85, "Sends a downloadable app or program"))
    if (re.search(r"\b(?:otp|verification code|6[- ]digit code|pin)\b", norm)
            and re.search(r"\b(?:forward|send|share|read|give|tell)\b", norm)
            and not has("protect_pin", "protect_never")):
        floors.append((80, "Tells you to pass on a code or PIN"))
    if has("gift_card") and re.search(r"\bcodes?\b", norm):
        floors.append((78, "Asks for gift-card codes, a one-way payment"))
    if has("invest_promise") and re.search(r"\d[\d,\.]{2,}", norm):
        floors.append((72, "Promises a return that no real investment guarantees"))
    if has("romance_fee") and (money or re.search(r"\bpay\b", norm)):
        floors.append((72, "Pairs a windfall story with an upfront payment"))
    if has("loan_threat"):
        floors.append((72, "Threatens you over a loan or debt"))
    if has("swahili_prize") and has("swahili_fee"):
        floors.append((72, "A win in Kiswahili that needs a fee first"))
    if impersonated and (money or phone_present):
        floors.append((75, "Uses a fake brand domain to collect money or a number"))
    if has("prize_win") and (has("asks_id", "asks_bank") or money):
        floors.append((60, "A prize that needs your personal details or a fee"))
    if has("asks_id") and (has("avoid_losing", "sim_swap") or threat):
        floors.append((65, "Wants your ID to stop your line being cut off"))

    if floors:
        total = max(total, max(f for f, _ in floors))
        for _, label in floors:
            reason_flags.append({
                "start": 0, "end": 0, "label": label, "labels": [label], "weight": 0,
                "category": "structural", "text": "", "structural": True,
            })

    total = max(0, min(100, total))
    verdict = _score_to_verdict(total)

    # --- category + tactic ---
    cat_sum.pop("protective", None)
    cat_sum.pop("generic", None)
    category = max(cat_sum, key=cat_sum.get) if cat_sum else "generic"
    if not cat_sum and not floors:
        category = "generic"
    copy = CATEGORY_COPY.get(category, CATEGORY_COPY["generic"])

    # --- de-duplicate and merge overlapping highlights ---
    spans = [s for s in spans if s["end"] > s["start"]]
    spans.sort(key=lambda s: (s["start"], -(s["end"] - s["start"])))
    merged: list[dict] = []
    for s in spans:
        if merged and s["start"] < merged[-1]["end"]:
            if s["end"] > merged[-1]["end"]:
                merged[-1]["end"] = s["end"]
                merged[-1]["text"] = text[merged[-1]["start"]:merged[-1]["end"]]
            merged[-1]["labels"].append(s["label"])
        else:
            merged.append({**s, "labels": [s["label"]]})
    for s in merged:
        s["label"] = s["labels"][0]

    pressure = [s["label"] for s in merged if s["weight"] > 0] + [r["label"] for r in reason_flags]
    unique_pressure = list(dict.fromkeys(pressure))[:4]

    if verdict == "Looks Safe":
        explanation = (
            "We found no clear scam signals in this message. That does not make it "
            "guaranteed safe: if it asks you for money, a PIN or personal details, "
            "verify it through an official number you look up yourself."
        )
    else:
        lead = (
            f"{len(unique_pressure)} warning sign{'s' if len(unique_pressure) != 1 else ''} "
            f"point to {copy['tactic'].lower()}. " if unique_pressure else ""
        )
        explanation = lead + copy["explain"]

    return {
        "score": total,
        "verdict": verdict,
        "category": category,
        "tactic": copy["tactic"],
        "flags": merged + reason_flags,
        "explanation": explanation,
        "advice": {"do": copy["do"], "avoid": copy["avoid"]},
        "engine": "rules",
        "signals": sorted({k for k in matched if not k.startswith("url:")}),
        "disclaimer": (
            "This is a risk assessment, not a guarantee. No system catches every scam."
        ),
    }
