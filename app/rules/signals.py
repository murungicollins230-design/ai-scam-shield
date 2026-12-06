"""Signal definitions for the rules engine.

Everything here is deterministic and offline: no network access, ever.
URLs are analysed as strings only (host, TLD, scheme, path).
"""

BAD_TLDS = {
    "xyz", "top", "click", "online", "link", "site", "shop", "icu", "cyou",
    "sbs", "rest", "biz", "info", "live", "club", "cam", "work", "loan",
    "review", "country", "stream", "download", "racing", "win", "bid",
    "trade", "date", "faith", "gq", "tk", "ml", "ga", "cf", "men", "click",
    "zip", "mov", "lol", "quest", "monster", "cyou",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc", "bit.do",
    "t.ly", "lnkd.in", "shorte.st", "adf.ly", "s.id", "clck.ru",
}

SUSPICIOUS_FILES = (".apk", ".exe", ".zip", ".rar", ".scr", ".msi", ".jar")

# brand -> official hostnames (or suffixes)
BRANDS = {
    "mtn": ["mtn.co.ug", "mtn.com", "mtn.ug", "mtn.com.ug"],
    "airtel": ["airtel.co.ug", "airtel.com", "airtel.africa"],
    "stanbic": ["stanbicbank.co.ug", "stanbic.com"],
    "centenary": ["centenarybank.co.ug"],
    "dfcu": ["dfcubank.com"],
    "equity": ["equitybank.co.ug"],
    "absa": ["absabank.co.ug"],
    "standardchartered": ["sc.com", "standardchartered.co.ug"],
    "bankofafrica": ["bankofafrica.co.ug"],
    "ura": ["ura.go.ug"],
    "nira": ["nira.go.ug"],
    "police": ["police.go.ug"],
    "nssf": ["nssfug.org"],
    "jumia": ["jumia.co.ug", "jumia.com"],
    "dstv": ["dstv.com", "dstv.co.ug"],
    "google": ["google.com", "google.co.ug"],
    "facebook": ["facebook.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "instagram": ["instagram.com"],
    "safaricom": ["safaricom.co.ke"],
    "unicef": ["unicef.org"],
    "undp": ["undp.org"],
}

# Short display names for the UI
BRAND_NAMES = {
    "mtn": "MTN", "airtel": "Airtel", "stanbic": "Stanbic", "centenary": "Centenary",
    "dfcu": "dfcu", "equity": "Equity", "absa": "Absa", "ura": "URA", "nira": "NIRA",
    "police": "Uganda Police", "nssf": "NSSF", "jumia": "Jumia", "dstv": "DStv",
    "google": "Google", "facebook": "Facebook", "whatsapp": "WhatsApp",
    "safaricom": "Safaricom", "unicef": "UNICEF", "undp": "UNDP",
}

# (id, label shown in UI, weight, category, regex)
SIGNALS = [
    # --- urgency ---
    ("urgency_now", "Creates urgency", 10, "generic",
     r"\b(?:right now|immediately|urgent(?:ly)?|act now|today only|before midnight|before \d{1,2}\s?(?:am|pm)|within \d{1,2} ?(?:hours?|minutes?|hrs?)|in \d{1,2} ?(?:hours?|minutes?)|last chance|expires? (?:today|tonight)|deadline|hurry)\b"),
    ("urgency_countdown", "Sets a countdown", 12, "generic",
     r"\b(?:\d{1,2}|twenty[- ]four|thirty) ?(?:hours?|minutes?|mins?|hrs?)\b[^.\n]{0,25}\b(?:or|before|left|remaining)\b"),

    # --- threat / fear ---
    ("threat_block", "Threatens to block or close your account", 14, "generic",
     r"\b(?:will be|has been|is being) (?:deactivated|suspended|blocked|closed|locked|deleted|terminated|disconnected)\b"),
    ("threat_arrest", "Threatens arrest or legal action", 22, "authority_impersonation",
     r"\b(?:arrest(?:ed)?|court summons|legal action|lawsuit|police case|warrant)\b"),
    ("threat_expose", "Threatens to shame or expose you", 20, "loan_apps",
     r"\b(?:post your photo|call your contacts|your contacts|expose you|shame you|tell your (?:family|friends|boss))\b"),

    # --- money asks ---
    ("fee_pay", "Asks you to pay a fee", 20, "generic",
     r"\b(?:registration|activation|processing|clearance|release|service|handling|application|visa|tax|clearance|customs|booking|delivery|consultation)\s+(?:fee|charge|payment)\b"),
    ("pay_to_number", "Tells you to send money to a mobile number", 18, "generic",
     r"\b(?:send|pay|deposit|transfer|top ?up)\b[^.\n]{0,40}\b(?:to\s+)?(?:0\d{9}|\+256\d{9}|07\d{2}\s?\d{3}\s?\d{3})\b"),
    ("prize_win", "Claims you have won something", 16, "prizes_promos",
     r"\b(?:you (?:have|'ve) won|you are a winner|you have been selected|winner|lottery|jackpot|claim your (?:prize|car|money|cash))\b"),
    ("too_good", "Offer is too good to be true", 8, "generic",
     r"\b(?:no experience (?:needed|required)|no collateral|no guarantor|instant(?:ly)?|free of charge|up to \d+% off)\b"),
    ("easy_money", "Promises easy money", 10, "generic",
     r"\b(?:earn|make|get)\b[^.\n]{0,20}\b(?:\d[\d,\.]*\s?(?:k|m|/=|ugx|shs?)|\d{2,3},\d{3})\b[^.\n]{0,20}\b(?:per day|daily|a day|per week|weekly|monthly|a month)\b|\b\d[\d,\.]*\s?(?:/=|ugx|shs?)\s?(?:per|a|each)\s+(?:day|week|month)\b"),

    # --- identity / credentials ---
    ("asks_id", "Asks for your ID or NIN", 18, "generic",
     r"\b(?:send|share|reply with|provide|confirm|submit|give|using|enter|type)\b[^.\n]{0,40}\b(?:national id|id number|nin|passport|date of birth|photo of your id|copy of your id)\b"),
    ("asks_pin", "Asks for your PIN or password", 45, "credential_theft",
     r"\b(?:send|share|forward|reply with|enter|confirm|give|tell|read|provide|input)\b[^.\n]{0,45}\b(?:pin|otp|one[- ]time password|password|cvv|card number|verification code|6[- ]digit code|security code)\b"),
    ("asks_pin_rev", "PIN mentioned right after an action", 40, "credential_theft",
     r"\b(?:pin|otp|verification code)\b[^.\n]{0,30}\b(?:to (?:cancel|reverse|activate|verify|confirm|unlock|receive|claim))\b"),
    ("asks_bank", "Asks for bank or card details", 30, "credential_theft",
     r"\b(?:bank details|account number and|card details|full card number|card number and cvv|mobile money number and pin)\b"),
    ("asks_docs", "Asks you to send documents or a photo", 12, "generic",
     r"\b(?:send|share|attach)\b[^.\n]{0,25}\b(?:your photo|a photo|photocopy|scanned copy|screenshot of)\b"),

    # --- secrecy ---
    ("secrecy", "Asks you to keep it secret", 18, "generic",
     r"\b(?:do not tell|don'?t tell|keep (?:this|it) (?:secret|between us|private)|between you and me|don'?t inform|without telling)\b"),

    # --- fake authority ---
    ("claims_authority", "Claims to be an official body", 12, "authority_impersonation",
     r"\b(?:this is (?:the )?(?:uganda )?police|ministry of|government of|this is (?:mtn|airtel) (?:customer care|care)|from the bank fraud|fraud desk|revenue authority|immigration)\b"),
    ("refund_bait", "Offers a refund or relief fund", 16, "authority_impersonation",
     r"\b(?:tax refund|refund of|relief fund|covid|government (?:grant|fund)|unclaimed (?:funds|money)|compensation)\b"),

    # --- impersonation / trust ---
    ("trust_platform", "Borrows trust from a platform you use", 8, "fake_jobs",
     r"\b(?:we (?:saw|reviewed|found) your (?:cv|profile|resume)|your (?:cv|profile) on|shortlisted|you have been selected for (?:an? )?(?:interview|internship|job))\b"),
    ("hospital_story", "Uses a personal sob story", 12, "momo_reversal",
     r"\b(?:my child is (?:sick|in hospital)|my (?:child|mother|son|daughter) is in (?:hospital|the clinic)|i am (?:stuck|stranded)|emergency)\b"),
    ("made_mistake", "Claims money was sent to you by mistake", 22, "momo_reversal",
     r"\b(?:mistakenly|by mistake|by error|sent (?:you )?(?:money )?(?:to your number )?(?:by|in) (?:mistake|error)|wrong number|reverse the (?:transaction|payment))\b"),

    # --- advance payment / structure ---
    ("pay_money", "Demands a payment", 14, "generic",
     r"\b(?:send|pay|deposit)\s+(?:usd|ugx|\$|ksh)?\s?\d[\d,\.]{2,}"),
    ("overpayment_keep", "Offers you a share to keep", 14, "momo_reversal",
     r"\bkeep the (?:rest|change|difference|balance|remainder)\b"),
    ("sim_swap", "Mentions a SIM swap", 30, "credential_theft",
     r"\bsim (?:swap|swapping|will be swapped|replacement)\b"),
    ("account_urgent", "Pushes you to verify or lose access", 18, "phishing_links",
     r"\b(?:verify (?:your )?(?:account|identity)|sign in to (?:avoid|prevent|restore)|avoid (?:deletion|suspension|closure)|re-?activate your account)\b"),
    ("parcel_hold", "Says a parcel is held for payment", 16, "phishing_links",
     r"\b(?:parcel|package|shipment|courier|delivery)\b[^.\n]{0,40}\b(?:held|detained|customs|clearance|fee)\b"),
    ("loan_promise", "Promises a fast loan", 14, "loan_apps",
     r"\b(?:loan|credit|borrow|cash)\b[^.\n]{0,30}\b(?:instant|in \d+ minutes?|no collateral|no guarantor|up to|qualify)\b"),
    ("overdue", "Claims a debt is overdue", 8, "loan_apps",
     r"\boverdue\b"),
    ("avoid_losing", "Tells you to act to avoid losing your line", 12, "fake_telco",
     r"\b(?:avoid|prevent)\s+(?:losing|deactivation|being (?:blocked|disconnected))\b"),

    # --- protective (negative weight: honesty cues) ---
    ("protect_pin", "Warns you not to share your PIN", -25, "protective",
     r"\b(?:do not|don'?t|never) share (?:your |this )?(?:pin|otp|code|password)\b"),
    ("protect_never", "Says the sender will never ask for secrets", -20, "protective",
     r"\b(?:we will never|will never) (?:ask|request)\b|\bnever share this code\b"),
    ("protect_no_fee", "Says no payment is required", -30, "protective",
     r"\b(?:no (?:payment|fee|money) (?:is )?(?:required|needed)|free of charge|not to any individual)\b"),
    ("official_ussd", "Uses an official USSD self-service code", -12, "protective",
     r"\b\*(?:165|175|150|185|100|144)\b"),
]

# Category -> (tactic name, one-line explanation, do list, avoid list)
CATEGORY_COPY = {
    "momo_reversal": {
        "tactic": "False trust and urgency",
        "explain": (
            "This is the mobile money reversal trick. A stranger claims they sent you "
            "money by mistake and needs it back, sometimes offering to let you keep a "
            "cut. The money is either never sent, or it is a stolen deposit that the "
            "real owner will reverse, leaving you out of pocket."
        ),
        "do": [
            "Open your own MTN or Airtel menu and check your balance and statement.",
            "If money really arrived, report it to the telco, not to the sender.",
            "Keep records: screenshot the message and the transaction ID.",
        ],
        "avoid": [
            "Do not send money to any number given in the message.",
            "Do not share your PIN, even to 'reverse' a transaction.",
            "Do not trust a balance shown in an SMS; check the menu yourself.",
        ],
    },
    "fake_telco": {
        "tactic": "Fake authority",
        "explain": (
            "This message pretends to come from MTN or Airtel. Real telco messages do "
            "not ask you to send your ID by SMS, and they never ask for a PIN. The goal "
            "is to register a SIM in your name, take over your line, or charge you for "
            "a bundle that does not exist."
        ),
        "do": [
            "Dial the official code yourself: *165# for MTN, *175# for Airtel.",
            "Visit a service centre or call the number printed on your SIM pack.",
            "Report the message to your operator so they can block the sender.",
        ],
        "avoid": [
            "Do not reply with your ID number or a photo of your ID.",
            "Do not dial USSD codes sent to you by SMS.",
            "Do not click a bundle link in a text message.",
        ],
    },
    "credential_theft": {
        "tactic": "Fear plus fake authority",
        "explain": (
            "Someone is trying to get the one thing that unlocks your money: your PIN, "
            "OTP, card number or password. Banks, telcos and government offices never "
            "ask for these. Anyone who does is stealing from you, however official the "
            "message looks."
        ),
        "do": [
            "Stop the conversation. Do not reply.",
            "Call your bank on the number printed on your card.",
            "If you already shared a code, call the bank now and ask them to freeze the account.",
        ],
        "avoid": [
            "Never share a PIN or OTP, not even with 'staff'.",
            "Never read a code aloud on a phone call.",
            "Never enter your PIN on a page opened from a link.",
        ],
    },
    "fake_jobs": {
        "tactic": "Greed plus fake authority",
        "explain": (
            "This is a fake job or scholarship. It borrows the name of a real employer, "
            "university or agency and asks for money before any interview or contract. "
            "A genuine employer pays you; it never charges you to be hired."
        ),
        "do": [
            "Search for the vacancy on the organisation's own careers page.",
            "Verify the recruiter's email domain matches the company website.",
            "Ask for the offer letter and contract before paying anything.",
        ],
        "avoid": [
            "Do not pay registration, visa or processing fees to a person.",
            "Do not send your ID or photo before a verified interview.",
            "Do not trust 'today only' deadlines.",
        ],
    },
    "loan_apps": {
        "tactic": "Greed, then fear",
        "explain": (
            "This is a predatory or fake loan offer. It promises instant cash with no "
            "checks, then either charges an upfront fee that never returns a loan, or "
            "threatens to shame you using the contacts on your phone."
        ),
        "do": [
            "Check whether the lender is licensed by Bank of Uganda.",
            "Borrow only through an app from the official Play Store or App Store.",
            "If you are being threatened, report to the police and to Bank of Uganda.",
        ],
        "avoid": [
            "Never install an APK sent by link or message.",
            "Never pay an 'activation fee' before receiving a loan.",
            "Never grant a loan app access to your contacts or photos.",
        ],
    },
    "prizes_promos": {
        "tactic": "Greed plus scarcity",
        "explain": (
            "This is a prize scam. You cannot win a draw you never entered, and a real "
            "prize never requires you to pay tax or a release fee first. The 'tax' or "
            "'fee' is the whole point of the scam."
        ),
        "do": [
            "Check the promotion on the company's official page or app.",
            "Remember that real winners are contacted through official channels.",
            "Report the message to the brand being impersonated.",
        ],
        "avoid": [
            "Do not pay any fee to release a prize.",
            "Do not send your ID or bank details to claim a win.",
            "Do not click shortened links.",
        ],
    },
    "authority_impersonation": {
        "tactic": "Fake authority and fear",
        "explain": (
            "This message impersonates a government body such as URA, NIRA or the "
            "police. These offices do not demand payment or personal details over SMS "
            "or WhatsApp, and they do not give you hours to comply."
        ),
        "do": [
            "Verify through the official portal: ura.go.ug, nira.go.ug.",
            "Walk into the nearest office and ask, with the message in hand.",
            "Report the number to the institution being impersonated.",
        ],
        "avoid": [
            "Do not pay anyone to 'avoid arrest'.",
            "Do not submit your NIN, date of birth or bank details to a link.",
            "Do not reply to the message.",
        ],
    },
    "phishing_links": {
        "tactic": "Fear and urgency",
        "explain": (
            "This is a phishing link. The domain imitates a brand you trust so you will "
            "type your password or card details on a page the scammer controls. The "
            "address is the giveaway: the real name appears in the wrong place."
        ),
        "do": [
            "Open the official app, or type the address yourself.",
            "Check the domain carefully, right to left, before the first slash.",
            "Report the link to the brand so it can be taken down.",
        ],
        "avoid": [
            "Do not click the link.",
            "Do not enter a password or card number on a page you reached from a message.",
            "Do not trust a padlock alone; many scam sites have HTTPS.",
        ],
    },
    "generic": {
        "tactic": "Pressure tactics",
        "explain": (
            "This message uses pressure and a request that a legitimate organisation "
            "would not make in this way. Slow down and verify it through a channel you "
            "chose yourself."
        ),
        "do": [
            "Verify the sender through an official number or app you already have.",
            "Ask someone you trust to read it with you.",
            "Report it if it turns out to be a scam.",
        ],
        "avoid": [
            "Do not send money or personal details in a hurry.",
            "Do not click links from unexpected messages.",
            "Do not let anyone rush you.",
        ],
    },
}
