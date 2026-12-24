//! Built-in filter vocabularies used by AutoMod and anti-spam. Administrators
//! can extend every list with custom words, phrases and regex rules.

/// Strong profanity (matched as whole normalised substrings).
pub const PROFANITY: &[&str] = &[
    "fuck",
    "fucking",
    "fucked",
    "motherfucker",
    "shit",
    "bullshit",
    "bitch",
    "bastard",
    "asshole",
    "dickhead",
    "cunt",
    "twat",
    "wanker",
    "prick",
    "bollocks",
    "arsehole",
];

/// Common slurs used for harassment. Kept deliberately short here; extendable
/// through custom AutoMod word lists.
pub const SLURS: &[&str] = &[
    "faggot",
    "fag",
    "nigger",
    "nigga",
    "retard",
    "tranny",
    "kike",
    "spic",
    "chink",
    "wetback",
    "coon",
    "dyke",
    "towelhead",
];

/// Scam and solicitation phrases common in Discord phishing and fraud.
pub const SCAM_PHRASES: &[&str] = &[
    "free nitro",
    "nitro giveaway",
    "gift nitro",
    "claim your nitro",
    "claim your prize",
    "you have won",
    "you've won",
    "airdrop",
    "crypto giveaway",
    "double your bitcoin",
    "double your crypto",
    "steam gift",
    "free robux",
    "free vbucks",
    "work from home",
    "dm for promo",
    "check my profile",
    "onlyfans",
    "click here to claim",
    "limited time offer",
    "verify your wallet",
    "connect your wallet",
    "seed phrase",
];

/// Authority words attackers add to a name to look official.
pub const AUTHORITY_KEYWORDS: &[&str] = &[
    "admin",
    "administrator",
    "moderator",
    "mod ",
    "mods",
    "owner",
    "staff",
    "support",
    "official",
    "helper",
    "security",
    "guard",
    "manager",
    "founder",
    "ceo",
    "dev",
    "developer",
];

/// File extensions commonly abused to deliver malware.
pub const RISKY_EXTENSIONS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "ps1", "jar", "hta", "lnk", "reg", "cpl", "dll", "apk", "dmg", "app", "sh", "run", "iso",
    "img", "zip", "rar", "7z", "ace", "cab", "docm", "xlsm", "pptm",
];

/// Keyword fragments seen in fake Nitro, giveaway, crypto and wallet scams.
pub const PHISHING_KEYWORDS: &[&str] = &[
    "nitro",
    "giveaway",
    "free gift",
    "claim",
    "airdrop",
    "crypto",
    "steam gift",
    "robux",
    "vbucks",
    "wallet",
    "validate",
    "verification",
    "suspension",
    "your account will be",
    "login code",
    "verify now",
    "limited offer",
    "reward",
];
