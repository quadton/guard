//! Text normalisation and similarity helpers shared by all text detectors.
//! They neutralise common filter-evasion tricks: zero-width characters,
//! leetspeak, separator padding and homoglyphs.

/// Lowercases, maps common leetspeak and homoglyphs, and strips invisible
/// formatting characters. Whitespace is collapsed to single spaces.
pub fn normalize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_space = true;
    for ch in input.chars() {
        if ch == '\u{200b}'
            || ch == '\u{200c}'
            || ch == '\u{200d}'
            || ch == '\u{2060}'
            || ch == '\u{feff}'
            || ch == '\u{00ad}'
        {
            continue;
        }
        let mapped: Option<char> = match ch {
            '0' | 'ο' | 'о' | 'Ｏ' => Some('o'),
            '1' | 'l' if ch == '1' => Some('i'),
            '3' | 'е' | 'Е' | 'ε' | '€' => Some('e'),
            '4' | '@' | 'а' | 'А' | 'α' => Some('a'),
            '5' | '$' | 'ѕ' | 'Ѕ' => Some('s'),
            '7' => Some('t'),
            '8' => Some('b'),
            '!' if ch == '!' => Some('i'),
            'р' | 'Р' | 'ρ' => Some('p'),
            'с' | 'С' => Some('c'),
            'у' | 'У' => Some('y'),
            'х' | 'Х' => Some('x'),
            'і' | 'І' => Some('i'),
            'к' | 'К' | 'κ' => Some('k'),
            'м' => Some('m'),
            'т' => Some('t'),
            'н' => Some('h'),
            'в' => Some('b'),
            'д' => Some('d'),
            'ɡ' => Some('g'),
            _ => None,
        };
        let lower: Vec<char> = ch.to_lowercase().collect();
        let out_ch = mapped.unwrap_or_else(|| lower.first().copied().unwrap_or(ch));
        if out_ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else if !out_ch.is_control() {
            out.push(out_ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

/// Aggressive form used for username lookalike comparison: normalised, with
/// only ASCII alphanumerics kept and common multi-letter lookalikes folded.
pub fn skeleton(input: &str) -> String {
    let norm = normalize(input);
    let mut out = String::with_capacity(norm.len());
    let chars: Vec<char> = norm.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() {
            match (chars[i], chars[i + 1]) {
                ('r', 'n') => {
                    out.push('m');
                    i += 2;
                    continue;
                }
                ('v', 'v') => {
                    out.push('w');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Byte-length Levenshtein distance over Unicode scalar values.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// 0.0..=1.0 similarity derived from edit distance.
pub fn similarity(a: &str, b: &str) -> f32 {
    let la = a.chars().count();
    let lb = b.chars().count();
    let max = la.max(lb);
    if max == 0 {
        return 1.0;
    }
    1.0 - (levenshtein(a, b) as f32 / max as f32)
}

/// Whether `haystack` contains `needle` after normalisation. For single words
/// this matches word-ish boundaries loosely, which is intentional: it catches
/// `f r e e n i t r o` style padding only when the needle itself has no spaces.
pub fn contains_normalized(haystack: &str, needle: &str) -> bool {
    let n = normalize(needle);
    if n.is_empty() {
        return false;
    }
    let h = normalize(haystack);
    if h.contains(&n) {
        return true;
    }
    // Also try with all separators removed so "f.r.e.e" matches "free".
    if !n.contains(' ') && n.len() >= 4 {
        let compact_h: String = h.chars().filter(|c| c.is_alphanumeric()).collect();
        let compact_n: String = n.chars().filter(|c| c.is_alphanumeric()).collect();
        return compact_h.contains(&compact_n);
    }
    false
}

/// Uppercase letter share among cased letters: `(ratio, letter_count)`.
pub fn caps_ratio(input: &str) -> (f32, usize) {
    let mut upper = 0usize;
    let mut letters = 0usize;
    for ch in input.chars() {
        if ch.is_alphabetic() {
            letters += 1;
            if ch.is_uppercase() {
                upper += 1;
            }
        }
    }
    if letters == 0 {
        return (0.0, 0);
    }
    (upper as f32 / letters as f32, letters)
}

/// Approximate emoji count, including keycap/ZWJ sequences as one.
pub fn count_emoji(input: &str) -> u32 {
    let mut count = 0u32;
    let mut prev_was_zwj = false;
    let mut prev_was_regional = false;
    for ch in input.chars() {
        let cp = ch as u32;
        if ch == '\u{200d}' {
            prev_was_zwj = true;
            continue;
        }
        if ch == '\u{fe0f}' || ch == '\u{20e3}' {
            continue;
        }
        let is_emoji = (0x1F300..=0x1FAFF).contains(&cp)
            || (0x2600..=0x27BF).contains(&cp)
            || (0x1F000..=0x1F2FF).contains(&cp)
            || (0x1F1E6..=0x1F1FF).contains(&cp)
            || (0x2B00..=0x2BFF).contains(&cp)
            || (0x2190..=0x21FF).contains(&cp)
            || (0x2300..=0x23FF).contains(&cp);
        if is_emoji {
            // A regional-indicator pair counts as one flag.
            if (0x1F1E6..=0x1F1FF).contains(&cp) && prev_was_regional {
                prev_was_regional = false;
                continue;
            }
            let regional = (0x1F1E6..=0x1F1FF).contains(&cp);
            if !prev_was_zwj {
                count += 1;
            }
            prev_was_regional = regional;
        } else {
            prev_was_regional = false;
        }
        prev_was_zwj = false;
    }
    count
}

/// Counts user mentions (`<@id>`, `<@!id>`) and role mentions (`<@&id>`),
/// excluding `@everyone` / `@here` which are counted separately.
pub fn count_mentions(input: &str) -> (u32, u32, u32) {
    let mut users = 0u32;
    let mut roles = 0u32;
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'@' {
            if bytes[i + 2] == b'&' {
                if let Some(end) = find_mention_end(bytes, i + 3) {
                    roles += 1;
                    i = end;
                }
            } else {
                let start = if bytes[i + 2] == b'!' { i + 3 } else { i + 2 };
                if let Some(end) = find_mention_end(bytes, start) {
                    users += 1;
                    i = end;
                }
            }
        }
        i += 1;
    }
    let everyone =
        input.matches("@everyone").count() as u32 + input.matches("@here").count() as u32;
    (users, roles, everyone)
}

fn find_mention_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() && j < start + 24 {
        if bytes[j] == b'>' {
            if j > start && bytes[start..j].iter().all(|b| b.is_ascii_digit()) {
                return Some(j);
            }
            return None;
        }
        j += 1;
    }
    None
}

/// Collapses whitespace and lowercases without leet mapping — used for
/// duplicate-message detection so two identical messages compare equal.
pub fn canonical_message(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            last_space = false;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_leetspeak_and_homoglyphs() {
        assert_eq!(normalize("FR€E N1TR0"), "free nitro");
        assert_eq!(normalize("h\u{200b}ello"), "hello");
    }

    #[test]
    fn capsule_ratio_ignores_digits() {
        let (r, n) = caps_ratio("HELLO world 123");
        assert_eq!(n, 10);
        assert!((r - 0.5).abs() < 0.01);
    }

    #[test]
    fn counts_emoji_and_mentions() {
        assert_eq!(count_emoji("hi 🔥🔥😂"), 3);
        let (u, r, e) = count_mentions("hey <@123> <@&456> <@!789> @everyone");
        assert_eq!((u, r, e), (2, 1, 1));
    }

    #[test]
    fn levenshtein_basic() {
        assert_eq!(levenshtein("discord", "disc0rd"), 1);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
    }

    #[test]
    fn detects_padded_words() {
        assert!(contains_normalized(
            "this is f r e e n i t r o",
            "f r e e n i t r o"
        ));
        assert!(contains_normalized("f.r.e.e", "free"));
        assert!(!contains_normalized("hello world", "nitro"));
    }
}
