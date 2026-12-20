use std::fmt;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;
use crate::wordlist::WORDLIST;

pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*()-_=+[]{}:;,.?";
const AMBIGUOUS_CHARS: &str = "Il1O0|";

/// Strength classification derived from estimated password entropy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthTier {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

/// Result of estimating password or passphrase strength.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyReport {
    pub bits: f64,
    pub tier: StrengthTier,
    pub has_lowercase: bool,
    pub has_uppercase: bool,
    pub has_digits: bool,
    pub has_symbols: bool,
    pub length: usize,
}

/// Generated secret value with entropy estimate. Zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedSecret {
    pub value: String,
    #[zeroize(skip)]
    pub entropy: EntropyReport,
}

impl GeneratedSecret {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("value", &"[REDACTED]")
            .field("entropy", &self.entropy)
            .finish()
    }
}

/// Configuration for random character-based password generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    pub custom_symbols: Option<String>,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            custom_symbols: None,
        }
    }
}

/// Configuration for diceware-style passphrase generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 5,
            separator: "-".to_owned(),
            capitalize: true,
            include_number: false,
        }
    }
}

/// Returns an unbiased uniformly random index in `0..upper` using CSPRNG rejection sampling.
fn uniform_index(upper: usize) -> usize {
    debug_assert!(upper > 0);
    if upper <= 1 {
        return 0;
    }
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    loop {
        let candidate = OsRng.next_u64();
        if candidate < zone {
            return (candidate % upper_u64) as usize;
        }
    }
}

fn filter_pool(chars: &str, exclude_ambiguous: bool) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len());
    for ch in chars.chars() {
        if exclude_ambiguous && AMBIGUOUS_CHARS.contains(ch) {
            continue;
        }
        if !out.contains(&ch) {
            out.push(ch);
        }
    }
    out
}

/// Generates a cryptographically secure random password according to `options`.
pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedSecret, VaultError> {
    if !(8..=128).contains(&options.length) {
        return Err(VaultError::InvalidGeneratorOptions(format!(
            "password length {} out of range (expected 8..=128)",
            options.length
        )));
    }

    let mut class_pools: Vec<Vec<char>> = Vec::with_capacity(4);
    if options.uppercase {
        let pool = filter_pool("ABCDEFGHIJKLMNOPQRSTUVWXYZ", options.exclude_ambiguous);
        if !pool.is_empty() {
            class_pools.push(pool);
        }
    }
    if options.lowercase {
        let pool = filter_pool("abcdefghijklmnopqrstuvwxyz", options.exclude_ambiguous);
        if !pool.is_empty() {
            class_pools.push(pool);
        }
    }
    if options.digits {
        let pool = filter_pool("0123456789", options.exclude_ambiguous);
        if !pool.is_empty() {
            class_pools.push(pool);
        }
    }
    if options.symbols {
        let raw = options.custom_symbols.as_deref().unwrap_or(DEFAULT_SYMBOLS);
        let pool = filter_pool(raw, options.exclude_ambiguous);
        if !pool.is_empty() {
            class_pools.push(pool);
        }
    }

    if class_pools.is_empty() {
        return Err(VaultError::InvalidGeneratorOptions(
            "at least one non-empty character class must be enabled".to_owned(),
        ));
    }

    if options.length < class_pools.len() {
        return Err(VaultError::InvalidGeneratorOptions(format!(
            "length {} is shorter than enabled character classes ({})",
            options.length,
            class_pools.len()
        )));
    }

    let mut combined_pool: Vec<char> = Vec::new();
    for pool in &class_pools {
        for &ch in pool {
            if !combined_pool.contains(&ch) {
                combined_pool.push(ch);
            }
        }
    }

    let mut chars: Vec<char> = Vec::with_capacity(options.length);
    // Guarantee at least one character from each enabled class.
    for pool in &class_pools {
        chars.push(pool[uniform_index(pool.len())]);
    }
    // Fill remaining positions from the combined deduplicated alphabet.
    while chars.len() < options.length {
        chars.push(combined_pool[uniform_index(combined_pool.len())]);
    }
    // Unbiased Fisher-Yates shuffle.
    for i in (1..chars.len()).rev() {
        let j = uniform_index(i + 1);
        chars.swap(i, j);
    }

    let value: String = chars.iter().collect();
    chars.fill('\0');
    chars.zeroize();

    let entropy = estimate_entropy(&value);
    Ok(GeneratedSecret { value, entropy })
}

/// Generates a cryptographically secure diceware-style passphrase using the embedded wordlist.
pub fn generate_passphrase(options: &PassphraseOptions) -> Result<GeneratedSecret, VaultError> {
    if !(3..=12).contains(&options.word_count) {
        return Err(VaultError::InvalidGeneratorOptions(format!(
            "passphrase word_count {} out of range (expected 3..=12)",
            options.word_count
        )));
    }

    let mut words: Vec<String> = Vec::with_capacity(options.word_count);
    for _ in 0..options.word_count {
        let word = WORDLIST[uniform_index(WORDLIST.len())];
        if options.capitalize {
            let mut w_chars = word.chars();
            let cap = match w_chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().collect::<String>();
                    s.push_str(w_chars.as_str());
                    s
                }
                None => String::new(),
            };
            words.push(cap);
        } else {
            words.push(word.to_owned());
        }
    }

    if options.include_number {
        let target_idx = uniform_index(words.len());
        let digit = uniform_index(10);
        words[target_idx].push_str(&digit.to_string());
    }

    let value = words.join(&options.separator);
    for w in &mut words {
        w.zeroize();
    }

    // Compute diceware entropy: word_count * log2(WORDLIST.len()) + optional digit placement.
    let wordlist_bits = (options.word_count as f64) * (WORDLIST.len() as f64).log2();
    let number_bits = if options.include_number {
        ((options.word_count * 10) as f64).log2()
    } else {
        0.0
    };
    let mut report = estimate_entropy(&value);
    let diceware_bits = ((wordlist_bits + number_bits) * 10.0).round() / 10.0;
    report.bits = diceware_bits;
    report.tier = tier_from_bits(diceware_bits);

    Ok(GeneratedSecret {
        value,
        entropy: report,
    })
}

fn tier_from_bits(bits: f64) -> StrengthTier {
    if bits < 40.0 {
        StrengthTier::Weak
    } else if bits < 60.0 {
        StrengthTier::Fair
    } else if bits < 80.0 {
        StrengthTier::Strong
    } else {
        StrengthTier::VeryStrong
    }
}

/// Estimates the entropy in bits and strength tier of a password or passphrase.
#[must_use]
pub fn estimate_entropy(password: &str) -> EntropyReport {
    let chars: Vec<char> = password.chars().collect();
    let length = chars.len();
    if length == 0 {
        return EntropyReport {
            bits: 0.0,
            tier: StrengthTier::Weak,
            has_lowercase: false,
            has_uppercase: false,
            has_digits: false,
            has_symbols: false,
            length: 0,
        };
    }

    let has_lowercase = chars.iter().any(|c| c.is_ascii_lowercase());
    let has_uppercase = chars.iter().any(|c| c.is_ascii_uppercase());
    let has_digits = chars.iter().any(|c| c.is_ascii_digit());
    let has_symbols = chars
        .iter()
        .any(|c| c.is_ascii_punctuation() || c.is_ascii_whitespace());
    let has_non_ascii = chars.iter().any(|c| !c.is_ascii());

    let mut pool: usize = 0;
    if has_lowercase {
        pool += 26;
    }
    if has_uppercase {
        pool += 26;
    }
    if has_digits {
        pool += 10;
    }
    if has_symbols {
        pool += 32;
    }
    if has_non_ascii {
        pool += 128;
    }

    if pool == 0 {
        return EntropyReport {
            bits: 0.0,
            tier: StrengthTier::Weak,
            has_lowercase,
            has_uppercase,
            has_digits,
            has_symbols,
            length,
        };
    }

    let raw_bits = (length as f64) * (pool as f64).log2();

    // Penalize highly repetitive strings (e.g. "aaaaaaaaaaaa").
    let mut unique: Vec<char> = Vec::new();
    for &c in &chars {
        if !unique.contains(&c) {
            unique.push(c);
        }
    }
    let uniqueness_ratio = (unique.len() as f64) / (length as f64);

    // Penalize sequential ASCII runs (e.g. "123456", "abcdef").
    let mut seq_pairs = 0usize;
    for pair in chars.windows(2) {
        let a = pair[0] as i64;
        let b = pair[1] as i64;
        if (b - a).abs() == 1 {
            seq_pairs += 1;
        }
    }
    let seq_penalty = if length > 2 {
        (seq_pairs as f64) / ((length - 1) as f64) * 0.55
    } else {
        0.0
    };

    // Combine penalties gently so genuinely random passwords keep nearly full score.
    let rep_factor = if length >= 4 && uniqueness_ratio < 0.5 {
        0.35 + uniqueness_ratio
    } else {
        1.0
    };
    let effective_bits = (raw_bits * rep_factor * (1.0 - seq_penalty)).max(0.0);
    let rounded = (effective_bits * 10.0).round() / 10.0;

    EntropyReport {
        bits: rounded,
        tier: tier_from_bits(rounded),
        has_lowercase,
        has_uppercase,
        has_digits,
        has_symbols,
        length,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn wordlist_meets_size_and_uniqueness_invariants() {
        assert!(
            WORDLIST.len() >= 1024,
            "wordlist has only {} words",
            WORDLIST.len()
        );
        let mut seen = HashSet::new();
        for &word in WORDLIST {
            assert!(
                !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase()),
                "invalid word: {word:?}"
            );
            assert!(seen.insert(word), "duplicate word in WORDLIST: {word:?}");
        }
    }

    #[test]
    fn password_generator_respects_bounds_classes_and_ambiguity() {
        let too_short = PasswordOptions {
            length: 7,
            ..PasswordOptions::default()
        };
        assert!(generate_password(&too_short).is_err());

        let too_long = PasswordOptions {
            length: 129,
            ..PasswordOptions::default()
        };
        assert!(generate_password(&too_long).is_err());

        let none_enabled = PasswordOptions {
            length: 16,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
            custom_symbols: None,
        };
        assert!(generate_password(&none_enabled).is_err());

        let empty_custom = PasswordOptions {
            length: 16,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: true,
            exclude_ambiguous: false,
            custom_symbols: Some(String::new()),
        };
        assert!(generate_password(&empty_custom).is_err());

        let opts = PasswordOptions {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
            custom_symbols: Some("!@#".to_owned()),
        };
        for _ in 0..20 {
            let generated = generate_password(&opts).unwrap();
            let s = generated.as_str();
            assert_eq!(s.chars().count(), 24);
            assert!(s.chars().any(|c| c.is_ascii_uppercase()));
            assert!(s.chars().any(|c| c.is_ascii_lowercase()));
            assert!(s.chars().any(|c| c.is_ascii_digit()));
            assert!(s.chars().any(|c| "!@#".contains(c)));
            assert!(!s.chars().any(|c| AMBIGUOUS_CHARS.contains(c)));
            assert!(generated.entropy.bits >= 80.0);

            let dbg = format!("{generated:?}");
            assert!(dbg.contains("[REDACTED]"));
            assert!(!dbg.contains(s));
        }
    }

    #[test]
    fn passphrase_generator_respects_options() {
        assert!(
            generate_passphrase(&PassphraseOptions {
                word_count: 2,
                ..PassphraseOptions::default()
            })
            .is_err()
        );
        assert!(
            generate_passphrase(&PassphraseOptions {
                word_count: 13,
                ..PassphraseOptions::default()
            })
            .is_err()
        );

        let opts = PassphraseOptions {
            word_count: 6,
            separator: ".".to_owned(),
            capitalize: true,
            include_number: true,
        };
        let generated = generate_passphrase(&opts).unwrap();
        let parts: Vec<&str> = generated.as_str().split('.').collect();
        assert_eq!(parts.len(), 6);
        assert!(
            parts
                .iter()
                .all(|p| p.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        );
        assert!(generated.as_str().chars().any(|c| c.is_ascii_digit()));
        assert!(generated.entropy.bits >= 60.0);
    }

    #[test]
    fn entropy_estimates_tiers_accurately() {
        assert_eq!(estimate_entropy("").tier, StrengthTier::Weak);
        assert_eq!(estimate_entropy("12345678").tier, StrengthTier::Weak);
        assert_eq!(estimate_entropy("aaaaaaaaaaaa").tier, StrengthTier::Weak);
        assert!(estimate_entropy("correct-horse-battery-staple").bits >= 80.0);
        assert_eq!(
            estimate_entropy("Tr0ub4dor&3!xK9#pQ2$").tier,
            StrengthTier::VeryStrong
        );
    }
}
