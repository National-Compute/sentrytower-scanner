//! Exact integer `MicroUsd` budget planning, depth presets, and token plans.

use crate::policies::ModelPolicy;
use allen_types::money::MICRO_USD_PER_USD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_MAX_TOKENS: u64 = 20_000_000;
pub const STANDARD_TOKENS: u64 = DEFAULT_MAX_TOKENS;
pub const DEFAULT_WALL_CLOCK_SECONDS: u64 = 14_400;
pub const STANDARD_COST_MICRO_USD: u64 = 2_000_000;
pub const QUICK_COST_MICRO_USD: u64 = 500_000;
pub const DEEP_COST_MICRO_USD: u64 = 6_000_000;
pub const MAX_COST_MICRO_USD: u64 = 16_000_000;

/// Soft-stop fraction: 85% (8,500 bps). No new work starts past 85%.
pub const SOFT_STOP_BPS: u16 = 8_500;
pub const SOFT_STOP_FRACTION: f64 = 0.85;
/// Soft-stop fraction when a tail reserve is active (95% of effective hard cap).
pub const EXPLORATION_SOFT_STOP_BPS: u16 = 9_500;
pub const SHALLOW_TOKENS: u64 = 2_000_000;
pub const MIN_TOKENS: u64 = 1_000;

pub const SOURCE_COST_CAP: &str = "cost cap";
pub const SOURCE_STANDARD: &str = "standard run";
pub const SOURCE_SETTING: &str = "max_tokens";
pub const SOURCE_DEFAULT: &str = "default";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DepthPreset {
    Quick,
    Standard,
    Deep,
    Max,
}

impl DepthPreset {
    pub const ALL: [Self; 4] = [Self::Quick, Self::Standard, Self::Deep, Self::Max];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Deep => "deep",
            Self::Max => "max",
        }
    }

    pub const fn cost_cap_micro_usd(self) -> u64 {
        match self {
            Self::Quick => QUICK_COST_MICRO_USD,
            Self::Standard => STANDARD_COST_MICRO_USD,
            Self::Deep => DEEP_COST_MICRO_USD,
            Self::Max => MAX_COST_MICRO_USD,
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "quick" => Ok(Self::Quick),
            "standard" => Ok(Self::Standard),
            "deep" => Ok(Self::Deep),
            "max" => Ok(Self::Max),
            other => Err(format!(
                "unknown depth {other:?}; use quick, standard, deep or max"
            )),
        }
    }
}

/// Parses a non-negative USD string into exact integer `MicroUsd` without float rounding drift
/// or underflow across decimal and scientific notation.
///
/// Sub-micro-USD fractional digits truncate downward so the parsed cap never exceeds the
/// requested amount; positive inputs below `$0.000001` are rejected instead of becoming `0`.
pub fn parse_usd_to_micros(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(format!(
            "{raw:?} must be a non-negative number of US dollars (0 for no cap)"
        ));
    }
    let clean = trimmed.strip_prefix('+').unwrap_or(trimmed);

    let (mantissa, exp_opt) = match clean.find(['e', 'E']) {
        Some(idx) => (&clean[..idx], Some(&clean[idx + 1..])),
        None => (clean, None),
    };
    let (whole_str, frac_str) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if (whole_str.is_empty() && frac_str.is_empty())
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("{raw:?} is not a valid number"));
    }

    let exp: i128 = if let Some(exp_raw) = exp_opt {
        let (neg, exp_digits) = if let Some(rest) = exp_raw.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = exp_raw.strip_prefix('+') {
            (false, rest)
        } else {
            (false, exp_raw)
        };
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{raw:?} is not a valid number"));
        }
        let mag = exp_digits
            .parse::<i128>()
            .unwrap_or(i128::MAX)
            .min(i128::MAX / 2);
        if neg { -mag } else { mag }
    } else {
        0
    };

    let mut digits = String::with_capacity(whole_str.len() + frac_str.len());
    digits.push_str(whole_str);
    digits.push_str(frac_str);
    let sig = digits.trim_start_matches('0');
    if sig.is_empty() {
        return Ok(0);
    }

    // Value in micro-USD is `sig * 10^(exp + 6 - frac_str.len())`.
    // `|exp| <= i128::MAX / 2` and `frac_str.len() <= isize::MAX`, so arithmetic cannot overflow.
    let shift = exp + 6 - (frac_str.len() as i128);
    if shift > 0 {
        let zeros = usize::try_from(shift).unwrap_or(usize::MAX);
        if sig.len().saturating_add(zeros) > 20 {
            return Err(format!("{raw:?} overflows micro-USD"));
        }
        let mut scaled = String::with_capacity(sig.len() + zeros);
        scaled.push_str(sig);
        for _ in 0..zeros {
            scaled.push('0');
        }
        return scaled
            .parse::<u64>()
            .map_err(|_| format!("{raw:?} overflows micro-USD"));
    }

    let drop = usize::try_from(-shift).unwrap_or(usize::MAX);
    if drop >= sig.len() {
        return Err(format!(
            "{raw:?} is below the minimum $0.000001 cap (use 0 for no cap)"
        ));
    }
    let kept = &sig[..sig.len() - drop];
    kept.parse::<u64>()
        .map_err(|_| format!("{raw:?} overflows micro-USD"))
}

pub fn micros_to_usd(micros: u64) -> f64 {
    (micros as f64) / (MICRO_USD_PER_USD as f64)
}

pub fn soft_stop_micro_usd(hard_cap_micro_usd: u64) -> u64 {
    hard_cap_micro_usd
        .saturating_mul(u64::from(SOFT_STOP_BPS))
        .saturating_div(10_000)
}

/// Computes the soft-stop threshold against `effective_hard_cap_micro_usd` when a tail reserve is active (95%).
pub fn exploration_soft_stop_micro_usd(effective_hard_cap_micro_usd: u64) -> u64 {
    effective_hard_cap_micro_usd
        .saturating_mul(u64::from(EXPLORATION_SOFT_STOP_BPS))
        .saturating_div(10_000)
}

#[derive(Clone, Debug, PartialEq)]
pub struct TokenPlan {
    pub tokens: u64,
    pub source: &'static str,
    pub price_per_million: Option<f64>,
    pub cap_tokens: Option<u64>,
    pub note: Option<String>,
    pub depth: f64,
    pub gateway_tokens: Option<u64>,
}

impl TokenPlan {
    pub fn record(&self) -> Value {
        json!({
            "token_ceiling_source": self.source,
            "price_per_million_estimate": self.price_per_million.map(|p| (p * 1_000_000.0).round() / 1_000_000.0),
            "cost_cap_tokens": self.cap_tokens,
            "gateway_token_ceiling": self.gateway_tokens,
        })
    }
}

pub fn price_per_million(policy: &ModelPolicy, route: &str) -> Option<f64> {
    let input = policy.input_cost_per_million?;
    let output = policy.output_cost_per_million?;
    let (out_share, cached_share) = if route == "agent" {
        (0.01, 0.90)
    } else {
        (0.10, 0.80)
    };
    let cache_price = policy.cache_read_cost_per_million.unwrap_or(input);
    let input_price = (1.0 - cached_share) * input + cached_share * cache_price;
    Some((1.0 - out_share) * input_price + out_share * output)
}

pub fn unpriced_models(policies: &[&ModelPolicy], route: &str) -> Vec<String> {
    policies
        .iter()
        .filter(|p| price_per_million(p, route).is_none())
        .map(|p| p.model_id.clone())
        .collect()
}

pub fn worst_call_micro_usd<'a>(policies: &[&'a ModelPolicy]) -> Option<(&'a ModelPolicy, u64)> {
    policies
        .iter()
        .filter_map(|p| {
            let cost = p
                .cost_estimate_micro_usd(0, p.max_completion_tokens, 0)?
                .as_micros();
            Some((*p, cost))
        })
        .max_by_key(|(_, cost)| *cost)
}

pub fn depth_factor(tokens: u64) -> f64 {
    ((tokens as f64) / (STANDARD_TOKENS as f64)).max(1.0)
}

pub fn plan_tokens(
    max_tokens: Option<u64>,
    max_cost_micro_usd: Option<u64>,
    policies: &[&ModelPolicy],
    route: &str,
) -> TokenPlan {
    let fallback = max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    let fallback_source = if max_tokens.is_some() {
        SOURCE_SETTING
    } else {
        SOURCE_DEFAULT
    };
    let Some(cap_micros) = max_cost_micro_usd.filter(|&c| c > 0) else {
        return TokenPlan {
            tokens: fallback,
            source: fallback_source,
            price_per_million: None,
            cap_tokens: None,
            note: None,
            depth: depth_factor(fallback),
            gateway_tokens: Some(fallback),
        };
    };
    let missing = unpriced_models(policies, route);
    if !missing.is_empty() {
        let note = format!(
            "the price of {} is not known, so the cost cap cannot size the token budget: the token ceiling is {}; add the prices to its [policies] table",
            missing[0], fallback
        );
        return TokenPlan {
            tokens: fallback,
            source: fallback_source,
            price_per_million: None,
            cap_tokens: None,
            note: Some(note),
            depth: depth_factor(fallback),
            gateway_tokens: Some(fallback),
        };
    }
    let price = policies
        .iter()
        .filter_map(|p| price_per_million(p, route))
        .fold(0.0_f64, f64::max);
    if price <= 0.0 {
        return TokenPlan {
            tokens: fallback,
            source: fallback_source,
            price_per_million: Some(price),
            cap_tokens: None,
            note: None,
            depth: depth_factor(fallback),
            gateway_tokens: Some(fallback),
        };
    }
    let cap_usd = micros_to_usd(cap_micros);
    let cap_tokens = ((cap_usd / price * 1_000_000.0) as u64).max(MIN_TOKENS);
    let limit = max_tokens.unwrap_or(cap_tokens);
    let factor = (cap_usd / micros_to_usd(STANDARD_COST_MICRO_USD))
        .min((cap_tokens as f64) / (STANDARD_TOKENS as f64))
        .min((limit as f64) / (STANDARD_TOKENS as f64))
        .max(1.0);
    if factor > 1.0 {
        let tokens = limit.min(((STANDARD_TOKENS as f64) * factor).round() as u64);
        let source = if max_tokens == Some(tokens) {
            SOURCE_SETTING
        } else {
            SOURCE_COST_CAP
        };
        return TokenPlan {
            tokens,
            source,
            price_per_million: Some(price),
            cap_tokens: Some(cap_tokens),
            note: None,
            depth: depth_factor(tokens),
            gateway_tokens: max_tokens,
        };
    }
    let tokens = STANDARD_TOKENS.min(cap_tokens).min(limit);
    if cap_tokens >= STANDARD_TOKENS {
        let source = if max_tokens == Some(tokens) && tokens < STANDARD_TOKENS {
            SOURCE_SETTING
        } else {
            SOURCE_STANDARD
        };
        return TokenPlan {
            tokens,
            source,
            price_per_million: Some(price),
            cap_tokens: Some(cap_tokens),
            note: None,
            depth: 1.0,
            gateway_tokens: Some(tokens),
        };
    }
    let note = if cap_tokens < SHALLOW_TOKENS && max_tokens.is_none_or(|m| m > cap_tokens) {
        Some(format!(
            "the cost cap of ${cap_usd:.2} buys about {cap_tokens} tokens: the audit reads only a small part of the repository"
        ))
    } else {
        None
    };
    let source = if max_tokens == Some(tokens) {
        SOURCE_SETTING
    } else {
        SOURCE_COST_CAP
    };
    TokenPlan {
        tokens,
        source,
        price_per_million: Some(price),
        cap_tokens: Some(cap_tokens),
        note,
        depth: 1.0,
        gateway_tokens: max_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_usd_to_micros;
    use crate::config::{Config, apply_toml};

    #[test]
    fn parse_usd_to_micros_handles_valid_decimals_scientific_and_zeros() {
        assert_eq!(parse_usd_to_micros("0"), Ok(0));
        assert_eq!(parse_usd_to_micros("0.0"), Ok(0));
        assert_eq!(parse_usd_to_micros("0.0000000"), Ok(0));
        assert_eq!(parse_usd_to_micros("+0"), Ok(0));
        assert_eq!(parse_usd_to_micros("0."), Ok(0));
        assert_eq!(parse_usd_to_micros(".0"), Ok(0));
        assert_eq!(parse_usd_to_micros("0e5"), Ok(0));
        assert_eq!(parse_usd_to_micros("0e-400"), Ok(0));
        assert_eq!(parse_usd_to_micros(".5"), Ok(500_000));
        assert_eq!(parse_usd_to_micros("2."), Ok(2_000_000));
        assert_eq!(parse_usd_to_micros(" 12.345678 "), Ok(12_345_678));
        assert_eq!(parse_usd_to_micros("0.000001"), Ok(1));
        assert_eq!(parse_usd_to_micros("0.0000019"), Ok(1));
        assert_eq!(parse_usd_to_micros("1e-6"), Ok(1));
        assert_eq!(parse_usd_to_micros("1.5e-6"), Ok(1));
        assert_eq!(parse_usd_to_micros("2.5e1"), Ok(25_000_000));
        assert_eq!(parse_usd_to_micros("0.00001"), Ok(10));
        assert_eq!(parse_usd_to_micros("1e-5"), Ok(10));
        assert_eq!(parse_usd_to_micros("2.5E+1"), Ok(25_000_000));
        assert_eq!(
            parse_usd_to_micros("18446744073709.55161"),
            Ok(18_446_744_073_709_551_610)
        );
        assert_eq!(parse_usd_to_micros("18446744073709.551615"), Ok(u64::MAX));
    }

    #[test]
    fn parse_usd_to_micros_rejects_malformed_underflow_and_overflow_caps() {
        for bad in [
            "",
            " ",
            "-",
            "+",
            "++0",
            "+-0",
            "--0",
            "-0",
            ".",
            "+.",
            "-.",
            "..",
            "1..2",
            "-0.01",
            "-1",
            "abc",
            "1.2a",
            "1x0e-1",
            "1.0000009x",
            "0e",
            "0e+",
            "0e-",
            "0eabc",
            "1e",
            "1e+",
            "1e-",
            "1e-abc",
            "1e2e3",
            "e5",
            ".e5",
            "NaN",
            "inf",
            "-inf",
            "18446744073709.551616",
            "99999999999999999",
            "99999999999999999.5",
            "1e400",
            "1e170141183460469231731687303715884105727",
            "1e9999999999999999999999999999999999999999",
        ] {
            assert!(
                parse_usd_to_micros(bad).is_err(),
                "expected Err for {bad:?}, got {:?}",
                parse_usd_to_micros(bad)
            );
        }
        for underflow in [
            "0.0000001",
            "0.0000009",
            "1e-7",
            "4e-7",
            "5e-7",
            "9e-7",
            "1e-400",
            "1e-170141183460469231731687303715884105727",
            "1.00000001e-170141183460469231731687303715884105727",
            "1e-9999999999999999999999999999999999999999",
        ] {
            let err = parse_usd_to_micros(underflow)
                .expect_err(&format!("expected underflow Err for {underflow:?}"));
            assert!(
                err.contains("below the minimum"),
                "expected minimum-cap message for {underflow:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn config_rejects_underflowing_or_malformed_max_cost_usd_instead_of_uncapping() {
        for bad in ["1e-400", "9e-7", "0.0000009", "++0", "+-0", "."] {
            let doc: toml::Table = format!("[budget]\nmax_cost_usd = {bad:?}\n")
                .parse()
                .expect("toml");
            let mut cfg = Config::default();
            assert!(
                apply_toml(&mut cfg, &doc, "test").is_err(),
                "expected config rejection for max_cost_usd={bad:?}"
            );
            assert!(cfg.cost_cap_micro_usd("agent").is_some());
        }
        let doc_float: toml::Table = "[budget]\nmax_cost_usd = 0.0000005\n"
            .parse()
            .expect("toml");
        let mut cfg = Config::default();
        assert!(apply_toml(&mut cfg, &doc_float, "test").is_err());

        let doc_int: toml::Table = "[budget]\nmax_cost_usd = 5\n".parse().expect("toml");
        let mut cfg_int = Config::default();
        apply_toml(&mut cfg_int, &doc_int, "test").expect("integer max_cost_usd");
        assert_eq!(cfg_int.cost_cap_micro_usd("agent"), Some(5_000_000));

        let doc_zero: toml::Table = "[budget]\nmax_cost_usd = 0\n".parse().expect("toml");
        let mut cfg_zero = Config::default();
        apply_toml(&mut cfg_zero, &doc_zero, "test").expect("zero max_cost_usd");
        assert_eq!(cfg_zero.cost_cap_micro_usd("agent"), None);
    }
}
