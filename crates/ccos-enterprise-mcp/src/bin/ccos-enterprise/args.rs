//! Minimal strict argument parsing: unknown, repeated and valueless flags fail.
//! Only the flags in [`REPEATABLE`] may be given several times.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const REPEATABLE: &[&str] = &["converter"];

#[derive(Debug, Default)]
pub struct Args {
    values: BTreeMap<String, Vec<String>>,
    switches: BTreeSet<String>,
    pub positional: Vec<String>,
}

impl Args {
    pub fn parse(raw: Vec<String>, valued: &[&str], switches: &[&str]) -> Result<Self, String> {
        let mut parsed = Self::default();
        let mut raw = raw.into_iter();
        while let Some(argument) = raw.next() {
            let Some(flag) = argument.strip_prefix("--") else {
                parsed.positional.push(argument);
                continue;
            };
            let fresh = if switches.contains(&flag) {
                parsed.switches.insert(flag.to_string())
            } else if valued.contains(&flag) {
                let value = raw
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .ok_or_else(|| format!("--{flag} requires a value"))?;
                let values = parsed.values.entry(flag.to_string()).or_default();
                values.push(value);
                values.len() == 1 || REPEATABLE.contains(&flag)
            } else {
                return Err(format!("unknown option --{flag}"));
            };
            if !fresh {
                return Err(format!("--{flag} was given twice"));
            }
        }
        Ok(parsed)
    }

    pub fn get(&self, flag: &str) -> Option<&str> {
        self.all(flag).next()
    }

    pub fn all(&self, flag: &str) -> impl Iterator<Item = &str> {
        self.values
            .get(flag)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// A number, or `default` when the option is absent.
    pub fn number(&self, flag: &str, default: u64) -> Result<u64, String> {
        self.get(flag).map_or(Ok(default), |value| {
            value
                .parse()
                .ok()
                .filter(|number| *number > 0)
                .ok_or_else(|| format!("--{flag} must be a positive integer"))
        })
    }

    pub fn required(&self, flag: &str) -> Result<&str, String> {
        self.get(flag)
            .ok_or_else(|| format!("--{flag} is required"))
    }

    pub fn has(&self, switch: &str) -> bool {
        self.switches.contains(switch)
    }

    /// `--home`, or `CCOS_ENTERPRISE_HOME`. Never a guessed default location.
    pub fn home(&self) -> Result<PathBuf, String> {
        if let Some(home) = self.get("home") {
            return Ok(PathBuf::from(home));
        }
        std::env::var_os("CCOS_ENTERPRISE_HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "--home DIR (or CCOS_ENTERPRISE_HOME) is required".into())
    }

    pub fn no_positional(&self) -> Result<(), String> {
        match self.positional.first() {
            None => Ok(()),
            Some(extra) => Err(format!("unexpected argument {extra:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[&str]) -> Result<Args, String> {
        Args::parse(
            raw.iter().map(|value| value.to_string()).collect(),
            &["home", "to"],
            &["yes"],
        )
    }

    #[test]
    fn accepts_values_switches_and_positionals() {
        let args = parse(&["a", "--home", "/x", "--yes", "b"]).unwrap();
        assert_eq!(args.required("home").unwrap(), "/x");
        assert!(args.has("yes"));
        assert_eq!(args.positional, ["a", "b"]);
        assert!(args.required("to").is_err());
    }

    #[test]
    fn refuses_ambiguous_input() {
        for raw in [
            vec!["--home"],
            vec!["--home", "--yes"],
            vec!["--unknown"],
            vec!["--yes", "--yes"],
            vec!["--home", "a", "--home", "b"],
        ] {
            assert!(parse(&raw).is_err(), "{raw:?}");
        }
    }
}
