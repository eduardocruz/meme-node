//! Conformance report: pass/fail per check, grouped by check family.
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone)]
pub struct Check {
    pub family: String,
    pub subject: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Default, Serialize)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    pub fn add(&mut self, family: &str, subject: impl Into<String>, ok: bool, detail: impl Into<String>) {
        self.checks.push(Check { family: family.into(), subject: subject.into(), ok, detail: detail.into() });
    }
    pub fn passed(&self) -> usize {
        self.checks.iter().filter(|c| c.ok).count()
    }
    pub fn failed(&self) -> usize {
        self.checks.len() - self.passed()
    }
    pub fn print(&self, verbose: bool) {
        if verbose {
            for c in &self.checks {
                println!("{} [{}] {}{}", if c.ok { "PASS" } else { "FAIL" }, c.family, c.subject, if c.ok || c.detail.is_empty() { String::new() } else { format!(": {}", c.detail) });
            }
            println!();
        } else {
            for c in self.checks.iter().filter(|c| !c.ok) {
                println!("FAIL [{}] {}: {}", c.family, c.subject, c.detail);
            }
        }
        let mut fam: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for c in &self.checks {
            let e = fam.entry(&c.family).or_default();
            e.0 += c.ok as usize;
            e.1 += 1;
        }
        println!("{:<28} {:>6} / {:<6}", "check family", "pass", "total");
        for (f, (p, n)) in fam {
            println!("{:<28} {:>6} / {:<6}{}", f, p, n, if p == n { "" } else { "  <-- FAIL" });
        }
        println!("\n{} passed, {} failed", self.passed(), self.failed());
    }
}
