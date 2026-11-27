//! Block body wire format and body root (spec doc 9.2).
use crate::hash::*;
use crate::tx;
use anyhow::{bail, Result};

pub struct Body {
    pub version: u16,
    pub sections: Vec<(u16, Vec<Vec<u8>>)>,
    pub trailing: Vec<u8>,
}

pub fn parse_body(b: &[u8]) -> Result<Body> {
    struct Cur<'a> {
        b: &'a [u8],
        p: usize,
    }
    impl<'a> Cur<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            if self.p + n > self.b.len() {
                bail!("body truncated at offset {}", self.p);
            }
            let s = &self.b[self.p..self.p + n];
            self.p += n;
            Ok(s)
        }
        fn int(&mut self, n: usize) -> Result<usize> {
            Ok(be(self.take(n)?) as usize)
        }
    }
    let mut c = Cur { b, p: 0 };
    let version = c.int(2)? as u16;
    let nsec = c.int(4)?;
    let mut sections = Vec::new();
    for _ in 0..nsec {
        let sid = c.int(2)? as u16;
        let cnt = c.int(4)?;
        let mut items = Vec::new();
        for _ in 0..cnt {
            let len = c.int(4)?;
            items.push(c.take(len)?.to_vec());
        }
        sections.push((sid, items));
    }
    Ok(Body { version, sections, trailing: b[c.p..].to_vec() })
}

pub const SECTION_TXS: u16 = 6;
pub const SECTION_VOTES: u16 = 3;

pub fn body_root(sections: &[(u16, Vec<Vec<u8>>)]) -> Result<B32> {
    let item_tag = t("6529.BodyItem.v1");
    let tx_tag = t("6529.TxLeaf.v1");
    let sec_leaf = t("6529.BodySectionLeaf.v1");
    let mut sl = Vec::new();
    for (sid, items) in sections {
        let mut lv = Vec::new();
        for it in items {
            lv.push(if *sid == SECTION_TXS {
                if it.len() < 263 {
                    bail!("tx too short");
                }
                k(&[&tx_tag, &tx::tx_id(it)?, &k(&[&it[tx::sigs_start(it)?..]])])
            } else {
                k(&[&item_tag, &u(*sid), &k(&[it])])
            });
        }
        sl.push(k(&[&sec_leaf, &u(*sid), &list_root("6529.BodySection.v1", &lv)]));
    }
    Ok(list_root("6529.BodyRoot.v1", &sl))
}

/// Results root over (txId, code, detail, fee, computation).
pub fn results_root(results: &[(B32, u128, u128, u128, u128)]) -> B32 {
    let tag = t("6529.TxResult.v1");
    let lv: Vec<B32> = results.iter().map(|(id, c, d, f, cu)| k(&[&tag, id, &u(*c), &u(*d), &u(*f), &u(*cu)])).collect();
    list_root("6529.TxResults.v1", &lv)
}
