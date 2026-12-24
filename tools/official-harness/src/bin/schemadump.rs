// SPDX-License-Identifier: Apache-2.0
//! Dumps the official operation registry (`chain_tx::schema::registry`): every operation row with its opVersion 1 body fields, the later opVersions' bodies, and every struct, in the JSON form of
//! `testdata/op-schema.json`. `data/op-schema-official.json` is its output; `meme_node::opschema` takes the ops it names from there (docs/OFFICIAL-CASES.md). No state, no keys.
//! Links the official `chain-tx` crate (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as a path dependency.
use chain_tx::schema::{registry, Ty};
use serde_json::{json, Value};

fn ty(t: &Ty) -> Value {
    match t {
        Ty::Uint(n) => json!(["uint", n]),
        Ty::Int(n) => json!(["int", n]),
        Ty::Bool => json!(["bool"]),
        Ty::Address => json!(["address"]),
        Ty::BytesN(n) => json!(["bytesN", n]),
        Ty::Bytes(n) => json!(["bytes", n]),
        Ty::Str(n) => json!(["string", n]),
        Ty::List(i, n) => json!(["list", n, ty(i)]),
        Ty::Set(i, n) => json!(["set", n, ty(i)]),
        Ty::Opt(i) => json!(["opt", ty(i)]),
        Ty::Struct(s) => json!(["struct", s]),
    }
}
fn fields(f: &[(&'static str, Ty)]) -> Value {
    Value::Array(f.iter().map(|(n, t)| json!([n, ty(t)])).collect())
}

fn main() {
    let r = registry();
    let mut ops = vec![];
    let mut variants = vec![];
    for o in r.ops() {
        let Some(p) = o.primary else { continue };
        let body = format!("{p}Body");
        let Some(f) = r.fields(&body) else { continue };
        ops.push(json!({"id": o.code, "name": o.name, "primary": p, "flag": 0, "fields": fields(f)}));
        for ver in 2u16..=4 {
            if let Some(vp) = r.primary_type(o.code, ver) {
                if let Some(vf) = r.fields(&format!("{vp}Body")) {
                    variants.push(json!({"base": o.code, "version": ver, "primary": vp, "fields": fields(vf)}));
                }
            }
        }
    }
    let mut types = serde_json::Map::new();
    for n in r.struct_names() {
        if n.ends_with("Body") { continue; }
        types.insert(n.to_string(), fields(r.fields(n).unwrap()));
    }
    println!("{}", json!({"ops": ops, "variants": variants, "types": types}));
}
