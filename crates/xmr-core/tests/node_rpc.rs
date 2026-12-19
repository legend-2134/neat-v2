//! monerod client against response bodies taken from the official RPC docs
//! (tests/vectors/monerod_*.json). Where a docs example is modified to build a consistent
//! scenario, the edit is made on the parsed JSON and commented.

use core::cell::RefCell;

use serde_json::{json, Value};
use xmr_core::lws::HttpTransport;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;
use xmr_core::{Error, Result};

const GET_INFO: &str = include_str!("vectors/monerod_get_info.json");
const HEADER: &str = include_str!("vectors/monerod_get_block_header_by_height.json");
const TXS_DECODED: &str = include_str!("vectors/monerod_get_transactions_decoded.json");
const TXS_MISSED: &str = include_str!("vectors/monerod_get_transactions_missed.json");

/// Documented example 2: tx a9c71f..., output 0 key b49eda... with view tag 0x44, mined at
/// 2751288 with 44 confirmations.
const DOC_TX: &str = "a9c71fe27ccf978a56ef96e50b680a3d569754cd4d070e51d10fa9f6f658b8e3";
const DOC_KEY: &str = "b49eda305377eb6bd14107e38b0e444219c57a34b47ed75b82bf616b4bcc0de2";
const DOC_HEIGHT: u64 = 2_751_288;
const DOC_CONFS: u64 = 44;

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

/// Mock daemon: answers by path and JSON-RPC method, records every request.
struct MockNode {
    info: Value,
    header: Value,
    txs: Value,
    log: RefCell<Vec<(String, Value)>>,
}

impl HttpTransport for MockNode {
    fn post_json(&self, url: &str, body: &str) -> Result<String> {
        let req: Value = serde_json::from_str(body).map_err(|e| Error::Transport(e.to_string()))?;
        self.log.borrow_mut().push((url.to_string(), req.clone()));
        let resp = match url.rsplit('/').next().unwrap() {
            "json_rpc" => match req["method"].as_str().unwrap() {
                "get_info" => &self.info,
                "get_block_header_by_height" => &self.header,
                _ => return Err(Error::Transport("unknown method".into())),
            },
            "get_transactions" => &self.txs,
            _ => return Err(Error::Transport("404".into())),
        };
        Ok(resp.to_string())
    }
}

/// The docs' as_json elides parts with "..."; this rebuilds it from the documented fields
/// (version, unlock_time, the vin key image/offsets, vout[0] tagged key) plus a second output.
fn complete_as_json(second_key: &str, second_tag: &str) -> String {
    json!({
        "version": 2,
        "unlock_time": 0,
        "vin": [{ "key": {
            "amount": 0,
            "key_offsets": [10077101, 34287013, 18015596, 907866, 44197, 192564, 52932, 325, 253684, 12715, 11997, 53334, 1265, 38895, 2549, 4459],
            "k_image": "0931bae7689a009d7ab3eb9e3f2a1bb22f3ca1951ff68a271506c12f619c23f7"
        }}],
        "vout": [
            { "amount": 0, "target": { "tagged_key": { "key": DOC_KEY, "view_tag": "44" } } },
            { "amount": 0, "target": { "tagged_key": { "key": second_key, "view_tag": second_tag } } }
        ],
        "extra": [1, 128, 11, 79, 9, 245, 251, 172, 229, 55, 56, 18, 217, 12, 137, 129, 115, 245, 29, 99, 20, 152, 197, 212, 113, 41, 183, 252, 160, 202, 147, 176, 12, 2, 9, 1, 252, 7, 158, 153, 11, 223, 205, 97]
    })
    .to_string()
}

/// A consistent node: docs get_info with height moved to the docs tx's era
/// (block_height + confirmations), docs header moved to the tx's block, docs tx with full as_json.
fn consistent_node() -> MockNode {
    let mut info = parse(GET_INFO);
    info["result"]["height"] = json!(DOC_HEIGHT + DOC_CONFS);
    info["result"]["target_height"] = json!(DOC_HEIGHT + DOC_CONFS);
    let mut header = parse(HEADER);
    header["result"]["block_header"]["height"] = json!(DOC_HEIGHT);
    let mut txs = parse(TXS_DECODED);
    txs["txs"][0]["as_json"] = json!(complete_as_json("1dec6cc63ff1984ee46a70a46687877a87fcc1e790562da73b33b1a8fd8cad37", "d6"));
    MockNode { info, header, txs, log: RefCell::new(Vec::new()) }
}

fn rpc(node: MockNode) -> MoneroNodeRpc<MockNode> {
    MoneroNodeRpc::new("http://127.0.0.1:18081/", node).unwrap()
}

fn verify(node: MockNode) -> Result<xmr_core::node_rpc::LockInclusion> {
    rpc(node).verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &h32(DOC_KEY), Some(0x44))
}

fn node_err<T: core::fmt::Debug>(r: Result<T>) -> String {
    match r {
        Err(Error::Node(m)) => m,
        other => panic!("expected node error, got {other:?}"),
    }
}

#[test]
fn get_info_parses_docs_example() {
    let node = MockNode { info: parse(GET_INFO), header: Value::Null, txs: Value::Null, log: RefCell::new(Vec::new()) };
    let c = rpc(node);
    let info = c.get_info().unwrap();
    assert_eq!(info.height, 2_286_472);
    assert_eq!(info.target_height, 2_286_464);
    assert_eq!(info.network, Network::Mainnet);
    assert!(info.synchronized);
    assert_eq!(hex::encode(info.top_block_hash), "b92720d8315b96e32020d04e14a0c54cc13e057d4a5beb4501be490d306fdd8f");
    let log = c.transport.log.borrow();
    assert_eq!(log[0].0, "http://127.0.0.1:18081/json_rpc");
    assert_eq!(log[0].1["jsonrpc"], "2.0");
    assert_eq!(log[0].1["method"], "get_info");
}

#[test]
fn get_block_header_by_height_parses_docs_example() {
    let node = MockNode { info: Value::Null, header: parse(HEADER), txs: Value::Null, log: RefCell::new(Vec::new()) };
    let c = rpc(node);
    let h = c.get_block_header_by_height(912_345).unwrap();
    assert_eq!(hex::encode(h.hash), "e22cf75f39ae720e8b71b3d120a5ac03f0db50bba6379e2850975b4859190bc6");
    assert_eq!(hex::encode(h.prev_hash), "b61c58b2e0be53fad5ef9d9731a55e8a81d972b8d90ed07c04fd37ca6403ff78");
    assert_eq!((h.height, h.timestamp, h.num_txes, h.depth, h.orphan_status), (912_345, 1_452_793_716, 0, 1_374_118, false));
    assert_eq!(c.transport.log.borrow()[0].1["params"], json!({ "height": 912_345 }));
    // the daemon answering for another height is refused
    assert!(c.get_block_header_by_height(912_346).is_err());
}

#[test]
fn get_transactions_parses_docs_examples() {
    let node = MockNode { info: Value::Null, header: Value::Null, txs: parse(TXS_DECODED), log: RefCell::new(Vec::new()) };
    let c = rpc(node);
    let r = c.get_transactions(&[h32(DOC_TX)]).unwrap();
    let t = &r.txs[0];
    assert_eq!(hex::encode(t.tx_hash), DOC_TX);
    assert_eq!((t.in_pool, t.block_height, t.confirmations, t.double_spend_seen), (false, DOC_HEIGHT, Some(DOC_CONFS), false));
    // upstream truncates as_json with "...", so its outputs are not decodable
    assert!(t.outputs().is_err());
    let (url, body) = c.transport.log.borrow()[0].clone();
    assert_eq!(url, "http://127.0.0.1:18081/get_transactions");
    assert_eq!(body, json!({ "txs_hashes": [DOC_TX], "decode_as_json": true }));

    let node = MockNode { info: Value::Null, header: Value::Null, txs: parse(TXS_MISSED), log: RefCell::new(Vec::new()) };
    let r = rpc(node).get_transactions(&[h32("d6e48158472848e6687173a91ae6eebfa3e1d778e65252ee99d7515d63090409")]).unwrap();
    assert!(r.txs.is_empty());
    assert_eq!(hex::encode(r.missed[0]), "d6e48158472848e6687173a91ae6eebfa3e1d778e65252ee99d7515d63090409");
}

#[test]
fn verify_lock_inclusion_happy_path() {
    let node = consistent_node();
    let c = rpc(node);
    let inc = c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &h32(DOC_KEY), Some(0x44)).unwrap();
    assert_eq!(inc.block_height, DOC_HEIGHT);
    assert_eq!(inc.output_index, 0);
    assert_eq!(inc.confirmations, DOC_CONFS);
    assert_eq!(hex::encode(inc.block_hash), "e22cf75f39ae720e8b71b3d120a5ac03f0db50bba6379e2850975b4859190bc6");
    let methods: Vec<String> = c
        .transport
        .log
        .borrow()
        .iter()
        .map(|(u, b)| b["method"].as_str().map_or_else(|| u.rsplit('/').next().unwrap().to_string(), String::from))
        .collect();
    assert_eq!(methods, ["get_info", "get_transactions", "get_block_header_by_height"]);
    assert!(xmr_core::l1::Confirmations::default().is_final(DOC_HEIGHT + DOC_CONFS - 1, inc.block_height));

    // second output found by key; no tag check requested
    let c = rpc(consistent_node());
    let k2 = h32("1dec6cc63ff1984ee46a70a46687877a87fcc1e790562da73b33b1a8fd8cad37");
    assert_eq!(c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &k2, None).unwrap().output_index, 1);
}

#[test]
fn confirmations_never_exceed_either_view() {
    let mut node = consistent_node();
    node.txs["txs"][0]["confirmations"] = json!(DOC_CONFS - 2);
    assert_eq!(verify(node).unwrap().confirmations, DOC_CONFS - 2);
    let mut node = consistent_node();
    node.txs["txs"][0].as_object_mut().unwrap().remove("confirmations");
    assert_eq!(verify(node).unwrap().confirmations, DOC_CONFS);
}

#[test]
fn rejects_bad_status_and_untrusted() {
    let mut node = consistent_node();
    node.info["result"]["status"] = json!("BUSY");
    assert!(node_err(verify(node)).contains("status BUSY"));

    let mut node = consistent_node();
    node.info["result"]["untrusted"] = json!(true);
    assert!(node_err(verify(node)).contains("untrusted"));

    let mut node = consistent_node();
    node.txs["untrusted"] = json!(true);
    assert!(node_err(verify(node)).contains("untrusted"));

    let mut node = consistent_node();
    node.txs["status"] = json!("Failed");
    assert!(node_err(verify(node)).contains("status Failed"));

    let mut node = consistent_node();
    node.header["result"]["untrusted"] = json!(true);
    assert!(node_err(verify(node)).contains("untrusted"));
}

#[test]
fn rejects_json_rpc_error_object() {
    let mut node = consistent_node();
    node.info = json!({ "id": "0", "jsonrpc": "2.0", "error": { "code": -32601, "message": "Method not found" } });
    assert!(node_err(verify(node)).contains("-32601"));
}

#[test]
fn rejects_wrong_network_and_unsynced_node() {
    let c = rpc(consistent_node());
    assert!(node_err(c.verify_lock_inclusion(Network::Stagenet, &h32(DOC_TX), &h32(DOC_KEY), None)).contains("network"));

    let mut node = consistent_node();
    node.info["result"]["synchronized"] = json!(false);
    assert!(node_err(verify(node)).contains("synchronized"));

    let mut node = consistent_node();
    node.info["result"]["busy_syncing"] = json!(true);
    assert!(node_err(verify(node)).contains("synchronized"));

    // flags disagreeing with nettype
    let mut node = consistent_node();
    node.info["result"]["stagenet"] = json!(true);
    assert!(node_err(verify(node)).contains("nettype"));
}

#[test]
fn rejects_pool_missing_and_double_spent_tx() {
    let mut node = consistent_node();
    node.txs["txs"][0]["in_pool"] = json!(true);
    node.txs["txs"][0]["block_height"] = json!(0);
    assert!(node_err(verify(node)).contains("pool"));

    let mut node = consistent_node();
    node.txs = parse(TXS_MISSED);
    node.txs["missed_tx"] = json!([DOC_TX]);
    assert!(node_err(verify(node)).contains("not found"));

    // the docs' missed example for a different hash: no entry for ours either
    let mut node = consistent_node();
    node.txs = parse(TXS_MISSED);
    assert!(node_err(verify(node)).contains("not found"));

    let mut node = consistent_node();
    node.txs["txs"][0]["double_spend_seen"] = json!(true);
    assert!(node_err(verify(node)).contains("double spend"));

    // a height beyond the node's own chain
    let mut node = consistent_node();
    node.txs["txs"][0]["block_height"] = json!(DOC_HEIGHT + DOC_CONFS);
    assert!(node_err(verify(node)).contains("height"));

    // answering for a different tx
    let mut node = consistent_node();
    node.txs["txs"][0]["tx_hash"] = json!("d6e48158472848e6687173a91ae6eebfa3e1d778e65252ee99d7515d63090408");
    assert!(node_err(verify(node)).contains("unexpected"));
}

#[test]
fn rejects_missing_output_bad_tag_truncated_json_and_orphan() {
    let c = rpc(consistent_node());
    let other = h32("d764c19d6c14280315d81eb8f2fc777582941047918f52f8dcef8225e9c92c52");
    assert!(node_err(c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &other, None)).contains("not in transaction"));

    let c = rpc(consistent_node());
    assert!(node_err(c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &h32(DOC_KEY), Some(0x45))).contains("view tag"));

    // verbatim docs as_json is truncated and must not be trusted
    let mut node = consistent_node();
    node.txs = parse(TXS_DECODED);
    assert!(node_err(verify(node)).contains("as_json"));

    let mut node = consistent_node();
    node.header["result"]["block_header"]["orphan_status"] = json!(true);
    assert!(node_err(verify(node)).contains("orphan"));
}

#[test]
fn untagged_legacy_outputs_are_read() {
    let mut node = consistent_node();
    let tx = json!({ "version": 2, "vout": [{ "amount": 0, "target": { "key": DOC_KEY } }] }).to_string();
    node.txs["txs"][0]["as_json"] = json!(tx);
    let c = rpc(node);
    assert_eq!(c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &h32(DOC_KEY), None).unwrap().output_index, 0);
    // a tag was expected but the output carries none
    assert!(c.verify_lock_inclusion(Network::Mainnet, &h32(DOC_TX), &h32(DOC_KEY), Some(0x44)).is_err());
}

#[test]
fn endpoint_must_be_http() {
    assert!(MoneroNodeRpc::new("ftp://node", consistent_node()).is_err());
    assert_eq!(rpc(consistent_node()).endpoint_url(), "http://127.0.0.1:18081");
}
