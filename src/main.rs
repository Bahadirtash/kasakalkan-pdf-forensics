use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbanCheckResult {
    pub normalized_iban: String,
    pub country_code: String,
    pub iso13616_mod97_valid: bool,
    pub matches_expected: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfForensicReport {
    pub verdict: String,
    pub risk_score: u32,
    pub pdf_sha256: String,
    pub eof_revision_count: usize,
    pub creator_tool: String,
    pub producer_tool: String,
    pub creation_mod_mismatch: bool,
    pub domain_spoof_alert: Option<String>,
    pub detected_ibans: Vec<IbanCheckResult>,
    pub forensic_flags: Vec<String>,
}

pub fn normalize_iban(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn expected_iban_len(cc: &str) -> Option<usize> {
    match cc {
        "TR" => Some(26),
        "DE" => Some(22),
        "GB" => Some(22),
        "NL" => Some(18),
        "FR" => Some(27),
        "IT" => Some(27),
        "ES" => Some(24),
        "CH" => Some(21),
        "AT" => Some(20),
        "BE" => Some(16),
        "PL" => Some(28),
        "AE" => Some(23),
        "IE" => Some(22),
        "SE" => Some(24),
        "DK" => Some(18),
        _ => None,
    }
}

pub fn validate_iban_mod97(iban_raw: &str) -> bool {
    let clean = normalize_iban(iban_raw);
    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let b = clean.as_bytes();
    if !b[0].is_ascii_uppercase()
        || !b[1].is_ascii_uppercase()
        || !b[2].is_ascii_digit()
        || !b[3].is_ascii_digit()
    {
        return false;
    }
    if let Some(exp) = expected_iban_len(&clean[0..2]) {
        if clean.len() != exp {
            return false;
        }
    }
    let rearranged = format!("{}{}", &clean[4..], &clean[0..4]);
    let mut rem: u32 = 0;
    for ch in rearranged.chars() {
        if ch.is_ascii_digit() {
            rem = (rem * 10 + (ch as u32 - b'0' as u32)) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32 - b'A' as u32) + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

pub fn extract_ibans_from_text(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i + 14 < n {
        let c0 = chars[i].to_ascii_uppercase();
        let c1 = chars[i + 1].to_ascii_uppercase();
        let cc = format!("{c0}{c1}");
        if c0.is_ascii_uppercase() && c1.is_ascii_uppercase() && expected_iban_len(&cc).is_some() {
            let target_len = expected_iban_len(&cc).unwrap_or(22);
            let mut token = String::with_capacity(target_len);
            let mut j = i;
            let mut spaces = 0usize;
            while j < n && token.len() < target_len {
                let ch = chars[j];
                if ch.is_ascii_alphanumeric() {
                    token.push(ch.to_ascii_uppercase());
                } else if ch == ' ' || ch == '-' {
                    spaces += 1;
                    if spaces > 10 {
                        break;
                    }
                } else {
                    break;
                }
                j += 1;
            }
            if token.len() == target_len
                && token.as_bytes()[2].is_ascii_digit()
                && token.as_bytes()[3].is_ascii_digit()
                && !found.contains(&token)
            {
                found.push(token);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    found
}

fn edit_distance(a: &str, b: &str) -> usize {
    let va: Vec<char> = a.chars().collect();
    let vb: Vec<char> = b.chars().collect();
    let mut dp = vec![vec![0usize; vb.len() + 1]; va.len() + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for j in 0..=vb.len() {
        dp[0][j] = j;
    }
    for i in 1..=va.len() {
        for j in 1..=vb.len() {
            let cost = usize::from(va[i - 1] != vb[j - 1]);
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[va.len()][vb.len()]
}

pub fn detect_domain_spoof(sender_email: &str, official_domain: &str) -> Option<String> {
    let dom = sender_email
        .trim()
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let off = official_domain.trim().to_ascii_lowercase();
    if dom.is_empty() {
        return None;
    }
    if dom.contains("xn--") {
        return Some(format!(
            "CRITICAL IDN Punycode homograph sender domain detected: '{dom}'"
        ));
    }
    if off.is_empty() || dom == off {
        return None;
    }
    let skel = dom
        .replace("rn", "m")
        .replace('1', "l")
        .replace('0', "o")
        .replace("vv", "w");
    let dist = edit_distance(&dom, &off);
    if skel == off || (1..=2).contains(&dist) {
        return Some(format!(
            "CRITICAL BEC lookalike sender domain '{dom}' impersonating official '{off}'"
        ));
    }
    None
}

fn extract_pdf_tag(ascii: &str, key: &str) -> String {
    if let Some(pos) = ascii.find(key) {
        let rest = &ascii[pos + key.len()..];
        if let Some(open_p) = rest.find('(') {
            if open_p < 40 {
                let after_p = &rest[open_p + 1..];
                if let Some(close_p) = after_p.find(')') {
                    return after_p[..close_p.min(80)].trim().to_string();
                }
            }
        }
    }
    String::new()
}

pub fn audit_proforma_bytes(
    raw_bytes: &[u8],
    text_hint: &str,
    sender_email: &str,
    official_domain: &str,
    expected_iban: &str,
) -> PdfForensicReport {
    let mut hasher = Sha256::new();
    hasher.update(raw_bytes);
    if raw_bytes.is_empty() {
        hasher.update(text_hint.as_bytes());
    }
    let pdf_sha256 = format!("{:x}", hasher.finalize());

    let ascii = String::from_utf8_lossy(raw_bytes);
    let combined = format!("{ascii}\n{text_hint}");

    let eof_revision_count = ascii.matches("%%EOF").count().max(1);
    let creator_tool = extract_pdf_tag(&ascii, "/Creator");
    let producer_tool = extract_pdf_tag(&ascii, "/Producer");
    let c_date = extract_pdf_tag(&ascii, "/CreationDate");
    let m_date = extract_pdf_tag(&ascii, "/ModDate");
    let creation_mod_mismatch = !c_date.is_empty() && !m_date.is_empty() && c_date != m_date;

    let mut risk_score: u32 = 0;
    let mut flags = Vec::new();

    if eof_revision_count > 1 {
        risk_score += 35;
        flags.push(format!(
            "Incremental PDF tamper warning: {eof_revision_count} '%%EOF' revision trailers detected (post-creation edit)."
        ));
    }
    if creation_mod_mismatch {
        risk_score += 18;
        flags.push(format!("PDF timestamp mismatch: CreationDate='{c_date}' vs ModDate='{m_date}'."));
    }

    let prod_low = format!("{creator_tool} {producer_tool}").to_ascii_lowercase();
    for ed in ["ilovepdf", "sejda", "smallpdf", "pdfescape", "canva", "foxit phantom", "libreoffice draw"] {
        if prod_low.contains(ed) {
            risk_score += 28;
            flags.push(format!(
                "Consumer PDF editor signature detected instead of ERP generator: Creator='{creator_tool}', Producer='{producer_tool}'."
            ));
            break;
        }
    }

    if ascii.contains("/JavaScript") || ascii.contains("/JS") || ascii.contains("/Launch") {
        risk_score += 55;
        flags.push("CRITICAL embedded /JavaScript or /Launch execution action inside PDF invoice.".into());
    }

    let domain_spoof_alert = detect_domain_spoof(sender_email, official_domain);
    if let Some(ref al) = domain_spoof_alert {
        risk_score += 55;
        flags.push(al.clone());
    }

    let exp_norm = normalize_iban(expected_iban);
    let mut detected_ibans = Vec::new();
    for ib in extract_ibans_from_text(&combined) {
        let valid = validate_iban_mod97(&ib);
        if !valid {
            risk_score += 40;
            flags.push(format!("Invalid ISO-13616 Mod-97 checksum on IBAN '{ib}'."));
        }
        let matches_expected = if exp_norm.is_empty() {
            None
        } else {
            let eq = ib == exp_norm;
            if !eq {
                risk_score += 60;
                flags.push(format!(
                    "CRITICAL BEC IBAN SWAP: Invoice contains '{ib}', which does NOT match sealed supplier IBAN '{exp_norm}'!"
                ));
            }
            Some(eq)
        };
        detected_ibans.push(IbanCheckResult {
            normalized_iban: ib.clone(),
            country_code: ib[0..2].to_string(),
            iso13616_mod97_valid: valid,
            matches_expected,
        });
    }

    let final_risk = risk_score.min(100);
    let verdict = if final_risk >= 50 {
        "CRITICAL_BEC_FRAUD_DETECTED"
    } else if final_risk >= 20 {
        "WARNING_MANUAL_VERIFICATION_REQUIRED"
    } else {
        "SAFE_VERIFIED"
    }
    .to_string();

    PdfForensicReport {
        verdict,
        risk_score: final_risk,
        pdf_sha256,
        eof_revision_count,
        creator_tool,
        producer_tool,
        creation_mod_mismatch,
        domain_spoof_alert,
        detected_ibans,
        forensic_flags: flags,
    }
}

pub fn run_mcp_server() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line in stdin.lock().lines().map_while(Result::ok) {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(tr) else {
            continue;
        };
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let Some(req_id) = req.get("id").cloned() else {
            continue;
        };

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "kasakalkan-pdf-forensics",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "forensics_audit_proforma_pdf",
                            "description": "Audit a local proforma PDF file or invoice text for BEC wire-transfer fraud, incremental %%EOF PDF edits, consumer PDF editor traces, lookalike sender domains, and swapped supplier IBANs.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "pdf_path": { "type": "string", "description": "Optional local path to PDF invoice" },
                                    "invoice_text": { "type": "string", "description": "Optional extracted invoice text containing IBAN" },
                                    "sender_email": { "type": "string" },
                                    "official_supplier_domain": { "type": "string" },
                                    "expected_supplier_iban": { "type": "string" }
                                }
                            }
                        },
                        {
                            "name": "forensics_validate_iban",
                            "description": "Mathematically verify any international IBAN against ISO-13616 Mod-97-10 and country length rules.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "iban": { "type": "string" } },
                                "required": ["iban"]
                            }
                        }
                    ]
                }
            }),
            "tools/call" => {
                let tool_name = req.pointer("/params/name").and_then(|n| n.as_str()).unwrap_or("");
                let args = req.pointer("/params/arguments");
                match tool_name {
                    "forensics_audit_proforma_pdf" => {
                        let pdf_path = args.and_then(|a| a.get("pdf_path")).and_then(|s| s.as_str()).unwrap_or("");
                        let text = args.and_then(|a| a.get("invoice_text")).and_then(|s| s.as_str()).unwrap_or("");
                        let sender = args.and_then(|a| a.get("sender_email")).and_then(|s| s.as_str()).unwrap_or("");
                        let off_dom = args.and_then(|a| a.get("official_supplier_domain")).and_then(|s| s.as_str()).unwrap_or("");
                        let exp_iban = args.and_then(|a| a.get("expected_supplier_iban")).and_then(|s| s.as_str()).unwrap_or("");
                        let bytes = if !pdf_path.is_empty() && Path::new(pdf_path).is_file() {
                            fs::read(pdf_path).unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let rep = audit_proforma_bytes(&bytes, text, sender, off_dom, exp_iban);
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&rep).unwrap_or_default() }]
                            }
                        })
                    }
                    "forensics_validate_iban" => {
                        let ib = args.and_then(|a| a.get("iban")).and_then(|s| s.as_str()).unwrap_or("");
                        let norm = normalize_iban(ib);
                        let valid = validate_iban_mod97(&norm);
                        let out = json!({
                            "normalized_iban": norm,
                            "country_code": if norm.len() >= 2 { &norm[0..2] } else { "" },
                            "iso13616_mod97_valid": valid
                        });
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": { "content": [{ "type": "text", "text": out.to_string() }] }
                        })
                    }
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32601, "message": format!("Unknown tool: {tool_name}") }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        let _ = writeln!(stdout, "{resp}");
        let _ = stdout.flush();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    match sub {
        "serve" => run_mcp_server(),
        "validate-iban" => {
            let ib = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let valid = validate_iban_mod97(ib);
            println!("{{\"iban\":\"{}\",\"valid\":{valid}}}", normalize_iban(ib));
        }
        "audit" => {
            let path = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let bytes = if !path.is_empty() && Path::new(path).is_file() {
                fs::read(path).unwrap_or_default()
            } else {
                Vec::new()
            };
            let rep = audit_proforma_bytes(&bytes, "", "", "", "");
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        }
        _ => {
            println!("kasakalkan-pdf-forensics — 100% Rust BEC Proforma PDF & IBAN Forensics MCP Server");
            println!("Commands:");
            println!("  kasakalkan-pdf-forensics serve");
            println!("  kasakalkan-pdf-forensics audit <invoice.pdf>");
            println!("  kasakalkan-pdf-forensics validate-iban <IBAN>");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_iso13616_mod97_correctly() {
        assert!(validate_iban_mod97("DE89 3704 0044 0532 0130 00"));
        assert!(validate_iban_mod97("GB29 NWBK 6016 1331 9268 19"));
        assert!(!validate_iban_mod97("DE89 3704 0044 0532 0130 99"));
    }

    #[test]
    fn catches_homograph_and_lookalike_bec_domains() {
        assert!(detect_domain_spoof("billing@boschrexr0th.com", "boschrexroth.com").is_some());
        assert!(detect_domain_spoof("pay@siernens.com", "siemens.com").is_some());
        assert!(detect_domain_spoof("pay@xn--siemens-9ya.com", "siemens.com").is_some());
        assert!(detect_domain_spoof("billing@siemens.com", "siemens.com").is_none());
    }

    #[test]
    fn catches_tampered_pdf_and_swapped_iban() {
        let fake_pdf = b"%PDF-1.7\n/Creator (iLovePDF)\n/CreationDate (D:20261218)\n%%EOF\n/ModDate (D:20261219)\nPay to: GB29 NWBK 6016 1331 9268 19\n%%EOF";
        let rep = audit_proforma_bytes(
            fake_pdf,
            "",
            "accounting@suppl1er.com",
            "supplier.com",
            "DE89370400440532013000",
        );
        assert_eq!(rep.verdict, "CRITICAL_BEC_FRAUD_DETECTED");
        assert_eq!(rep.eof_revision_count, 2);
        assert_eq!(rep.risk_score, 100);
    }

    #[test]
    fn clean_invoice_passes_safe() {
        let clean_pdf = b"%PDF-1.7\n/Creator (SAP ERP)\nPay: DE89 3704 0044 0532 0130 00\n%%EOF";
        let rep = audit_proforma_bytes(
            clean_pdf,
            "",
            "ar@supplier.com",
            "supplier.com",
            "DE89370400440532013000",
        );
        assert_eq!(rep.verdict, "SAFE_VERIFIED");
        assert_eq!(rep.risk_score, 0);
    }
}
