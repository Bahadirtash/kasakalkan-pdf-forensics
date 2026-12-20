# 🦀 KasaKalkan (`kasakalkan-pdf-forensics`)

[![Bahadirtash/kasakalkan-pdf-forensics MCP server](https://glama.ai/mcp/servers/Bahadirtash/kasakalkan-pdf-forensics/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/kasakalkan-pdf-forensics)

**100% Pure Rust Zero-Cloud Proforma PDF Tamper Forensics, ISO-13616 Mod-97-10 IBAN Verifier & Business Email Compromise (BEC) Twin-Domain Interceptor MCP Server.**

Business Email Compromise (BEC) wire-transfer fraud costs importers, freight forwarders, and finance teams billions annually by intercepting supplier proforma PDF invoices and swapping the bank IBAN using web PDF editors (`iLovePDF`, `Sejda`, `Smallpdf`, `Acrobat`) or homograph sender domains (`rn` → `m`, `vv` → `w`, `xn--` Punycode).

`kasakalkan-pdf-forensics` inspects invoices **100% locally in memory** with zero cloud upload of confidential commercial invoices:

- **PDF Incremental `%%EOF` Revision & Producer Forensics:** Detects multi-layer PDF post-generation edits, `/CreationDate` vs `/ModDate` mismatches, consumer PDF editor traces, and embedded `/JavaScript` or `/Launch` payloads.
- **ISO-13616 Mod-97-10 IBAN Extraction & Verification:** Extracts spaced or contiguous IBANs across 30+ country formats (`DE`, `GB`, `FR`, `NL`, `IT`, `ES`, `CH`, `PL`, `BE`, `AT`, `TR`, `AE`), verifies mathematical Mod-97 checksums, and cross-checks sealed supplier whitelists.
- **BEC Homograph & Lookalike Domain Detection:** Catches Levenshtein-1/2 twin domains, visual glyph swaps (`rn`/`m`, `1`/`l`, `0`/`o`), and IDN Punycode (`xn--`) spoofing.
- **JSON-RPC 2.0 MCP Server (`serve`):** Exposes `forensics_audit_proforma_pdf` and `forensics_validate_iban` to Claude, Cursor, Windsurf, VS Code, and finance automation agents.

---

## Quick Start

```bash
cargo install --git https://github.com/Bahadirtash/kasakalkan-pdf-forensics
```

### MCP Configuration
```json
{
  "mcpServers": {
    "kasakalkan-pdf-forensics": {
      "command": "kasakalkan-pdf-forensics",
      "args": ["serve"]
    }
  }
}
```

---

## Commercial Browser Studio & CFO Approval Workflow (Zero-SaaS)

For accounting firms, customs brokers, freight forwarders, and finance departments needing **drag-and-drop browser RAM inspection, cryptographic supplier IBAN sealing, executive WhatsApp/CFO sign-off alerts, and printable forensic audit certificates** (`$0/month` subscription):

- **[KasaKalkan (IBANGuard) Commercial Browser Studio](https://omni.bahatechsoftware.com/kasakalkan-iban-pdf-forensics.html)** — Zero-cloud Proforma PDF & IBAN Fraud Prevention Studio.
- **[RechnungLocal / Factur-X & ZUGFeRD 2.2 Converter](https://omni.bahatechsoftware.com/zugferd-xrechnung-converter.html)** — 100% local hybrid PDF/XML e-invoicing studio.
- **[VaultPDF — Offline Bank Statement PDF to Excel & E-Sign](https://omni.bahatechsoftware.com/pdf-bank-to-excel-and-sign.html)** — Zero-cloud financial document converter.
- **[Omni Services All-14 Compliance & Cybersecurity Catalog](https://omni.bahatechsoftware.com/)** — Built by **BahaTech Software LLC**.

---

## Inspect & Test Online (Glama MCP Directory)

Browse `kasakalkan-pdf-forensics`'s tool schemas and quality score on [Glama MCP Servers](https://glama.ai/mcp/servers/Bahadirtash/kasakalkan-pdf-forensics), or test it online with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## License

MIT © [BahaTech Software LLC](https://omni.bahatechsoftware.com/)

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install kasakalkan-pdf-forensics` — [https://crates.io/crates/kasakalkan-pdf-forensics](https://crates.io/crates/kasakalkan-pdf-forensics)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/Bahadirtash/iban-vat-bec-invoice-fraud-verifier](https://glama.ai/mcp/servers/Bahadirtash/iban-vat-bec-invoice-fraud-verifier)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/kasakalkan-iban-wire-fraud-gua/](https://addons.mozilla.org/en-US/firefox/addon/kasakalkan-iban-wire-fraud-gua/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/extension/bahatech/kasakalkan-iban-bec](https://open-vsx.org/extension/bahatech/kasakalkan-iban-bec)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/sepa-iban-mod97-bec-wire-fraud-prevention.html](https://omni.bahatechsoftware.com/guides/sepa-iban-mod97-bec-wire-fraud-prevention.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_61JWAghFbu4Do1uI6s8JU2cqsK2lt2JshgEVS23QU0S) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->
