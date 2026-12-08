# Intelliacore MCP — Copy-Paste Recipes (Claude, Cursor, VS Code, Windsurf)

These recipes work over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp` — **12 native tools**, listed in the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=intelliacore) as `io.github.HamzaQai/intelliacore-afip`) or via local `stdio` (`npx -y @intelliacore/mcp-afip` — **16 tools**, adding `afip_screen_batch`, `afip_threat_explorer`, `afip_copilot_takedown_brief`, and `afip_mutualize_signal`).

- **4 keyless remote tools (zero API key)**: `afip_catalog_and_pricing`, `afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`.
- **Free Sandbox API key (500 checks/month, no credit card)**: https://intelliacore.fr/en/offer/#abonnement-direct
- **Prepaid Credit Packs (€29 / €99 / €299, no subscription, 365-day validity)**: https://intelliacore.fr/en/offer/

---

## Recipe 1 — Pre-Wire Supplier IBAN & `.eml` BEC Check (Zero Key Needed)

**Prompt in Claude / Cursor (Remote HTTP or local `stdio`):**
> Use Intelliacore (`afip_inspect_rib_or_invoice` and `afip_inspect_email_eml`) to check this supplier bank-change request before our finance team pays. Flag any IBAN/bank mismatch, BIC mismatch, SPF/DKIM/DMARC failure, or Reply-To redirect.
>
> ```text
> From: Billing <billing@acme-supplies.example>
> Reply-To: Accounts <pay@acme-billing-update.xyz>
> Authentication-Results: mx.company.example; spf=fail; dmarc=fail
> Subject: Updated IBAN for invoice #INV-2026-44
>
> Please wire EUR 18,400 to our updated IBAN FR76 3000 6000 0112 3456 7890 189 (Stated bank: BNP Paribas).
> ```

**Need an A4 timestamped PDF report for accounting audit trail?**
Use the zero-code **Supplier & Invoice Check (€19 EUR one-time)**: https://intelliacore.fr/en/products/supplier-rib-compliance/

---

## Recipe 2 — Factur-X / UBL Invoice Inspection, 50-Invoice ZIP Batch & Bank-Details-Change Comparison (Document API v1)

**Prompt in Claude / Cursor (Remote HTTP or local `stdio`, requires `AFIP_API_KEY`):**
> 1. Run `afip_inspect_invoice` (15 credits, idempotent) on this base64 PDF or Factur-X/UBL XML invoice to verify XML vs visible PDF consistency, arithmetic totals, IBAN/BIC alignment, and PDF structure signals.
> 2. When a supplier requests a bank change, run `afip_compare_rib_change` (20 credits, idempotent) comparing the new PDF/XML against our previous reference invoice or IBAN and output the two-validator callback checklist.
> 3. Before a monthly payment run, pass a base64 ZIP of up to 50 PDF/XML invoices to `afip_inspect_invoice_batch` (10 credits/file) to catch cross-invoice IBAN swaps and duplicate contradictions.

**Prefer zero-code browser tools or one-time A4 reports?**
- **Free zero-upload browser reader**: [Factur-X / ZUGFeRD / UBL Reader](https://intelliacore.fr/en/tools/factur-x-reader/)
- **Bank Details Change Double Check (€29 EUR)**: https://intelliacore.fr/en/products/rib-change-double-check/
- **Invoice Batch Analysis — up to 50 PDF/XML (€39 / €99 EUR)**: https://intelliacore.fr/en/products/invoice-batch-analysis/

---

## Recipe 3 — Brand Impersonation & Lookalike Domain Scan

**Prompt in Claude / Cursor (requires free Sandbox key, prepaid pack, or `x402`):**
> Run `afip_brand_impersonation_scan` for brand `acme-pay` excluding official domain `acmepay.com`. List every matched third-party lookalike domain separated by **proven** vs **reported**, with exact source origin and observation date. *(If connected via local `stdio` `npx -y @intelliacore/mcp-afip`, you can also draft a factual ICANN / EU DSA registrar notice with `afip_copilot_takedown_brief` for human legal review.)*

**Need a one-time unmasked A4 report without writing code (1-click public previews for `revolut.com`, `stripe.com`, `shopify.com`)?**
Use **Brand Watch (€29 EUR one-time)**: https://intelliacore.fr/en/products/brand-phishing-monitoring/

---

## Recipe 4 — Pre-Transfer Crypto Wallet Screening (7 Chains Format · 5 Chains OFAC SDN · Live Public RPC on BTC/ETH/TRX/SOL/TON)

**Prompt in Claude / Cursor (requires free Sandbox key, prepaid pack, or `x402`):**
> Call `afip_screen_identifier` and `afip_crypto_wallet_intel` on wallet `0x098B716B8Aaf21512996dC57EB0615e2383E2f96` (public US Treasury OFAC SDN address). Tell me:
> 1. Whether format/checksum is valid (7 networks: BTC, ETH, TRX, SOL, LTC, XRP, TON),
> 2. Whether it matches public US Treasury OFAC SDN sanctions (5 networks: BTC, ETH, TRX, LTC, XRP) or public threat lists (**proven** vs **reported**, with origin & date),
> 3. Live public RPC balance and activity across 5 chains (`BTC`, `ETH`, `TRX`, `SOL`, `TON`), plus BTC 1-hop consolidation recipients (`LTC` and `XRP` live RPC are explicitly reported as `not_checked`).

**Need a one-time timestamped crypto report (1-click public OFAC SDN & unlisted BTC previews)?**
Use **Crypto Wallet & OFAC Check (€19 EUR one-time)**: https://intelliacore.fr/en/products/crypto-wallet-investigation/

---

> **Governance**: Every Intelliacore result is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), partial analysis = `inconclusive`, uncovered country registry or RPC = `not_checked`. See [Coverage](https://intelliacore.fr/en/coverage/).
