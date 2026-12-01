# Intelliacore MCP — Copy-Paste Recipes (Claude, Cursor, VS Code, Windsurf)

All recipes below work immediately over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp` — listed in the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=intelliacore) as `io.github.HamzaQai/intelliacore-afip`).

- **4 public tools work with zero API key** (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`, `afip_threat_explorer`).
- **Free Sandbox API key (500 checks/month, no credit card)**: https://intelliacore.fr/en/offer/#abonnement-direct
- **Prepaid Credit Packs (€29 / €99 / €299, no subscription)**: https://intelliacore.fr/en/offer/

---

## Recipe 1 — Pre-Wire Supplier IBAN & `.eml` BEC Check (Zero Key Needed)

**Prompt in Claude / Cursor:**
> Use Intelliacore (`afip_inspect_rib_or_invoice` and `afip_inspect_email_eml`) to check this supplier bank-change request before our finance team pays. Flag any IBAN/bank mismatch, BIC mismatch, SPF/DKIM/DMARC failure, or Reply-To redirect.
>
> ```text
> From: Billing <billing@acme-supplies.com>
> Reply-To: Accounts <pay@acme-billing-update.xyz>
> Authentication-Results: mx.company.com; spf=fail; dmarc=fail
> Subject: Updated IBAN for invoice #INV-2026-44
>
> Please wire EUR 18,400 to our updated IBAN FR76 3000 6000 0112 3456 7890 189 (Stated bank: BNP Paribas).
> ```

**Need an A4 timestamped PDF report (SHA-256) for accounting audit trail?**
Use the zero-code **Supplier & Invoice Check (€19 one-time)**: https://intelliacore.fr/en/products/supplier-rib-compliance/

---

## Recipe 2 — Brand Impersonation & Lookalike Domain Scan + Takedown Draft

**Prompt in Claude / Cursor (requires free Sandbox key or €29 credit pack):**
> Run `afip_brand_impersonation_scan` for brand `acme-pay` excluding official domain `acmepay.com`. List every matched third-party lookalike domain separated by **proven** vs **reported**, with exact source origin and observation date. Then draft an ICANN / EU DSA registrar abuse notice using `afip_copilot_takedown_brief` for human legal review.

**Need a one-time unmasked A4 report without writing code?**
Use **Brand Watch (€29 one-time)**: https://intelliacore.fr/en/products/brand-phishing-monitoring/

---

## Recipe 3 — Pre-Transfer Crypto Wallet Screening (7 Chains Format · 5 Chains OFAC · Live BTC/ETH/TRX)

**Prompt in Claude / Cursor (requires free Sandbox key or €29 credit pack):**
> Call `afip_screen_identifier` and `afip_crypto_wallet_intel` on wallet `0x000000000000000000000000000000000000dEaD`. Tell me:
> 1. Whether format/checksum is valid,
> 2. Whether it matches OFAC SDN sanctions or public threat lists (proven vs reported, with origin & date),
> 3. Live on-chain balance, activity, and 1-hop outbound recipients (for BTC/ETH/TRX).

**Need a one-time timestamped crypto report?**
Use **Crypto Wallet Check (€9 one-time)**: https://intelliacore.fr/en/products/crypto-wallet-investigation/

---

> **Governance**: Every Intelliacore result is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), partial analysis = `inconclusive`, uncovered country registry = `not_checked`. See [Coverage](https://intelliacore.fr/en/coverage/).
