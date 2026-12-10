import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PassThrough } from "node:stream";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { describe, expect, it, vi } from "vitest";
import {
  AfipApiError,
  AfipClient,
  BATCH_TIMEOUT_MS,
  DEFAULT_AFIP_API_URL,
  DEFAULT_TIMEOUT_MS,
} from "./client.js";
import {
  createStdioTransport,
  MCP_SERVER_VERSION,
  MCP_STDIO_MAX_BUFFER_SIZE,
} from "./index.js";
import { AFIP_TOOL_NAMES, registerAfipTools } from "./tools.js";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("AfipClient (v1.5.0 — 20 AFIP Tools)", () => {
  it("allows keyless construction for public/acquisition tools and blocks commercial tools with clear upgrade & x402 instructions", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        verdict: "critical_forgery_signs",
        forensic_risk_score: 85,
      }),
    );

    const keyless = new AfipClient({ fetchImpl: fetchMock });
    expect(keyless.hasCommercialCredentials).toBe(false);

    // Public tool succeeds without X-API-Key header
    const ribRes = await keyless.inspectRibOrInvoice({
      text_content: "Nouveau RIB IBAN FR76 1659 8000 0100 0012 3456 726",
      stated_supplier_or_bank: "BNP Paribas",
    });
    expect(ribRes.verdict).toBe("critical_forgery_signs");
    const [, publicInit] = fetchMock.mock.calls[0]!;
    expect(
      (publicInit?.headers as Record<string, string>)["X-API-Key"],
    ).toBeUndefined();

    // Commercial tool rejects locally with clear https://intelliacore.fr/offre/ and x402 USDC instructions
    await expect(
      keyless.screenIdentifier({ identifier: "example.com" }),
    ).rejects.toThrow(/https:\/\/intelliacore\.fr\/offre\/.*x402/i);
  });

  it("supports keyless .EML, SMS/WhatsApp, and public Threat Explorer tools", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse({
          verdict: "phishing_spoof_detected",
          combined_risk_score: 84,
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          verdict: "DANGER_HIGH",
          scam_typology: "parcel_smishing",
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          access_tier: "public",
          entity: { label: "bnp-paribas" },
        }),
      );

    const keyless = new AfipClient({ fetchImpl: fetchMock });

    const emlRes = await keyless.inspectEmailEml({
      raw_eml:
        "From: Service Comptable <ceo@spoof.example>\r\nSubject: Urgent RIB\r\n\r\nMerci de régler sur ce nouveau RIB.",
    });
    expect(emlRes.verdict).toBe("phishing_spoof_detected");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/acquisition/ingest-eml`,
    );

    const smsRes = await keyless.inspectSmsWhatsapp({
      message: "Colis bloqué, payez 1,99€ sur https://chronopost-frais.top/pay",
      lang: "fr",
    });
    expect(smsRes.verdict).toBe("DANGER_HIGH");
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/acquisition/whatsapp-assistant`,
    );

    const expRes = await keyless.exploreThreatIntelligence("bnp-paribas");
    expect(expRes.access_tier).toBe("public");
    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/explorer?q=bnp-paribas`,
    );

    // Personal IBAN / phone MUST be rejected locally before entering any GET URL query string
    const callsBefore = fetchMock.mock.calls.length;
    await expect(
      keyless.exploreThreatIntelligence("FR7630006000011234567890189"),
    ).rejects.toThrow(/afip_screen_identifier/i);
    await expect(
      keyless.exploreThreatIntelligence("+33612345678"),
    ).rejects.toThrow(/afip_screen_identifier/i);
    expect(fetchMock.mock.calls.length).toBe(callsBefore);
  });

  it("screens single and batch identifiers with X-API-Key", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse({
          request_id: "req-123",
          match: true,
          identifier: { type: "domain", masked: "phish***.test", valid: true },
          risk: { level: "high", score: 92, confidence: 0.9 },
          reasons: [{ code: "CONFIRMED_LIST", label: "Confirmed phishing domain" }],
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          results: [],
          matched_count: 0,
          total: 1,
        }),
      );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      apiUrl: "https://api.intelliacore.fr///",
      fetchImpl: fetchMock,
    });

    const single = await client.screenIdentifier({
      identifier: "phishing-example.test",
      identifier_type: "domain",
      context: { amount: 420, currency: "EUR" },
    });
    expect(single.match).toBe(true);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/screening/check`,
    );

    const batch = await client.screenBatch({
      items: [{ identifier: "alice@example.com", identifier_type: "email" }],
    });
    expect(batch.total).toBe(1);
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/screening/batch`,
    );
  });

  it("audits a storefront and falls back cleanly from /storefront-audit to /threat-intel on HTTP 404", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse({ detail: "Not Found" }, 404),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          domains: [{ domain: "fake-luxury-outlet.shop", dynamic_score: 88 }],
        }),
      );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.auditStorefront({
      url_or_domain: "https://fake-luxury-outlet.shop/products/bag",
      stated_company_or_siret: "Luxury Outlet SAS",
    });

    expect(res.audited_domain).toBe("fake-luxury-outlet.shop");
    expect(res.endpoint_used).toBe("/api/v1/self-serve/threat-intel");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/storefront-audit`,
    );
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/threat-intel`,
    );
  });

  it("calls company KYB, brand monitor, crypto intel, copilot brief, and mutualization routes", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(mockJsonResponse({ matches: 1, status: "active" }))
      .mockResolvedValueOnce(mockJsonResponse({ domains: [{ domain: "paypa1-login.com" }] }))
      .mockResolvedValueOnce(mockJsonResponse({ chain: "ETH", active: true, tx_count: 14 }))
      .mockResolvedValueOnce(
        mockJsonResponse({
          verdict_level: "critical",
          copilot_brief: { takedown_draft: "Subject: Urgent Phishing..." },
        }),
      )
      .mockResolvedValueOnce(mockJsonResponse({ accepted: true, credits_awarded: 100 }));

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const kyb = await client.checkCompanyKyb({
      query: "Intelliacore",
    });
    expect(kyb.matches).toBe(1);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(
      "/api/v1/self-serve/regulator-cross-check?q=Intelliacore&entity=Intelliacore",
    );

    const brand = await client.scanBrandImpersonation({
      brand: "paypal",
      official_domains: ["paypal.com"],
      limit: 25,
    });
    expect(Array.isArray(brand.domains)).toBe(true);
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/brand-monitor`,
    );

    const crypto = await client.inspectCryptoWallet({
      address: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      max_hops: 5,
    });
    expect(crypto.chain).toBe("ETH");
    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/crypto-intel`,
    );

    const brief = await client.generateCopilotTakedownBrief({
      target: "paypa1-login.com",
      include_live_probe: true,
    });
    expect(brief.verdict_level).toBe("critical");
    expect(fetchMock.mock.calls[3]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/copilot-investigate`,
    );

    const mut = await client.mutualizeSignal({
      indicator_type: "domain",
      value: "paypa1-login.com",
      evidence_summary: "Confirmed phishing domain targeting customer login flow",
      gdpr_lawful_basis_ack: true,
    });
    expect(mut.credits_awarded).toBe(100);
    expect(fetchMock.mock.calls[4]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/acquisition/mutualize`,
    );
  });

  it("enriches HTTP 401/402 errors with commercial key & x402 instructions", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({ detail: "Invalid or revoked API key" }, 401),
    );

    const client = new AfipClient({
      apiKey: "bad_key",
      fetchImpl: fetchMock,
    });

    await expect(
      client.screenIdentifier({ identifier: "example.com" }),
    ).rejects.toMatchObject({
      name: "AfipApiError",
      status: 401,
    });
    await expect(
      client.screenIdentifier({ identifier: "example.com" }),
    ).rejects.toThrow(/intelliacore\.fr\/offre/);
  });

  it("calls catalog, invoice inspect, ZIP batch inspect, and RIB change compare with Idempotency-Key and FormData", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(mockJsonResponse({ schema_version: "1.0", credit_costs: { api_invoice_inspect: 15 } }))
      .mockResolvedValueOnce(
        mockJsonResponse({
          request_id: "doc_1",
          ruleset_version: "doc-2026.12-r2",
          level: "low",
          signals: [],
          facturx: { present: true, profile: "EN16931", totals_consistent: true, xml_pdf_iban_consistent: null },
          credits: { charged: 15, balance_after: 85, idempotent_replay: false },
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          request_id: "doc_2",
          ruleset_version: "doc-2026.12-r2",
          level: "medium",
          signals: [],
          lot: { files_analyzed: 2 },
          credits: { charged: 20, balance_after: 65, idempotent_replay: false },
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          request_id: "doc_3",
          ruleset_version: "doc-2026.12-r2",
          level: "high",
          signals: [{ code: "rib_change_country_change", severity: "high", category: "rib_change", title: "Country change" }],
          rib_change: { diff: [] },
          credits: { charged: 20, balance_after: 45, idempotent_replay: false },
        }),
      );

    const keyless = new AfipClient({ fetchImpl: fetchMock });
    const catalog = await keyless.getCatalogAndPricing();
    expect(catalog.schema_version).toBe("1.0");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(`${DEFAULT_AFIP_API_URL}/api/v1/catalog`);
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe("GET");

    const client = new AfipClient({ apiKey: "afip_live_doc_key", fetchImpl: fetchMock });
    const sampleXmlB64 = Buffer.from("<Invoice/>", "utf8").toString("base64");
    const inv = await client.inspectInvoice({ xml_base64: sampleXmlB64, language: "en" });
    expect(inv.request_id).toBe("doc_1");
    expect(fetchMock.mock.calls[1]?.[0]).toBe(`${DEFAULT_AFIP_API_URL}/api/v1/documents/invoice/inspect`);
    const invHeaders = fetchMock.mock.calls[1]?.[1]?.headers as Record<string, string>;
    expect(invHeaders["X-API-Key"]).toBe("afip_live_doc_key");
    expect(invHeaders["Idempotency-Key"]).toMatch(/^[0-9a-f-]{36}$/i);

    const sampleZipB64 = Buffer.from("PK\x03\x04fakezip", "latin1").toString("base64");
    const lot = await client.inspectInvoiceBatch({
      zip_base64: sampleZipB64,
      language: "en",
      idempotency_key: "lot-idem-42",
    });
    expect(lot.request_id).toBe("doc_2");
    expect(fetchMock.mock.calls[2]?.[0]).toBe(`${DEFAULT_AFIP_API_URL}/api/v1/documents/lot/inspect`);
    const lotInit = fetchMock.mock.calls[2]?.[1];
    expect((lotInit?.headers as Record<string, string>)["Idempotency-Key"]).toBe("lot-idem-42");
    expect((lotInit?.headers as Record<string, string>)["Content-Type"]).toBeUndefined();
    expect(lotInit?.body).toBeInstanceOf(FormData);
    expect((lotInit?.body as FormData).get("archive")).toBeInstanceOf(Blob);

    const rib = await client.compareRibChange({
      new_file_base64: sampleXmlB64,
      new_filename: "new.xml",
      previous_iban: "DE89370400440532013000",
      language: "en",
      idempotency_key: "rib-idem-7",
    });
    expect(rib.request_id).toBe("doc_3");
    expect(fetchMock.mock.calls[3]?.[0]).toBe(`${DEFAULT_AFIP_API_URL}/api/v1/documents/rib-change/compare`);
    const ribForm = fetchMock.mock.calls[3]?.[1]?.body as FormData;
    expect(ribForm).toBeInstanceOf(FormData);
    expect(ribForm.get("new_file")).toBeInstanceOf(Blob);
    expect(ribForm.get("previous_iban")).toBe("DE89370400440532013000");
  });

  it("rejects out-of-bounds payloads and surfaces 402/429 as readable MCP tool errors", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(mockJsonResponse({ detail: "Insufficient prepaid credits (required=15, balance=5)." }, 402))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Batch worker busy" }), {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "10" },
        }),
      );

    const server = new McpServer({ name: "intelliacore-afip", version: MCP_SERVER_VERSION });
    registerAfipTools(server, () => new AfipClient({ apiKey: "afip_live_doc_key", fetchImpl: fetchMock }));
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: "test-client", version: "1.0.0" });
    await Promise.all([server.connect(serverTransport), mcpClient.connect(clientTransport)]);

    // Out-of-bounds empty invoice input rejected before HTTP fetch
    const emptyRes = await mcpClient.callTool({ name: "afip_inspect_invoice", arguments: { language: "en" } });
    expect(emptyRes.isError).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(0);

    // 25 MiB ZIP base64 ceiling (34,952,536 chars <= 35,000,000) is honored cleanly in tool schema
    const batchTool = (await mcpClient.listTools()).tools.find((t) => t.name === "afip_inspect_invoice_batch");
    const zipProp = (batchTool?.inputSchema as { properties?: { zip_base64?: { maxLength?: number } } })
      ?.properties?.zip_base64;
    expect(zipProp?.maxLength).toBeGreaterThanOrEqual(34_952_536);

    // HTTP 402 surfaced cleanly as isError=true tool error with upgrade hint
    const res402 = await mcpClient.callTool({
      name: "afip_inspect_invoice",
      arguments: { xml_base64: Buffer.from("<Invoice/>").toString("base64") },
    });
    expect(res402.isError).toBe(true);
    expect(JSON.stringify(res402.content)).toMatch(/402.*Insufficient prepaid credits/i);

    // HTTP 429 surfaced cleanly with Retry-After
    const res429 = await mcpClient.callTool({
      name: "afip_inspect_invoice_batch",
      arguments: { zip_base64: Buffer.from("PK\x03\x04zip").toString("base64") },
    });
    expect(res429.isError).toBe(true);
    expect(JSON.stringify(res429.content)).toMatch(/429.*Retry-After: 10s/i);

    await mcpClient.close();
    await server.close();
  });
});

describe("MCP Server tool registration & manifests (v1.5.0)", () => {
  it("registers all 20 MCP tools over MCP protocol", async () => {
    const server = new McpServer({
      name: "intelliacore-afip",
      version: MCP_SERVER_VERSION,
    });
    registerAfipTools(server, () => new AfipClient());

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: "test-client", version: "1.0.0" });

    await Promise.all([
      server.connect(serverTransport),
      mcpClient.connect(clientTransport),
    ]);

    const { tools } = await mcpClient.listTools();
    const names = tools.map((t) => t.name);
    expect(names).toHaveLength(20);
    expect(names).toEqual([...AFIP_TOOL_NAMES]);

    await mcpClient.close();
    await server.close();
  });

  it("has synchronized v1.5.0 versions across package.json, server.json, and index.ts", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(process.cwd(), "package.json"), "utf-8"),
    ) as { version: string };
    const srv = JSON.parse(
      readFileSync(resolve(process.cwd(), "server.json"), "utf-8"),
    ) as {
      name: string;
      version: string;
      packages?: Array<{ identifier: string; version: string }>;
      remotes?: Array<{ type: string; url: string }>;
    };

    expect(MCP_SERVER_VERSION).toBe("1.5.0");
    expect(pkg.version).toBe("1.5.0");
    expect(srv.version).toBe("1.5.0");
    if (srv.packages?.length) {
      expect(srv.packages[0]?.identifier).toBe("@intelliacore/mcp-afip");
      expect(srv.packages[0]?.version).toBe("1.5.0");
    }
    expect(srv.remotes?.[0]?.url).toBe("https://api.intelliacore.fr/mcp");
  });

  it("supports v1.5.0 parity tools (SEPA batch, inbound email, tenant dossier, wallet balance)", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(mockJsonResponse({ request_id: "sepa_1", level: "medium", signals: [] }))
      .mockResolvedValueOnce(mockJsonResponse({ request_id: "mail_1", level: "high", signals: [] }))
      .mockResolvedValueOnce(mockJsonResponse({ request_id: "ten_1", level: "low", signals: [] }))
      .mockResolvedValueOnce(
        mockJsonResponse({
          organization_slug: "acme-corp",
          plan: "growth",
          monthly_included_credits: 5000,
          monthly_used_credits: 120,
          monthly_remaining_credits: 4880,
          prepaid_credits: 500,
          bonus_api_credits: 0,
          total_available_credits: 5380,
          budget_caps: { daily_credit_cap: 0, monthly_credit_cap: 0, max_credits_per_call: 0, daily_credits_used: 0 },
          affiliate: { code: "ic_12345678", share_url: "https://intelliacore.fr/offre/?ref=ic_12345678", referrals_count: 0, earned_eur: 0 },
        }),
      );

    const server = new McpServer({ name: "intelliacore-afip", version: MCP_SERVER_VERSION });
    registerAfipTools(server, () => new AfipClient({ apiKey: "afip_v15_parity_key", fetchImpl: fetchMock }));
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: "test-client", version: "1.0.0" });
    await Promise.all([server.connect(serverTransport), mcpClient.connect(clientTransport)]);

    const rSepa = await mcpClient.callTool({
      name: "afip_inspect_sepa_batch",
      arguments: {
        xml_base64: Buffer.from("<Document/>").toString("base64"),
        previous_xml_base64: Buffer.from("<Document/>").toString("base64"),
        language: "fr",
        idempotency_key: "sepa-idem-1",
      },
    });
    expect(rSepa.isError).toBeFalsy();
    expect(fetchMock.mock.calls[0]?.[0]).toBe("https://api.intelliacore.fr/api/v1/documents/sepa/inspect");

    const rMail = await mcpClient.callTool({
      name: "afip_inspect_inbound_email",
      arguments: {
        body_text: "Merci de payer sur notre nouveau RIB FR76...",
        stated_supplier_or_bank: "ACME",
        idempotency_key: "mail-idem-1",
      },
    });
    expect(rMail.isError).toBeFalsy();
    expect(fetchMock.mock.calls[1]?.[0]).toBe("https://api.intelliacore.fr/api/v1/documents/inbound-email/inspect");

    const rTenant = await mcpClient.callTool({
      name: "afip_inspect_tenant_dossier",
      arguments: {
        text_content: "Avis d'impot Revenu fiscal de reference 38000 EUR",
        idempotency_key: "ten-idem-1",
      },
    });
    expect(rTenant.isError).toBeFalsy();
    expect(fetchMock.mock.calls[2]?.[0]).toBe("https://api.intelliacore.fr/api/v1/documents/tenant-dossier/inspect");

    const rWallet = await mcpClient.callTool({
      name: "afip_check_wallet_balance",
      arguments: {},
    });
    expect(rWallet.isError).toBeFalsy();
    expect(fetchMock.mock.calls[3]?.[0]).toBe("https://api.intelliacore.fr/api/v1/self-serve/wallet");

    // Empty inbound email / tenant dossier, invalid base64, and bad idempotency_key rejected client-side before fetch
    const emptyMail = await mcpClient.callTool({ name: "afip_inspect_inbound_email", arguments: {} });
    expect(emptyMail.isError).toBe(true);
    const badB64Mail = await mcpClient.callTool({
      name: "afip_inspect_inbound_email",
      arguments: { eml_base64: "not-valid-base64!!!" },
    });
    expect(badB64Mail.isError).toBe(true);
    const badIdem = await mcpClient.callTool({
      name: "afip_inspect_tenant_dossier",
      arguments: { text_content: "Avis impot", idempotency_key: "has space\n" },
    });
    expect(badIdem.isError).toBe(true);
    const emptyTenant = await mcpClient.callTool({ name: "afip_inspect_tenant_dossier", arguments: {} });
    expect(emptyTenant.isError).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(4);

    // x402-only client without AFIP_API_KEY rejected client-side on wallet & document endpoints
    const x402Only = new AfipClient({ xPayment: "x402_proof", fetchImpl: fetchMock });
    await expect(x402Only.checkWalletBalance()).rejects.toThrow(/Dedicated AFIP_API_KEY/i);
    await expect(
      x402Only.inspectTenantDossier({ text_content: "Avis" }),
    ).rejects.toThrow(/Dedicated AFIP_API_KEY/i);
    expect(fetchMock).toHaveBeenCalledTimes(4);

    await mcpClient.close();
    await server.close();
  });

  it("accepts large (>10 MiB) base64 document uploads over real stdio transport", async () => {
    expect(MCP_STDIO_MAX_BUFFER_SIZE).toBeGreaterThanOrEqual(36_000_000);

    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        request_id: "doc_stdio_big",
        level: "low",
        lot: { files_analyzed: 1, lot_status: "complete" },
        credits: { charged: 10, balance_after: 90, idempotent_replay: false },
      }),
    );

    const server = new McpServer({
      name: "intelliacore-afip",
      version: MCP_SERVER_VERSION,
    });
    registerAfipTools(
      server,
      () => new AfipClient({ apiKey: "afip_test_stdio_key", fetchImpl: fetchMock }),
    );

    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const transport = createStdioTransport(stdin, stdout);
    const transportErrors: Error[] = [];
    transport.onerror = (err) => {
      transportErrors.push(err);
    };
    await server.connect(transport);

    const responses: Array<Record<string, unknown>> = [];
    let outBuf = "";
    const waitForId = (targetId: number): Promise<Record<string, unknown>> =>
      new Promise((resolveMsg, rejectMsg) => {
        const timer = setTimeout(() => rejectMsg(new Error(`Timeout waiting for JSON-RPC id=${targetId}`)), 15_000);
        const check = () => {
          const hit = responses.find((m) => m.id === targetId);
          if (hit) {
            clearTimeout(timer);
            stdout.off("data", onData);
            resolveMsg(hit);
          }
        };
        const onData = (chunk: Buffer) => {
          outBuf += chunk.toString("utf8");
          let nl = outBuf.indexOf("\n");
          while (nl !== -1) {
            const line = outBuf.slice(0, nl).trim();
            outBuf = outBuf.slice(nl + 1);
            if (line) responses.push(JSON.parse(line) as Record<string, unknown>);
            nl = outBuf.indexOf("\n");
          }
          check();
        };
        stdout.on("data", onData);
        check();
      });

    // 1. Handshake
    const initPromise = waitForId(1);
    stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "stdio-test", version: "1.0.0" },
        },
      }) + "\n",
    );
    await initPromise;
    stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

    // 2. Send a 9 MiB binary (~12 MiB base64 JSON-RPC line, exceeding SDK default 10 MiB ReadBuffer)
    const largeZipBase64 = Buffer.alloc(9 * 1024 * 1024, 0x41).toString("base64");
    expect(largeZipBase64.length).toBeGreaterThan(10 * 1024 * 1024);

    const callPromise = waitForId(2);
    stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "afip_inspect_invoice_batch",
          arguments: { zip_base64: largeZipBase64, language: "en" },
        },
      }) + "\n",
    );

    const rpcRes = await callPromise;
    expect(transportErrors).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/api/v1/documents/lot/inspect");
    const result = rpcRes.result as { isError?: boolean; content?: Array<{ text?: string }> };
    expect(result.isError).not.toBe(true);
    expect(result.content?.[0]?.text).toContain("doc_stdio_big");

    await server.close();
  });

  it("allows slow (>40s) ZIP batch responses without aborting at the 20s default timeout", async () => {
    expect(BATCH_TIMEOUT_MS).toBeGreaterThanOrEqual(60_000);
    expect(DEFAULT_TIMEOUT_MS).toBe(20_000);

    vi.useFakeTimers();
    try {
      const slowFetch = vi.fn<typeof fetch>((_url, init) => {
        const signal = init?.signal as AbortSignal | undefined;
        return new Promise<Response>((resolveResp, rejectResp) => {
          const doneTimer = setTimeout(() => {
            resolveResp(
              mockJsonResponse({
                request_id: "doc_slow_batch",
                level: "low",
                lot: { files_analyzed: 50, lot_status: "complete" },
                credits: { charged: 10, balance_after: 90, idempotent_replay: false },
              }),
            );
          }, 42_000);
          signal?.addEventListener("abort", () => {
            clearTimeout(doneTimer);
            rejectResp(signal.reason ?? new Error("aborted"));
          });
        });
      });

      const client = new AfipClient({
        apiKey: "afip_test_slow_batch",
        fetchImpl: slowFetch,
      });

      const batchPromise = client.inspectInvoiceBatch({
        zip_base64: Buffer.from("PK\x03\x04zip").toString("base64"),
        language: "en",
      });

      // Advance past the 20s default timeout and the 40s backend processing window
      await vi.advanceTimersByTimeAsync(42_500);
      const batchRes = await batchPromise;
      expect(batchRes.request_id).toBe("doc_slow_batch");

      // Non-batch calls still enforce the 20s default timeout
      const hungFetch = vi.fn<typeof fetch>((_url, init) => {
        const signal = init?.signal as AbortSignal | undefined;
        return new Promise<Response>((_resolveResp, rejectResp) => {
          signal?.addEventListener("abort", () => {
            rejectResp(signal.reason ?? new Error("aborted"));
          });
        });
      });
      const fastClient = new AfipClient({
        apiKey: "afip_test_fast_timeout",
        fetchImpl: hungFetch,
      });
      const screenPromise = fastClient.screenIdentifier({ identifier: "example.com" });
      const rejection = expect(screenPromise).rejects.toThrow(/timed out/i);
      await vi.advanceTimersByTimeAsync(20_500);
      await rejection;

      // Timeout remains active through streamed response-body consumption (stalled body aborts)
      const stalledBodyFetch = vi.fn<typeof fetch>((_url, init) => {
        const signal = init?.signal as AbortSignal | undefined;
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const bodyTimer = setTimeout(() => {
              controller.enqueue(new TextEncoder().encode('{"ok":true}'));
              controller.close();
            }, 5_000);
            signal?.addEventListener(
              "abort",
              () => {
                clearTimeout(bodyTimer);
                controller.error(signal.reason ?? new Error("aborted"));
              },
              { once: true },
            );
          },
        });
        return Promise.resolve(
          new Response(stream, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      });
      const bodyTimeoutClient = new AfipClient({
        apiKey: "afip_test_body_timeout",
        timeoutMs: 1_000,
        fetchImpl: stalledBodyFetch,
      });
      const bodyPromise = bodyTimeoutClient.screenIdentifier({ identifier: "stalled.example" });
      const bodyRejection = expect(bodyPromise).rejects.toThrow(/timed out/i);
      await vi.advanceTimersByTimeAsync(1_500);
      await bodyRejection;
    } finally {
      vi.useRealTimers();
    }
  });
});
