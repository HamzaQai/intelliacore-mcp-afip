import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { describe, expect, it, vi } from "vitest";
import { AfipApiError, AfipClient, DEFAULT_AFIP_API_URL } from "./client.js";
import { MCP_SERVER_VERSION } from "./index.js";
import { AFIP_TOOL_NAMES, registerAfipTools } from "./tools.js";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("AfipClient (v1.2.0 — 12 Microproduct Tools)", () => {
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
});

describe("MCP Server tool registration & manifests (v1.2.0)", () => {
  it("registers all 12 MCP tools over MCP protocol", async () => {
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
    expect(names).toHaveLength(12);
    expect(names).toEqual([...AFIP_TOOL_NAMES]);

    await mcpClient.close();
    await server.close();
  });

  it("has synchronized v1.3.0 versions across package.json, server.json, and index.ts", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(process.cwd(), "package.json"), "utf-8"),
    ) as { name: string; version: string };
    const srv = JSON.parse(
      readFileSync(resolve(process.cwd(), "server.json"), "utf-8"),
    ) as {
      name: string;
      version: string;
      packages?: Array<{ identifier: string; version: string }>;
      remotes?: Array<{ type: string; url: string }>;
    };

    expect(MCP_SERVER_VERSION).toBe("1.3.0");
    expect(pkg.name).toBe("@intelliacore/mcp-afip");
    expect(pkg.version).toBe("1.3.0");
    expect(srv.version).toBe("1.3.0");
    if (srv.packages && srv.packages.length > 0) {
      expect(srv.packages[0]?.identifier).toBe("@intelliacore/mcp-afip");
      expect(srv.packages[0]?.version).toBe("1.3.0");
    }
    expect(srv.remotes?.[0]?.url).toBe("https://api.intelliacore.fr/mcp");
  });
});
