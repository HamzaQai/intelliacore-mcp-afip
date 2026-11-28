import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { AfipApiError, AfipClient, DEFAULT_AFIP_API_URL } from "./client.js";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("AfipClient", () => {
  it("throws when apiKey is empty", () => {
    expect(() => new AfipClient({ apiKey: "   " })).toThrow(/AFIP_API_KEY/);
  });

  it("screens a single identifier with X-API-Key and normalized base URL", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        request_id: "req-123",
        match: true,
        identifier: { type: "domain", masked: "phish***.test", valid: true },
        risk: { level: "high", score: 0.92, confidence: 0.9 },
        reasons: [{ code: "CONFIRMED_LIST", label: "Confirmed phishing domain" }],
        recommendation: "block_and_review",
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      apiUrl: "https://api.intelliacore.fr///",
      fetchImpl: fetchMock,
    });

    const result = await client.screenIdentifier({
      identifier: "phishing-example.test",
      identifier_type: "domain",
      context: { amount: 420, currency: "EUR" },
    });

    expect(result.match).toBe(true);
    expect(result.risk?.level).toBe("high");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchMock.mock.calls[0]!;
    expect(calledUrl).toBe(`${DEFAULT_AFIP_API_URL}/api/v1/screening/check`);
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe(
      "afip_live_test_key",
    );
  });

  it("screens a batch of identifiers", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        results: [
          {
            request_id: "r1",
            match: false,
            identifier: { type: "email", masked: "a***@example.com", valid: true },
            reasons: [],
          },
        ],
        matched_count: 0,
        total: 1,
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.screenBatch({
      items: [{ identifier: "alice@example.com", identifier_type: "email" }],
    });

    expect(res.total).toBe(1);
    expect(res.matched_count).toBe(0);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/screening/batch`,
    );
  });

  it("submits consortium feedback", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        outcome: "fraud_confirmed",
        status: "recorded",
        identifier_masked: "bc1q***xyz",
        counts: true,
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.reportFeedback({
      outcome: "fraud_confirmed",
      identifier: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
      typology: "crypto_scam",
    });

    expect(res.status).toBe("recorded");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/screening/feedback`,
    );
  });

  it("surfaces structured AfipApiError on HTTP 401/429", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockImplementation(() =>
        Promise.resolve(
          mockJsonResponse({ detail: "Invalid or revoked API key" }, 401),
        ),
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
      detail: "Invalid or revoked API key",
    });
  });

  it("queries the Threat Intelligence Explorer with X-API-Key", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        access_tier: "authenticated",
        entity: { label: "bnp-paribas", confirmed_count: 142 },
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.exploreThreatIntelligence("bnp-paribas");
    expect(res.access_tier).toBe("authenticated");
    const [calledUrl, init] = fetchMock.mock.calls[0]!;
    expect(calledUrl).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/self-serve/explorer?q=bnp-paribas`,
    );
    expect(init?.method).toBe("GET");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe(
      "afip_live_test_key",
    );
  });

  it("inspects a RIB or supplier invoice without server storage", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        verdict: "high_anomaly_risk",
        zero_storage_guarantee: true,
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.inspectRibOrInvoice({
      text_content: "IBAN FR76 1659 8000 0100 0012 3456 726 - Banque BNP Paribas",
      stated_supplier_or_bank: "BNP Paribas",
    });

    expect(res.verdict).toBe("high_anomaly_risk");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/acquisition/inspect-document`,
    );
  });

  it("submits a B2B Give-to-Get mutualized signal", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse({
        accepted: true,
        credits_awarded: 120,
        entity_role: "POTENTIAL_VICTIM_OR_MULE",
      }),
    );

    const client = new AfipClient({
      apiKey: "afip_live_test_key",
      fetchImpl: fetchMock,
    });

    const res = await client.mutualizeSignal({
      indicator_type: "domain",
      value: "espace-securite-virement.example",
      scam_type: "bec_fake_rib",
      evidence_summary: "Observed in BEC supplier invoice redirection attempt",
      gdpr_lawful_basis_ack: true,
    });

    expect(res.accepted).toBe(true);
    expect(res.credits_awarded).toBe(120);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `${DEFAULT_AFIP_API_URL}/api/v1/acquisition/mutualize`,
    );
  });
});

describe("Distribution manifests", () => {
  it("has a valid MCP Registry server.json", () => {
    const raw = readFileSync(
      resolve(process.cwd(), "server.json"),
      "utf-8",
    );
    const parsed = JSON.parse(raw) as {
      name: string;
      version: string;
      packages: Array<{
        registryType: string;
        identifier: string;
        environmentVariables: Array<{ name: string; isRequired?: boolean }>;
      }>;
    };

    expect(parsed.name).toBe("io.github.hamzaqai/intelliacore-afip");
    expect(parsed.version).toBe("1.1.0");
    expect(parsed.packages[0]?.registryType).toBe("npm");
    expect(parsed.packages[0]?.identifier).toBe("@intelliacore/mcp-afip");
    expect(
      parsed.packages[0]?.environmentVariables.some(
        (v) => v.name === "AFIP_API_KEY" && v.isRequired === true,
      ),
    ).toBe(true);
  });

  it("has a Smithery manifest referencing afipApiKey", () => {
    const yaml = readFileSync(
      resolve(process.cwd(), "smithery.yaml"),
      "utf-8",
    );
    expect(yaml).toContain("afipApiKey");
    expect(yaml).toContain("AFIP_API_KEY");
  });
});
