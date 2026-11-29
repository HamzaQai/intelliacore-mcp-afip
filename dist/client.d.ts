export type IdentifierType = "auto" | "bank_account" | "phone" | "crypto_wallet" | "domain" | "url" | "email" | "bic";
export interface ScreeningContext {
    amount?: number;
    currency?: string;
    reference?: string;
    [key: string]: unknown;
}
export interface ScreeningCheckRequest {
    identifier: string;
    identifier_type?: IdentifierType;
    context?: ScreeningContext;
}
export interface ScreeningReason {
    code: string;
    label: string;
    weight?: number;
}
export interface ScreeningResult {
    request_id: string;
    match: boolean;
    identifier: {
        type?: string;
        masked?: string;
        valid?: boolean;
        country?: string | null;
    };
    risk?: {
        level: "low" | "medium" | "high" | "critical";
        score: number;
        confidence?: number;
    } | null;
    reasons: ScreeningReason[];
    recommendation?: string | null;
    disclaimer?: string | null;
}
export interface ScreeningBatchRequest {
    items: ScreeningCheckRequest[];
}
export interface ScreeningBatchResponse {
    results: ScreeningResult[];
    matched_count: number;
    total: number;
}
export type FeedbackOutcome = "fraud_confirmed" | "false_positive" | "withdrawn";
export interface ScreeningFeedbackRequest {
    outcome: FeedbackOutcome;
    identifier?: string;
    screening_id?: string;
    occurred_on?: string;
    typology?: string;
}
export interface ScreeningFeedbackResponse {
    outcome: string;
    status: string;
    identifier_masked?: string;
    counts?: boolean;
}
export interface DocumentInspectRequest {
    text_content?: string;
    pdf_base64?: string;
    filename?: string;
    stated_supplier_or_bank?: string;
}
export interface EmailEmlInspectRequest {
    raw_eml: string;
}
export interface SmsWhatsappInspectRequest {
    message: string;
    lang?: "fr" | "en";
}
export interface StorefrontAuditRequest {
    url_or_domain: string;
    stated_company_or_siret?: string;
}
export interface CompanyKybCheckRequest {
    query: string;
    regulator?: string;
}
export interface BrandImpersonationScanRequest {
    brand: string;
    official_domains?: string[];
    limit?: number;
}
export interface CryptoWalletIntelRequest {
    address: string;
    max_hops?: number;
}
export interface CopilotTakedownBriefRequest {
    target: string;
    include_live_probe?: boolean;
}
export interface MutualizeSignalRequest {
    contributor_sector?: string;
    indicator_type: string;
    value: string;
    scam_type?: string;
    corroboration_type?: string;
    evidence_summary: string;
    gdpr_lawful_basis_ack: boolean;
}
export interface AfipClientConfig {
    apiKey?: string;
    apiUrl?: string;
    xPayment?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
}
export declare const COMMERCIAL_KEY_GUIDANCE = "Get an instant free Sandbox key (500 checks/mo) or commercial API plan at https://intelliacore.fr/offre/ \u2014 or pay per call autonomously via x402 USDC on Base (X-PAYMENT header).";
export declare class AfipApiError extends Error {
    readonly status: number;
    readonly detail: string;
    constructor(status: number, detail: string);
}
export declare const DEFAULT_AFIP_API_URL = "https://api.intelliacore.fr";
export declare class AfipClient {
    private readonly apiKey;
    private readonly xPayment;
    private readonly baseUrl;
    private readonly timeoutMs;
    private readonly fetchImpl;
    constructor(config?: AfipClientConfig);
    get hasCommercialCredentials(): boolean;
    private ensureCommercialAuth;
    private buildHeaders;
    private handleResponse;
    private getJson;
    private postJson;
    screenIdentifier(request: ScreeningCheckRequest): Promise<ScreeningResult>;
    screenBatch(request: ScreeningBatchRequest): Promise<ScreeningBatchResponse>;
    inspectRibOrInvoice(request: DocumentInspectRequest): Promise<Record<string, unknown>>;
    inspectEmailEml(request: EmailEmlInspectRequest): Promise<Record<string, unknown>>;
    inspectSmsWhatsapp(request: SmsWhatsappInspectRequest): Promise<Record<string, unknown>>;
    auditStorefront(request: StorefrontAuditRequest): Promise<Record<string, unknown>>;
    checkCompanyKyb(request: CompanyKybCheckRequest): Promise<Record<string, unknown>>;
    scanBrandImpersonation(request: BrandImpersonationScanRequest): Promise<Record<string, unknown>>;
    inspectCryptoWallet(request: CryptoWalletIntelRequest): Promise<Record<string, unknown>>;
    exploreThreatIntelligence(query: string): Promise<Record<string, unknown>>;
    generateCopilotTakedownBrief(request: CopilotTakedownBriefRequest): Promise<Record<string, unknown>>;
    mutualizeSignal(request: MutualizeSignalRequest): Promise<Record<string, unknown>>;
    reportFeedback(request: ScreeningFeedbackRequest): Promise<ScreeningFeedbackResponse>;
}
