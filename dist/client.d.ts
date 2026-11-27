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
export interface AfipClientConfig {
    apiKey: string;
    apiUrl?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
}
export declare class AfipApiError extends Error {
    readonly status: number;
    readonly detail: string;
    constructor(status: number, detail: string);
}
export declare const DEFAULT_AFIP_API_URL = "https://api.intelliacore.fr";
export declare class AfipClient {
    private readonly apiKey;
    private readonly baseUrl;
    private readonly timeoutMs;
    private readonly fetchImpl;
    constructor(config: AfipClientConfig);
    private postJson;
    screenIdentifier(request: ScreeningCheckRequest): Promise<ScreeningResult>;
    screenBatch(request: ScreeningBatchRequest): Promise<ScreeningBatchResponse>;
    reportFeedback(request: ScreeningFeedbackRequest): Promise<ScreeningFeedbackResponse>;
}
