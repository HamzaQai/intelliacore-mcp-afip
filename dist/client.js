export class AfipApiError extends Error {
    status;
    detail;
    constructor(status, detail) {
        super(`AFIP API error (${status}): ${detail}`);
        this.name = "AfipApiError";
        this.status = status;
        this.detail = detail;
    }
}
export const DEFAULT_AFIP_API_URL = "https://api.intelliacore.fr";
const DEFAULT_TIMEOUT_MS = 15_000;
const USER_AGENT = "@intelliacore/mcp-afip/1.0.0";
export class AfipClient {
    apiKey;
    baseUrl;
    timeoutMs;
    fetchImpl;
    constructor(config) {
        const trimmedKey = config.apiKey.trim();
        if (!trimmedKey) {
            throw new Error("AFIP_API_KEY is required. Set the AFIP_API_KEY environment variable with your Intelliacore API key.");
        }
        this.apiKey = trimmedKey;
        const rawUrl = (config.apiUrl ?? DEFAULT_AFIP_API_URL).trim();
        this.baseUrl = (rawUrl || DEFAULT_AFIP_API_URL).replace(/\/+$/, "");
        this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
        this.fetchImpl = config.fetchImpl ?? fetch;
    }
    async postJson(path, body) {
        const url = `${this.baseUrl}${path}`;
        const response = await this.fetchImpl(url, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
                "X-API-Key": this.apiKey,
                "User-Agent": USER_AGENT,
            },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (!response.ok) {
            let detail = response.statusText || "Request failed";
            try {
                const errorBody = (await response.json());
                if (typeof errorBody.detail === "string") {
                    detail = errorBody.detail;
                }
                else if (typeof errorBody.message === "string") {
                    detail = errorBody.message;
                }
                else if (errorBody.detail !== undefined) {
                    detail = JSON.stringify(errorBody.detail);
                }
            }
            catch {
                // Ignore non-JSON error bodies and keep statusText
            }
            throw new AfipApiError(response.status, detail);
        }
        return (await response.json());
    }
    async screenIdentifier(request) {
        return this.postJson("/api/v1/screening/check", request);
    }
    async screenBatch(request) {
        return this.postJson("/api/v1/screening/batch", request);
    }
    async reportFeedback(request) {
        return this.postJson("/api/v1/screening/feedback", request);
    }
}
