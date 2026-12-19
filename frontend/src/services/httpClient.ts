import axios, { AxiosError, type AxiosInstance } from "axios";
import type { ApiErrorEnvelope } from "@/types/api";

export class SentinelApiError extends Error {
  status: number;
  code: string;
  details?: Record<string, unknown>;
  requestId?: string;

  constructor(
    message: string,
    status: number,
    code = "API_ERROR",
    details?: Record<string, unknown>,
    requestId?: string,
  ) {
    super(message);
    this.name = "SentinelApiError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }
}

export function assertJsonObject(value: unknown, context: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new SentinelApiError(
      `Incompatible non-JSON response received for ${context}.`,
      502,
      "INCOMPATIBLE_BACKEND",
    );
  }
  return value as Record<string, unknown>;
}

export function createSentinelHttpClient(
  baseUrl: string,
  getAccessToken: () => string | null,
  timeoutMs = 15000,
): AxiosInstance {
  const instance = axios.create({
    baseURL: baseUrl.replace(/\/+$/, ""),
    timeout: timeoutMs,
    headers: {
      "Content-Type": "application/json",
    },
  });

  instance.interceptors.request.use((config) => {
    if (!config.baseURL || !config.baseURL.trim()) {
      return Promise.reject(
        new SentinelApiError(
          "VITE_API_BASE_URL is not configured for this build.",
          0,
          "CONFIG_ERROR",
        ),
      );
    }
    const token = getAccessToken();
    const isPublicHealth = config.url === "/health";
    if (token && !isPublicHealth) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  });

  instance.interceptors.response.use(
    (response) => {
      if (typeof response.data !== "object" || response.data === null) {
        return Promise.reject(
          new SentinelApiError(
            "Endpoint returned non-JSON content (not a SENTINEL AI backend).",
            502,
            "INCOMPATIBLE_BACKEND",
          ),
        );
      }
      return response;
    },
    (error: AxiosError<ApiErrorEnvelope>) => {
      if (error.response) {
        const envelope =
          typeof error.response.data === "object" && error.response.data !== null
            ? error.response.data
            : null;
        const headerRequestId =
          typeof error.response.headers?.["x-request-id"] === "string"
            ? error.response.headers["x-request-id"]
            : undefined;
        return Promise.reject(
          new SentinelApiError(
            envelope?.error?.message ?? `Request failed with status ${error.response.status}`,
            error.response.status,
            envelope?.error?.code ?? "HTTP_ERROR",
            envelope?.error?.details,
            envelope?.error?.request_id ?? headerRequestId,
          ),
        );
      }
      if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
        return Promise.reject(
          new SentinelApiError(`Backend request timed out after ${timeoutMs}ms.`, 504, "TIMEOUT"),
        );
      }
      return Promise.reject(
        new SentinelApiError(
          error.message || "Network error connecting to SENTINEL backend.",
          0,
          "NETWORK_ERROR",
        ),
      );
    },
  );

  return instance;
}
