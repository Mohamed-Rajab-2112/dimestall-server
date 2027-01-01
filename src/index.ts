import crypto from "node:crypto";

export interface PublicRsaJwk {
  kty: "RSA";
  use?: string;
  alg?: string;
  kid?: string;
  n: string;
  e: string;
}

export type ServerOwnershipSource = "purchase" | "free_claim" | "creator";
export type ServerPricingType = "free" | "paid";

export interface VerifiedDimeStallClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  token_use: "access" | "id";
  client_id: string;
  scope?: string;
  nonce?: string;
  preferred_username?: string;
  name?: string;
  picture?: string | null;
  email?: string;
  email_verified?: boolean;
  ds_entitlement?: {
    licensed: boolean;
    tool_slug: string;
    license_type: "personal" | "commercial" | "source_included" | null;
    ownership_source: ServerOwnershipSource | null;
    purchased_at: string | null;
    pricing_type?: ServerPricingType;
    price_cents?: number;
    currency?: string;
    purchase_url?: string | null;
  };
}

export interface ServerEntitlementCheck {
  active: boolean;
  toolId: string;
  toolSlug: string;
  toolTitle: string;
  licenseType: "personal" | "commercial" | "source_included" | null;
  ownershipSource: ServerOwnershipSource | null;
  purchasedAt: string | null;
  checkedAt: string;
  entitlementToken: string | null;
  pricingType?: ServerPricingType;
  priceCents?: number;
  currency?: string;
  purchaseUrl?: string | null;
}

export interface DimeStallProvisionKeyWebhookEvent {
  id: string;
  event: "purchase.provision_key";
  type: "purchase.provision_key";
  idempotencyKey: string;
  purchaseId: string;
  toolId: string;
  toolSlug: string;
  licenseType: "personal" | "commercial" | "source_included" | string;
  buyer: {
    id: string;
    username: string;
  };
  grossCents: number;
  dryRun: boolean;
  createdAt: string;
}

export interface DimeStallLifecycleWebhookEvent<
  TData extends Record<string, unknown> = Record<string, unknown>,
> {
  id: string;
  type: "purchase.completed" | "purchase.refunded" | "webhook.test";
  createdAt: string;
  data: TData;
}

export type DimeStallWebhookEvent<
  TData extends Record<string, unknown> = Record<string, unknown>,
> = DimeStallProvisionKeyWebhookEvent | DimeStallLifecycleWebhookEvent<TData>;

/** Response payload expected by DimeStall for `purchase.provision_key` webhooks. */
export interface FulfillmentKeyResponse {
  /** Required license key (4-256 characters, no whitespace/control characters). */
  licenseKey: string;
  /** Optional per-purchase activation URL override. */
  redemptionUrl?: string;
  /** Optional per-purchase buyer instructions override. */
  instructions?: string;
}

export type LicenseVerifyReason =
  | "VALID"
  | "INVALID_KEY"
  | "TOOL_MISMATCH"
  | "REVOKED"
  | "MAX_ACTIVATIONS_REACHED"
  | "TOOL_NOT_FOUND"
  | "INVALID_PAYLOAD";

export interface LicenseVerifyResult {
  valid: boolean;
  reason: LicenseVerifyReason;
  activatedDevices: number;
  maxDevices: number;
}

export type KeyPoolItemStatus =
  | "available"
  | "assigned"
  | "refunded"
  | "revoked";

export interface KeyPoolSummary {
  toolId: string;
  toolSlug: string;
  availableCount: number;
  assignedCount: number;
  refundedCount: number;
  revokedCount: number;
  lowStockThreshold: number;
}

export interface KeyPoolItem {
  id: string;
  toolId: string;
  keyMasked: string;
  batchLabel: string | null;
  status: KeyPoolItemStatus;
  assignedPurchaseId: string | null;
  assignedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface UploadKeyPoolResult {
  importedCount: number;
  duplicatesSkipped: number;
  skippedHeader: boolean;
  invalidLines: Array<{ line: number; reason: string }>;
  truncatedCount: number;
  summary: KeyPoolSummary;
}

export interface DimeStallServerConfig {
  /** Your app's DimeStall client ID (slug). */
  clientId: string;
  /** Optional confidential client secret (for server-side code/refresh exchanges). */
  clientSecret?: string;
  /** Optional webhook signing secret (whsec_...) for verifyWebhook(). */
  webhookSecret?: string;
  /** Optional Studio API key (ds_sk_...) for Creator Key Pool CI/CD operations. */
  creatorApiKey?: string;
  /** DimeStall issuer origin (default: "https://dimestall.com"). */
  issuer?: string;
  /** JWKS cache TTL in milliseconds (default: 10 minutes). */
  jwksCacheTtlMs?: number;
  /** Optional custom fetch implementation. */
  fetch?: typeof fetch;
}

export class DimeStallServerError extends Error {
  constructor(
    public readonly code: string,
    message?: string
  ) {
    super(message || code);
    this.name = "DimeStallServerError";
  }
}

export class DimeStallServerClient {
  readonly clientId: string;
  readonly issuer: string;
  private readonly clientSecret?: string;
  private readonly webhookSecret?: string;
  private readonly creatorApiKey?: string;
  private readonly jwksCacheTtlMs: number;
  private readonly fetchImpl: typeof fetch;

  private jwksCache: {
    keys: Map<string, crypto.KeyObject>;
    allKeys: crypto.KeyObject[];
    fetchedAt: number;
  } | null = null;
  private jwksInFlight: Promise<void> | null = null;

  constructor(config: DimeStallServerConfig) {
    this.clientId = config.clientId.trim().toLowerCase();
    this.issuer = (config.issuer || "https://dimestall.com").replace(
      /\/+$/,
      ""
    );
    this.clientSecret = config.clientSecret?.trim();
    this.webhookSecret = config.webhookSecret?.trim();
    this.creatorApiKey = config.creatorApiKey?.trim();
    this.jwksCacheTtlMs = config.jwksCacheTtlMs ?? 10 * 60 * 1000;
    this.fetchImpl = config.fetch ?? ((...args) => globalThis.fetch(...args));
  }

  async refreshJwks(): Promise<void> {
    if (this.jwksInFlight) return this.jwksInFlight;

    const run = async () => {
      const res = await this.fetchImpl(`${this.issuer}/.well-known/jwks.json`, {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        throw new DimeStallServerError(
          "JWKS_FETCH_FAILED",
          `Failed to fetch JWKS (${res.status}).`
        );
      }
      const data = (await res.json()) as { keys?: PublicRsaJwk[] };
      const keys = new Map<string, crypto.KeyObject>();
      const allKeys: crypto.KeyObject[] = [];

      for (const jwk of data.keys ?? []) {
        if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) continue;
        const keyObj = crypto.createPublicKey({
          key: jwk as unknown as crypto.JsonWebKey,
          format: "jwk",
        });
        allKeys.push(keyObj);
        if (jwk.kid) {
          keys.set(jwk.kid, keyObj);
        }
      }

      if (allKeys.length === 0) {
        throw new DimeStallServerError(
          "JWKS_EMPTY",
          "No valid RSA public keys found in JWKS."
        );
      }

      this.jwksCache = { keys, allKeys, fetchedAt: Date.now() };
    };

    this.jwksInFlight = run().finally(() => {
      this.jwksInFlight = null;
    });
    return this.jwksInFlight;
  }

  private async resolveCandidateKeys(kid?: string): Promise<crypto.KeyObject[]> {
    const expired =
      !this.jwksCache ||
      Date.now() - this.jwksCache.fetchedAt > this.jwksCacheTtlMs;

    if (expired) {
      await this.refreshJwks();
    }

    if (kid && this.jwksCache && !this.jwksCache.keys.has(kid)) {
      // Unknown kid -> force single JWKS refresh for zero-downtime key rotation
      await this.refreshJwks();
    }

    if (!this.jwksCache) return [];
    if (kid && this.jwksCache.keys.has(kid)) {
      return [this.jwksCache.keys.get(kid)!];
    }
    return this.jwksCache.allKeys;
  }

  /**
   * Cryptographically verifies an RS256 DimeStall Access Token or ID Token
   * locally using cached JWKS public keys.
   */
  async verifyToken(
    jwt: string,
    options?: {
      expectedTokenUse?: "access" | "id";
      expectedNonce?: string;
      clockToleranceSec?: number;
    }
  ): Promise<VerifiedDimeStallClaims> {
    const clean = jwt.startsWith("Bearer ") ? jwt.slice(7).trim() : jwt.trim();
    const parts = clean.split(".");
    if (parts.length !== 3) {
      throw new DimeStallServerError("INVALID_JWT_FORMAT");
    }

    const [encodedHeader, encodedPayload, encodedSig] = parts;
    let header: { alg?: string; kid?: string };
    let payload: VerifiedDimeStallClaims;
    try {
      header = JSON.parse(
        Buffer.from(encodedHeader, "base64url").toString("utf-8")
      ) as { alg?: string; kid?: string };
      payload = JSON.parse(
        Buffer.from(encodedPayload, "base64url").toString("utf-8")
      ) as VerifiedDimeStallClaims;
    } catch {
      throw new DimeStallServerError("INVALID_JWT_ENCODING");
    }

    if (header.alg !== "RS256") {
      throw new DimeStallServerError("UNSUPPORTED_JWT_ALG");
    }

    const candidates = await this.resolveCandidateKeys(header.kid);
    const signingInput = Buffer.from(
      `${encodedHeader}.${encodedPayload}`,
      "utf-8"
    );
    const sigBuf = Buffer.from(encodedSig, "base64url");

    const validSig = candidates.some((pubKey) => {
      try {
        return crypto.verify("RSA-SHA256", signingInput, pubKey, sigBuf);
      } catch {
        return false;
      }
    });

    if (!validSig) {
      throw new DimeStallServerError("INVALID_JWT_SIGNATURE");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const tolerance = options?.clockToleranceSec ?? 30;
    if (typeof payload.exp !== "number" || payload.exp + tolerance < nowSec) {
      throw new DimeStallServerError("TOKEN_EXPIRED");
    }
    if (typeof payload.iat === "number" && payload.iat - tolerance > nowSec) {
      throw new DimeStallServerError("TOKEN_NOT_YET_VALID");
    }
    if (payload.iss !== this.issuer) {
      throw new DimeStallServerError(
        "INVALID_ISSUER",
        `Expected issuer ${this.issuer}, got ${payload.iss}.`
      );
    }
    if (payload.aud !== this.clientId) {
      throw new DimeStallServerError(
        "INVALID_AUDIENCE",
        `Expected audience ${this.clientId}, got ${payload.aud}.`
      );
    }
    if (
      options?.expectedTokenUse &&
      payload.token_use !== options.expectedTokenUse
    ) {
      throw new DimeStallServerError("INVALID_TOKEN_USE");
    }
    if (options?.expectedNonce && payload.nonce !== options.expectedNonce) {
      throw new DimeStallServerError("INVALID_NONCE");
    }

    return payload;
  }

  async exchangeCode(params: {
    code: string;
    redirectUri: string;
    codeVerifier?: string;
  }) {
    const res = await this.fetchImpl(`${this.issuer}/api/v1/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code: params.code,
        client_id: this.clientId,
        redirect_uri: params.redirectUri,
        ...(params.codeVerifier ? { code_verifier: params.codeVerifier } : {}),
        ...(this.clientSecret ? { client_secret: this.clientSecret } : {}),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new DimeStallServerError(
        String(data.error || "TOKEN_EXCHANGE_FAILED")
      );
    }
    return data;
  }

  async refreshTokens(refreshToken: string) {
    const res = await this.fetchImpl(`${this.issuer}/api/v1/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: this.clientId,
        ...(this.clientSecret ? { client_secret: this.clientSecret } : {}),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new DimeStallServerError(
        String(data.error || "TOKEN_REFRESH_FAILED")
      );
    }
    return data;
  }

  async checkEntitlement(accessToken: string): Promise<ServerEntitlementCheck> {
    const clean = accessToken.startsWith("Bearer ")
      ? accessToken.slice(7).trim()
      : accessToken.trim();
    const res = await this.fetchImpl(`${this.issuer}/api/v1/entitlements/check`, {
      headers: { Authorization: `Bearer ${clean}` },
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new DimeStallServerError(
        String(data.error || "ENTITLEMENT_CHECK_FAILED")
      );
    }
    return data as unknown as ServerEntitlementCheck;
  }

  async revokeToken(token: string): Promise<void> {
    await this.fetchImpl(`${this.issuer}/api/v1/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, client_id: this.clientId }),
    });
  }

  /**
   * Verifies a DimeStall Managed License Key (`ds_managed`) and activates a
   * device slot if within the app's configured device limit.
   */
  async verifyLicenseKey(params: {
    licenseKey: string;
    deviceId: string;
    toolSlug?: string;
  }): Promise<LicenseVerifyResult> {
    const res = await this.fetchImpl(`${this.issuer}/api/v1/licenses/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        toolSlug: (params.toolSlug || this.clientId).trim().toLowerCase(),
        licenseKey: params.licenseKey.trim(),
        deviceId: params.deviceId.trim(),
      }),
    });

    const data = (await res
      .json()
      .catch(() => ({}))) as Partial<LicenseVerifyResult>;
    if (typeof data.valid !== "boolean") {
      throw new DimeStallServerError(
        "LICENSE_VERIFY_FAILED",
        `License verification failed (${res.status}).`
      );
    }

    return {
      valid: data.valid,
      reason: (typeof data.reason === "string"
        ? data.reason
        : data.valid
          ? "VALID"
          : "INVALID_KEY") as LicenseVerifyReason,
      activatedDevices:
        typeof data.activatedDevices === "number" ? data.activatedDevices : 0,
      maxDevices: typeof data.maxDevices === "number" ? data.maxDevices : 0,
    };
  }

  private requireCreatorApiKey(override?: string): string {
    const key = override?.trim() || this.creatorApiKey;
    if (!key) {
      throw new DimeStallServerError(
        "CREATOR_API_KEY_NOT_CONFIGURED",
        "Pass creatorApiKey (ds_sk_...) to createDimeStallServer() or the method options."
      );
    }
    return key;
  }

  /**
   * Uploads up to 5,000 pre-generated license keys into your encrypted Creator Key Pool.
   * Requires a Studio API key (`ds_sk_...`) with `keys:write` scope.
   */
  async uploadKeyPool(params: {
    keys: string[] | string;
    batchLabel?: string;
    toolSlug?: string;
    creatorApiKey?: string;
  }): Promise<UploadKeyPoolResult> {
    const apiKey = this.requireCreatorApiKey(params.creatorApiKey);
    const slug = (params.toolSlug || this.clientId).trim().toLowerCase();
    const keysText = Array.isArray(params.keys)
      ? params.keys.join("\n")
      : params.keys;

    const res = await this.fetchImpl(
      `${this.issuer}/api/creator/tools/${encodeURIComponent(slug)}/keys/pool/upload`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          keysText,
          ...(params.batchLabel ? { batchLabel: params.batchLabel } : {}),
        }),
      }
    );

    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new DimeStallServerError(
        String(data.error || "KEY_POOL_UPLOAD_FAILED"),
        `Key pool upload failed (${res.status}).`
      );
    }
    return data as unknown as UploadKeyPoolResult;
  }

  /**
   * Lists stock summary and masked keys in your Creator Key Pool.
   * Requires a Studio API key (`ds_sk_...`) with `keys:read` scope.
   */
  async listKeyPool(params?: {
    status?: KeyPoolItemStatus | "all";
    toolSlug?: string;
    creatorApiKey?: string;
  }): Promise<{ summary: KeyPoolSummary; items: KeyPoolItem[] }> {
    const apiKey = this.requireCreatorApiKey(params?.creatorApiKey);
    const slug = (params?.toolSlug || this.clientId).trim().toLowerCase();
    const qs = params?.status
      ? `?status=${encodeURIComponent(params.status)}`
      : "";

    const res = await this.fetchImpl(
      `${this.issuer}/api/creator/tools/${encodeURIComponent(slug)}/keys/pool${qs}`,
      {
        headers: { Authorization: `Bearer ${apiKey}` },
      }
    );

    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new DimeStallServerError(
        String(data.error || "KEY_POOL_LIST_FAILED"),
        `Key pool list failed (${res.status}).`
      );
    }
    return data as unknown as { summary: KeyPoolSummary; items: KeyPoolItem[] };
  }

  /**
   * Downloads all 48-hour refunded keys from your Creator Key Pool as CSV text
   * so your system can revoke them. Requires `keys:read` scope.
   */
  async exportRefundedKeysCsv(params?: {
    toolSlug?: string;
    creatorApiKey?: string;
  }): Promise<string> {
    const apiKey = this.requireCreatorApiKey(params?.creatorApiKey);
    const slug = (params?.toolSlug || this.clientId).trim().toLowerCase();

    const res = await this.fetchImpl(
      `${this.issuer}/api/creator/tools/${encodeURIComponent(slug)}/keys/pool/refunded.csv`,
      {
        headers: { Authorization: `Bearer ${apiKey}` },
      }
    );

    const text = await res.text();
    if (!res.ok) {
      throw new DimeStallServerError(
        "REFUNDED_KEYS_EXPORT_FAILED",
        `Refunded keys CSV export failed (${res.status}).`
      );
    }
    return text;
  }

  /**
   * Verifies `X-DimeStall-Signature` (`t=<ts>,v1=<hex>`) HMAC-SHA256 webhook signature
   * with timing-safe comparison and replay-window enforcement.
   * Supports both standard lifecycle events (`purchase.completed`, `purchase.refunded`, `webhook.test`)
   * and Dynamic Fulfillment events (`purchase.provision_key`).
   */
  verifyWebhook<
    TData extends Record<string, unknown> = Record<string, unknown>,
  >(
    rawBody: string | Buffer,
    signatureHeader: string | undefined,
    toleranceOrOptions:
      | number
      | { toleranceSec?: number; secret?: string } = 300
  ): DimeStallWebhookEvent<TData> {
    const toleranceSec =
      typeof toleranceOrOptions === "number"
        ? toleranceOrOptions
        : toleranceOrOptions.toleranceSec ?? 300;
    const secret =
      (typeof toleranceOrOptions === "object"
        ? toleranceOrOptions.secret?.trim()
        : undefined) || this.webhookSecret;

    if (!secret) {
      throw new DimeStallServerError(
        "WEBHOOK_SECRET_NOT_CONFIGURED",
        "Pass webhookSecret to createDimeStallServer() or verifyWebhook(..., { secret })."
      );
    }
    if (!signatureHeader) {
      throw new DimeStallServerError("MISSING_WEBHOOK_SIGNATURE");
    }

    const parts = Object.fromEntries(
      signatureHeader
        .split(",")
        .map((item) => item.trim().split("="))
        .filter((pair): pair is [string, string] => pair.length === 2)
    );
    const ts = Number(parts.t);
    const providedSig = parts.v1;
    if (!Number.isFinite(ts) || !providedSig) {
      throw new DimeStallServerError("MALFORMED_WEBHOOK_SIGNATURE");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > toleranceSec) {
      throw new DimeStallServerError("WEBHOOK_TIMESTAMP_EXPIRED");
    }

    const bodyText =
      typeof rawBody === "string" ? rawBody : rawBody.toString("utf-8");
    const expected = crypto
      .createHmac("sha256", secret)
      .update(`${ts}.${bodyText}`, "utf-8")
      .digest("hex");

    const a = Buffer.from(providedSig, "utf-8");
    const b = Buffer.from(expected, "utf-8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new DimeStallServerError("INVALID_WEBHOOK_SIGNATURE");
    }

    try {
      return JSON.parse(bodyText) as DimeStallWebhookEvent<TData>;
    } catch {
      throw new DimeStallServerError("INVALID_WEBHOOK_JSON");
    }
  }
}

export function createDimeStallServer(
  config: DimeStallServerConfig
): DimeStallServerClient {
  return new DimeStallServerClient(config);
}

// Canonical single-word "Dimestall" server SDK aliases
export type VerifiedDimestallClaims = VerifiedDimeStallClaims;
export type DimestallProvisionKeyWebhookEvent = DimeStallProvisionKeyWebhookEvent;
export type DimestallLifecycleWebhookEvent<
  TData extends Record<string, unknown> = Record<string, unknown>,
> = DimeStallLifecycleWebhookEvent<TData>;
export type DimestallWebhookEvent<
  TData extends Record<string, unknown> = Record<string, unknown>,
> = DimeStallWebhookEvent<TData>;
export type DimestallServerConfig = DimeStallServerConfig;
export const DimestallServerError = DimeStallServerError;
export const DimestallServerClient = DimeStallServerClient;
export const createDimestallServer = createDimeStallServer;
