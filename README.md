# @tools-garage/server

Zero-dependency Node.js backend SDK for **Tools Garage**:

- **Sign in with Tools Garage (OIDC & Entitlements):** Offline RS256 JWT verification via cached JWKS (with automatic `kid` rotation refresh), live entitlement checks, OAuth code/refresh exchanges, and token revocation
- **Managed License Keys:** Verify `TG-XXXX` license keys and activate device slots
- **Seller Key Pool (CI/CD):** Upload pre-generated key batches, inspect stock counts, and export 48-hour refunded keys CSV using a Seller API Key (`tg_sk_...`)
- **Dynamic Fulfillment Webhooks:** Timing-safe HMAC-SHA256 `X-ToolsGarage-Signature` verification with replay protection and discriminated-union TypeScript types for `purchase.provision_key`, `purchase.completed`, `purchase.refunded`, and `webhook.test`

> **Optional by design:** Every feature also works over plain HTTP from any language (Python, Go, Rust, PHP, .NET, etc.). Full integration docs: https://toolsgarage.com/docs.
>
> **Want AI-assisted setup & local webhook testing?** Connect our optional, local, read-only MCP server (`npx -y @tools-garage/mcp`) in Cursor, Claude Code, VS Code, Windsurf, or Antigravity — it generates tailored server/webhook code for your review and can dry-run signed HMAC webhooks against `localhost`. See https://toolsgarage.com/docs#setup-mode.

## Installation

```bash
npm install @tools-garage/server
```

Requires **Node.js 18.17+** (uses built-in `node:crypto` and `fetch`, zero runtime dependencies).

## Quickstart

```ts
import { createToolsGarageServer } from "@tools-garage/server";

export const tgServer = createToolsGarageServer({
  clientId: "your-app-slug",
  webhookSecret: process.env.TG_WEBHOOK_SECRET,
  sellerApiKey: process.env.TG_SELLER_API_KEY, // optional, for Key Pool API
  // issuer defaults to "https://toolsgarage.com"
});
```

### 1. Offline RS256 JWT Verification (JWKS) & Live Entitlements

```ts
// Fast offline cryptographic verification (auto-caches JWKS & handles key rotation)
const claims = await tgServer.verifyToken(req.headers.authorization!, {
  expectedTokenUse: "access",
});
console.log(claims.sub, claims.tg_entitlement?.licensed);

// Real-time check (reflects instant 48-hour refunds)
const entitlement = await tgServer.checkEntitlement(req.headers.authorization!);
if (!entitlement.active) {
  throw new Error("No active license");
}
```

### 2. Dynamic Fulfillment & Refund Webhooks

```ts
import type { FulfillmentKeyResponse } from "@tools-garage/server";

export async function POST(req: Request) {
  const rawBody = await req.text();
  const sig = req.headers.get("x-toolsgarage-signature") ?? undefined;

  // Verifies HMAC-SHA256 with timingSafeEqual + 5-minute replay guard
  const event = tgServer.verifyWebhook(rawBody, sig);

  if (event.type === "purchase.provision_key") {
    if (event.dryRun) {
      const dryRunRes: FulfillmentKeyResponse = {
        licenseKey: "MYAPP-DRYRUN-0001-OK",
      };
      return Response.json(dryRunRes);
    }

    const key = await myLicenseService.issueIdempotent(
      event.idempotencyKey,
      event.buyer.username
    );
    const res: FulfillmentKeyResponse = {
      licenseKey: key,
      redemptionUrl: `https://myapp.com/activate?key=${encodeURIComponent(key)}`,
      instructions: "Open Settings -> License and paste your key.",
    };
    return Response.json(res);
  }

  if (event.type === "purchase.refunded" && typeof event.data.licenseKey === "string") {
    await myLicenseService.revoke(event.data.licenseKey);
  }

  return Response.json({ ok: true });
}
```

> Using separate secrets for OAuth webhooks and Dynamic Fulfillment webhooks? Pass an override: `tgServer.verifyWebhook(rawBody, sig, { secret: process.env.TG_FULFILLMENT_SECRET })`.

### 3. Verify Managed License Keys

```ts
const check = await tgServer.verifyLicenseKey({
  licenseKey: "TG-ABCD-1234-EFGH-5678",
  deviceId: "device-uuid-1",
});

if (!check.valid) {
  console.log("Rejected:", check.reason);
}
```

### 4. Seller Key Pool CI/CD Automation

```ts
// Upload up to 5,000 pre-generated keys
const upload = await tgServer.uploadKeyPool({
  batchLabel: "release-v2.0",
  keys: ["MYAPP-PRO-0001", "MYAPP-PRO-0002", "MYAPP-PRO-0003"],
});
console.log("Imported:", upload.importedCount, "Available:", upload.summary.availableCount);

// Inspect current stock
const pool = await tgServer.listKeyPool({ status: "available" });

// Pull 48-hour refunded keys CSV to revoke in your own system
const refundedCsv = await tgServer.exportRefundedKeysCsv();
```

## License

MIT © Tools Garage
