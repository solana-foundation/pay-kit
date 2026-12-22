// ts-x402 upto client adapter: @solana/pay-kit's `createPayKitClient`.
//
// Env in (X402_HARNESS_*, same as the other upto clients), JSON out: prints
// exactly one `result` JSON line to stdout (errors are encoded in that
// result JSON).
//
// Unlike the `exact` fixture's wire path, this drives the real client: the
// TS SDK registers `UptoSvmScheme` on the x402 client, so `client.fetch`
// parses the `upto` 402 challenge, opens the payment channel and retries
// with the PAYMENT-SIGNATURE itself. Permissions are scoped the way the
// exact client scopes them: this network, this asset — the policy a
// pay-kit integrator would set for the harness mint.
//
// * `X402_HARNESS_ACTUAL_AMOUNT` is forwarded as the
//   `X402-HARNESS-ACTUAL-AMOUNT` header on the paid request, for servers
//   that meter from the paid request; harmless where the server reads
//   the amount from its own env.

import { createKeyPairSignerFromBytes } from "@solana/kit";
import {
  AssetPermission,
  ClientPermissions,
  createPayKitClient,
  type SolanaNetwork,
} from "@solana/pay-kit/client";
import { readX402ClientEnvironment } from "./exact-shared";

async function readResponseBody(response: Response): Promise<unknown> {
  const raw = await response.text();
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function emit(result: Record<string, unknown>): void {
  console.log(
    JSON.stringify({
      type: "result",
      implementation: "typescript",
      role: "client",
      ...result,
    }),
  );
}

async function main(): Promise<void> {
  const env = readX402ClientEnvironment();
  const actualAmount = process.env.X402_HARNESS_ACTUAL_AMOUNT ?? "0";

  const signer = await createKeyPairSignerFromBytes(env.clientSecretKey);
  const network = env.network === "mainnet-beta" ? "mainnet" : (env.network as SolanaNetwork);
  // The policy a pay-kit integrator would set: this network, this asset.
  const permissions = ClientPermissions.builder()
    .onlyNetwork(network)
    .allowAsset(AssetPermission.allow(network, env.mint))
    .build();
  // x402 only: the matrix servers offer `upto`, and forcing the rail avoids
  // the MPP-preferred path in createPayKitClient when both headers exist.
  const client = await createPayKitClient({
    accept: ["x402"],
    network,
    permissions,
    rpcUrl: env.rpcUrl,
    signer,
  });

  const paidResponse = await client.fetch(
    env.targetUrl,
    {
      headers: {
        // Forwarded so harness servers that meter from the paid request see
        // the scenario's actualAmount. Harmless if the server reads
        // actualAmount only from its own env.
        "X402-HARNESS-ACTUAL-AMOUNT": actualAmount,
      },
    },
    "x402",
  );

  emit({
    ok: paidResponse.ok,
    status: paidResponse.status,
    responseHeaders: Object.fromEntries(paidResponse.headers.entries()),
    responseBody: await readResponseBody(paidResponse),
    settlement: paidResponse.headers.get(env.settlementHeader),
  });
}

void main().catch((error) => {
  emit({
    ok: false,
    status: 0,
    responseHeaders: {},
    responseBody: null,
    settlement: null,
    error: error instanceof Error ? error.message : String(error),
  });
});
