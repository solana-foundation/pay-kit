import {
  getBase58Encoder,
  getBase64Encoder,
  getCompiledTransactionMessageDecoder,
  getTransactionDecoder,
} from "@solana/kit";

interface SimulationFailure {
  slot: number | null;
  programIds: readonly (string | null)[] | null;
  logs: readonly string[] | null;
}

function instructionPrograms(wire: unknown, encoding: string = "base58"): SimulationFailure["programIds"] {
  if (typeof wire !== "string" || (encoding !== "base58" && encoding !== "base64")) return null;
  try {
    const encoder = encoding === "base64" ? getBase64Encoder() : getBase58Encoder();
    const { messageBytes } = getTransactionDecoder().decode(encoder.encode(wire));
    const message = getCompiledTransactionMessageDecoder().decode(messageBytes);
    if (message.version === 1) {
      return message.instructionHeaders.map(ix => message.staticAccounts[ix.programAccountIndex] ?? null);
    }
    return message.instructions.map(ix => message.staticAccounts[ix.programAddressIndex] ?? null);
  } catch {
    return null;
  }
}

// Keep runtime invocation records. Program log/data lines can contain arbitrary payloads.
const runtimeLog = /^Program [1-9A-HJ-NP-Za-km-z]{32,44} (?:invoke \[\d+\]|success|consumed \d+ of \d+ compute units|failed: .+)$/;

/** Observe the kit's JSON-RPC POSTs to the local fork before the facilitator reduces a failure to HTTP 402. */
export function withSimulationDiagnostics(
  rpcUrl: string,
  fetchImpl: typeof fetch,
  report: (failure: SimulationFailure) => void,
): typeof fetch {
  const endpoint = new URL(rpcUrl).href;
  return async (input, init) => {
    const response = await fetchImpl(input, init);
    const url = input instanceof Request ? input.url : String(input);
    if ((url !== rpcUrl && url !== endpoint) || typeof init?.body !== "string") return response;
    try {
      const call = JSON.parse(init.body);
      if (call?.method !== "simulateTransaction") return response;
      const { result, error } = await response.clone().json();
      if (error == null && result?.value?.err == null) return response;
      const logs = result?.value?.logs ?? error?.data?.logs;
      report({
        slot: result?.context?.slot ?? error?.data?.context?.slot ?? null,
        programIds: instructionPrograms(call.params?.[0], call.params?.[1]?.encoding),
        logs: Array.isArray(logs) ? logs.filter(line => typeof line === "string" && runtimeLog.test(line)) : null,
      });
    } catch {
      // Leave non-JSON responses and the original RPC error to the caller.
    }
    return response;
  };
}
