import { describe, expect, it, vi } from "vitest";
import { withSimulationDiagnostics } from "../src/onchain/simulation-diagnostics.js";
import chargeVectors from "../vectors/charge-tx-versions.json";

const rpcUrl = "http://127.0.0.1:8899";
const token = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const memo = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const budget = "ComputeBudget111111111111111111111111111111";

function rpcCall(wire: string, method = "simulateTransaction"): RequestInit {
  return {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: [wire, { encoding: "base64" }] }),
  };
}

describe("Surfnet simulation diagnostics", () => {
  it.each([
    ["charge-verify-v1-large-memos-accept", [token, memo, token, memo, token, memo]],
    ["charge-verify-v0-with-v1-advertised-accept", [budget, budget, token]],
    ["charge-verify-legacy-reject", [budget, budget, token]],
  ] as const)("reports ordered instructions and runtime logs for %s", async (id, programIds) => {
    const wire = chargeVectors.find((vector) => vector.id === id)!.input.transaction!;
    const invocation = `Program ${token} invoke [1]`;
    const body = {
      jsonrpc: "2.0",
      id: 1,
      result: {
        context: { slot: 42 },
        value: {
          err: "InvalidProgramForExecution",
          logs: [invocation, "Program log: memo contents", "Program data: AQI="],
        },
      },
    };
    const response = Response.json(body);
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(response);
    const report = vi.fn();
    const traced = withSimulationDiagnostics(rpcUrl, fetchImpl, report);

    const init = rpcCall(wire);
    const observed = await traced(rpcUrl, init);
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(rpcUrl, init);
    expect(report).toHaveBeenCalledExactlyOnceWith({ slot: 42, programIds, logs: [invocation] });
    expect(observed).toBe(response);
    expect(await observed.json()).toEqual(body);
  });

  it("reports unavailable fields for a failed simulation with undecodable wire", async () => {
    const body = { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "invalid transaction" } };
    const report = vi.fn();
    const traced = withSimulationDiagnostics(rpcUrl, async () => Response.json(body), report);
    const response = await traced(rpcUrl, rpcCall("AA=="));
    expect(report).toHaveBeenCalledExactlyOnceWith({ slot: null, programIds: null, logs: null });
    expect(await response.json()).toEqual(body);
  });

  it.each([
    [rpcUrl, "simulateTransaction", null],
    [rpcUrl, "sendTransaction", "InvalidProgramForExecution"],
    ["http://127.0.0.1:8900", "simulateTransaction", "InvalidProgramForExecution"],
  ] as const)("leaves %s %s (%s) unreported", async (url, method, err) => {
    const result = { value: { err, logs: [] } };
    const report = vi.fn();
    const traced = withSimulationDiagnostics(rpcUrl, async () => Response.json({ result }), report);
    const response = await traced(url, rpcCall("AA==", method));
    expect(report).not.toHaveBeenCalled();
    expect(await response.json()).toEqual({ result });
  });
});
