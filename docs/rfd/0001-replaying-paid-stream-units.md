# RFD 0001: Replaying the paid units of a metered stream

State: discussion · prototyped in the Rust kit and in `pay gate media`
Started: 2026-12-24

## Problem

x402 metered streaming ([x402#4759](https://github.com/x402-foundation/x402/pull/4759),
`streaming.md`) says "paid streams are not resumable". A listener whose
connection drops, who pauses past the refill timeout, or who quits with a full
player buffer has paid for units they cannot get back. For stored content
(songs, films, files) the server still has those units.

A receipt is not enough to ask for them again: it is a string, and whoever
copies it could use it. The client has to prove it holds the paying wallet.

## Sketch

Nothing here is specific to one chain or payment scheme.

**Offer.** An optional field on the open offer. Without it, nothing changes.

```json
{ "stream": { "chunk": 1, "unit": "second", "unitsPerChunk": 2,
              "replay": { "windowSeconds": 300 } } }
```

A `402` with such an offer also carries a `sign-in-with-x` challenge in
`extensions`.

**Receipt.** Each successful `payment-response` gains what can be replayed so
far. `expiresAt` (Unix seconds) is a minimum.

```json
{ "chunk": 3, "unitsCharged": 2, "settlementResponse": { "success": true },
  "replay": { "id": "ms_9f3c…", "units": 6, "expiresAt": 1798070400 } }
```

**Resume** (HTTP). No payment is sent.

```
GET /song
PAYMENT-STREAM: v1
PAYMENT-STREAM-RESUME: ms_9f3c…;from=0
SIGN-IN-WITH-X: <proof by the paying wallet>
```

| Status | Meaning |
| --- | --- |
| `200` | The stream resumes |
| `402` | No proof, or not the paying wallet (`replay_unauthorized`), with a new challenge |
| `409` | The stream still has a connection |
| `410` | Unknown stream, or its window has passed |
| `416` | `from` is past the paid units |

The first message of a resumed stream is `stream-resume`,
`{ chunk, from, replay }`. Units `from` up to `replay.units` follow, free. Then
the server offers chunk `chunk + 1` as an ordinary refill, under the stream's id
and pinned terms. `stream-end` counts `chunksPurchased` and `totalCharged` for
this connection only.

**Server rules.**

- Bind the replay to the payer, network and resource of the open.
- Accept each proof once, and check it, the window and the connection in one
  atomic step.
- One connection per stream.
- The window starts when the connection that last bought a chunk ends. A replay
  that buys nothing does not extend it.
- The same unit is always the same bytes. A server that cannot promise that does
  not offer replay.
- A client must never have an old `PaymentPayload` accepted again. That rule of
  `streaming.md` stays.

**Client rules.** Sign only a challenge for the host being asked, on the
stream's network, without a statement or resources: the server chooses the text.
Count spend limits from the resume, not from chunk 1.

## Open questions

- **How long is the window?** Seller policy, so the prototype only bounds it (a
  year). `pay gate media` defaults to five minutes. Listening data would show
  whether that covers real interruptions.
- **Is a position in units precise enough?** A client that loses its connection
  knows how many bytes it has, not how many units, unless frames carry their
  units. Today it restarts from 0. Trying seekable media would settle it.
- **Should a new connection take over an old one?** `409` is simple, but a
  half-open connection blocks a resume until the server notices. Measure over
  mobile networks.
- **MCP binding.** Not sketched. Needs an MCP metered stream first.
- **Several servers.** The record must be shared, like the refill claim state.
  The prototype keeps it in memory.

## Risks

- A seller stores one record per paid stream for the window. The prototype
  keeps 10,000; a stream past that still plays and its receipts grant nothing.
- Within the window a wallet can have its units again any number of times, one
  connection at a time, at the seller's bandwidth cost.
- A wallet shared between people shares its replays.

## What we learned

- 2026-12-24: A stale client watermark needs no new mechanism. The first refill
  after a resume is refused, the existing corrective re-offer carries the
  server's watermark, and the second attempt pays.
- 2026-12-24: Resuming under the original stream id keeps paying from the
  original channel, so the rest needs no new deposit and no chain access.
- 2026-12-24: A server must release the stream before it sends `stream-end`.
  Otherwise a client that resumes at once gets `409`.
