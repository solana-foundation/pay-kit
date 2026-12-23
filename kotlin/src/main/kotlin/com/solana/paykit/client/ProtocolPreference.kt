package com.solana.paykit.client

/**
 * Which protocol a [PayKitClient] configured with both [PayKitClient.Builder.charge]
 * and [PayKitClient.Builder.x402] pays with when a 402 offers both.
 *
 * The other protocol answers only when the preferred one finds no offer it
 * supports in the 402. A credential that could not be built or signed is an
 * error, not a reason to switch, and once a credential was sent nothing is
 * paid over the other protocol (RULINGS PAY1).
 */
enum class ProtocolPreference {
    /** Pay over x402 `exact`; MPP charge answers only a 402 with no usable x402 offer. The default. */
    X402_FIRST,

    /** Pay over MPP charge; x402 answers only a 402 with no Solana charge challenge. */
    MPP_FIRST,
}
