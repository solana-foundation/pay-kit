package com.solana.paykit.client

import com.solana.paykit.paycore.MppException
import com.solana.paykit.paycore.SolanaSigner
import com.solana.paykit.protocols.mpp.client.BlockhashProvider
import com.solana.paykit.protocols.mpp.client.Charge
import com.solana.paykit.protocols.mpp.client.ChargePolicy
import com.solana.paykit.protocols.mpp.client.MintOwnerResolver
import com.solana.paykit.protocols.mpp.core.MppHeaders
import okhttp3.Response

/**
 * [PaymentInterceptor] for the MPP charge protocol.
 *
 * On a 402 it reads every advertised ``WWW-Authenticate`` challenge, selects
 * the Solana charge one, builds and signs the charge transaction, and replays
 * with ``Authorization: Payment ...``. Settlement is reported in the
 * ``Payment-Receipt`` response header.
 *
 * A 402 with no advertised challenge, or none targeting the Solana charge
 * scheme, throws [MppException.InvalidPaymentScheme] (the MPP charge contract:
 * a 402 here is a server protocol error, not an offer the client can decline),
 * unless [missingChallenge] is [MissingChallenge.DECLINE]: then the 402 is
 * handed on so an x402 interceptor outside this one may answer it.
 *
 * Because this is the auto-pay path — the user's wallet signs without a human
 * reviewing the challenge — the [ChargePolicy] is enforced here (audit #10,
 * #26): the always-on expired-challenge refusal in [Charge.buildCredentialHeader]
 * always applies, and [policy] binds the opt-in max-amount, expected-network,
 * and unknown-Token-2022 gates a caller configures.
 */
internal class ChargeInterceptor(
    private val signer: SolanaSigner,
    private val blockhashProvider: BlockhashProvider,
    private val computeUnitLimit: Int,
    private val computeUnitPrice: Long,
    private val mintOwnerResolver: MintOwnerResolver?,
    private val policy: ChargePolicy = ChargePolicy.NONE,
    private val missingChallenge: MissingChallenge = MissingChallenge.REJECT,
    buildFailure: BuildFailure = BuildFailure.PROPAGATE,
) : PaymentInterceptor(buildFailure) {

    /** What a 402 without a Solana charge challenge does. */
    enum class MissingChallenge {
        /** Throw [MppException.InvalidPaymentScheme]: MPP is the only protocol that may answer. */
        REJECT,

        /** Return no credential, so another protocol's interceptor may answer the 402. */
        DECLINE,
    }

    override fun buildCredential(response: Response, bodyText: String): PaymentCredentialHeader? {
        val advertised = response.headers(WWW_AUTHENTICATE_HEADER)
        val challenge = advertised.takeIf { it.isNotEmpty() }
            ?.let { MppHeaders.selectSolanaChargeChallenge(it) }
        if (challenge == null) {
            return when (missingChallenge) {
                MissingChallenge.REJECT -> throw MppException.InvalidPaymentScheme
                MissingChallenge.DECLINE -> null
            }
        }
        // Reuse the BlockhashProvider as the MintOwnerResolver when it
        // implements both (JsonRpcClient does), so the common single-RPC setup
        // resolves arbitrary-mint challenges without extra wiring.
        val resolver = mintOwnerResolver ?: (blockhashProvider as? MintOwnerResolver)
        val authorization = Charge.buildCredentialHeader(
            signer = signer,
            challenge = challenge,
            blockhashProvider = blockhashProvider,
            computeUnitLimit = computeUnitLimit,
            computeUnitPrice = computeUnitPrice,
            mintOwnerResolver = resolver,
            policy = policy,
        )
        return PaymentCredentialHeader(
            headerName = AUTHORIZATION_HEADER,
            headerValue = authorization,
            settlementHeader = PAYMENT_RECEIPT_HEADER,
        )
    }

    companion object {
        const val WWW_AUTHENTICATE_HEADER = "WWW-Authenticate"
        const val AUTHORIZATION_HEADER = "Authorization"
        const val PAYMENT_RECEIPT_HEADER = "Payment-Receipt"
    }
}
