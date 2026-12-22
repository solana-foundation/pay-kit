package com.solana.paykit.client

import com.solana.paykit.paycore.Base64Url
import com.solana.paykit.paycore.MemorySigner
import com.solana.paykit.paycore.MppException
import com.solana.paykit.paycore.Network
import com.solana.paykit.protocols.mpp.client.BlockhashProvider
import com.solana.paykit.protocols.mpp.client.ChargePolicy
import com.solana.paykit.protocols.x402.client.exact.ChallengeSelection
import java.io.IOException
import java.math.BigInteger
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy

/**
 * A client carrying both the MPP charge and the x402 interceptor pays a call
 * at most once. After one interceptor has sent a credential the server may
 * already have settled it, so neither a 402 nor a lost response to that paid
 * retry may lead the other interceptor to pay over its own rail.
 */
class StackedInterceptorsTest {
    private lateinit var server: MockWebServer

    @BeforeTest
    fun startServer() {
        server = MockWebServer().apply { start() }
    }

    @AfterTest
    fun stopServer() {
        server.shutdown()
    }

    private val signer = MemorySigner.fromSeed(ByteArray(32) { 0x42 })

    private companion object {
        /** The sponsor every x402 test offer names in `extra.feePayer`. */
        const val SPONSOR = "EwWqGE4ZFKLofuestmU4LDdK7XM1N4ALgdZccwYugwGd"
    }

    private enum class Order { CHARGE_THEN_X402, X402_THEN_CHARGE }

    private fun client(order: Order, preference: ProtocolPreference? = null): PayKitClient {
        val builder = PayKitClient.Builder()
            .signer(signer)
            // No transport-level replay, so the request count is exactly what
            // the interceptors sent.
            .okHttpClient(OkHttpClient.Builder().retryOnConnectionFailure(false).build())
        val charge = { builder.charge(blockhashProvider = BlockhashProvider { ByteArray(32) }) }
        val x402 = {
            builder.x402(
                rpcBlockhashProvider = { ByteArray(32) },
                selection = ChallengeSelection(network = "devnet"),
            )
        }
        when (order) {
            Order.CHARGE_THEN_X402 -> { charge(); x402() }
            Order.X402_THEN_CHARGE -> { x402(); charge() }
        }
        if (preference != null) builder.preference(preference)
        return builder.build()
    }

    /**
     * A 402 offering an MPP charge and/or an x402 `exact` payment, the x402
     * one on [x402Network].
     */
    private fun dualOffer(
        mpp: Boolean = true,
        x402: Boolean = true,
        x402Network: String = Network.SOLANA_DEVNET,
        x402Extra: String = """{"feePayer":"$SPONSOR"}""",
        mppBlockhash: String = "11111111111111111111111111111111",
        x402Amount: String = "1000",
    ): MockResponse {
        val request = Base64Url.encode(
            """{"amount":"1000","currency":"SOL","recipient":"CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY","methodDetails":{"network":"localnet","recentBlockhash":"$mppBlockhash"}}""".encodeToByteArray(),
        )
        val accepts = """{"accepts":[{
            "scheme":"exact",
            "network":"$x402Network",
            "asset":"SOL",
            "amount":"$x402Amount",
            "payTo":"CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
            "extra":$x402Extra
        }]}"""
        val response = MockResponse().setResponseCode(402)
        if (mpp) {
            response.addHeader(
                "WWW-Authenticate",
                """Payment id="abc", realm="api", method="solana", intent="charge", request="$request"""",
            )
        }
        if (x402) {
            response.addHeader("payment-required", Base64.getEncoder().encodeToString(accepts.toByteArray()))
        }
        return response
    }

    private enum class Rail { MPP, X402 }

    /** Asserts one probe and one paid retry, and returns the rail the retry paid over. */
    private fun paidRail(): Rail {
        assertEquals(2, server.requestCount, "one probe and one paid retry, never a second payment")
        val probe = server.takeRequest()
        assertNull(probe.getHeader("Authorization"))
        assertNull(probe.getHeader("Payment-Signature"))
        val paid = server.takeRequest()
        val authorization = paid.getHeader("Authorization")
        val signature = paid.getHeader("Payment-Signature")
        assertTrue((authorization == null) != (signature == null), "the paid retry carries one credential")
        return if (authorization != null) {
            assertTrue(authorization.startsWith("Payment "))
            Rail.MPP
        } else {
            assertNotNull(signature)
            Rail.X402
        }
    }

    /** The preferred rail paid, whatever the registration order. */
    private fun assertOneCredential(order: Order, preference: ProtocolPreference) {
        val expected = when (preference) {
            ProtocolPreference.X402_FIRST -> Rail.X402
            ProtocolPreference.MPP_FIRST -> Rail.MPP
        }
        assertEquals(expected, paidRail(), "$order $preference")
    }

    /** Every registration order under every preference. */
    private val cases = Order.values().flatMap { order -> ProtocolPreference.values().map { order to it } }

    private fun restartServer() {
        server.shutdown()
        server = MockWebServer().apply { start() }
    }

    /** Pays one 402 [offer] that the server then settles, and returns the rail used. */
    private fun payOnce(client: PayKitClient, offer: MockResponse): Rail = runBlocking {
        server.enqueue(offer)
        server.enqueue(MockResponse().setResponseCode(200))
        val result = client.get(server.url("/paid").toString())
        try {
            assertEquals(200, result.status)
            assertTrue(result.paymentSent)
        } finally {
            result.response.close()
        }
        val rail = paidRail()
        restartServer()
        rail
    }

    @Test
    fun bothOfferedPaysOverX402WhateverTheRegistrationOrder() {
        for (order in Order.values()) {
            assertEquals(Rail.X402, payOnce(client(order), dualOffer()), "$order")
        }
    }

    @Test
    fun anX402OfferTheClientCannotUseFallsBackToMpp() {
        // The x402 offer is on an EVM chain, which no Solana client can pay.
        for (order in Order.values()) {
            val offer = dualOffer(x402Network = "eip155:8453")
            assertEquals(Rail.MPP, payOnce(client(order), offer), "$order")
        }
    }

    @Test
    fun anX402OfferNamingNoFeePayerFallsBackToMpp() {
        // RULINGS S1: without `extra.feePayer` no sponsor can settle the
        // payment, so the x402 interceptor declines it before signing.
        for (order in Order.values()) {
            val offer = dualOffer(x402Extra = "{}")
            assertEquals(Rail.MPP, payOnce(client(order), offer), "$order")
        }
    }

    @Test
    fun anX402OfferThatCannotBeBuiltFallsBackToMpp() {
        // RULINGS PAY1: nothing was sent, so a build failure hands the 402 on.
        for (order in Order.values()) {
            val offer = dualOffer(x402Extra = """{"feePayer":"not-a-pubkey"}""")
            assertEquals(Rail.MPP, payOnce(client(order), offer), "$order")
        }
    }

    @Test
    fun anMppChargeThatCannotBeBuiltFallsBackToX402UnderMppFirst() {
        for (order in Order.values()) {
            val offer = dualOffer(mppBlockhash = "not-a-blockhash")
            assertEquals(Rail.X402, payOnce(client(order, ProtocolPreference.MPP_FIRST), offer), "$order")
        }
    }

    @Test
    fun aBuildFailureWithNoOtherProtocolPropagates() {
        val client = PayKitClient.Builder()
            .signer(signer)
            .x402(rpcBlockhashProvider = { ByteArray(32) }, selection = ChallengeSelection(network = "devnet"))
            .build()
        server.enqueue(dualOffer(mpp = false, x402Extra = """{"feePayer":"not-a-pubkey"}"""))
        assertFailsWith<Exception> {
            runBlocking { client.get(server.url("/paid").toString()) }
        }
        assertEquals(1, server.requestCount)
    }

    /** A client with both protocols whose charge policy caps payments at [cap]. */
    private fun cappedClient(order: Order, cap: Long): PayKitClient {
        val builder = PayKitClient.Builder()
            .signer(signer)
            .okHttpClient(OkHttpClient.Builder().retryOnConnectionFailure(false).build())
        val charge = {
            builder.charge(
                blockhashProvider = BlockhashProvider { ByteArray(32) },
                policy = ChargePolicy(maxAmountBaseUnits = BigInteger.valueOf(cap)),
            )
        }
        val x402 = {
            builder.x402(rpcBlockhashProvider = { ByteArray(32) }, selection = ChallengeSelection(network = "devnet"))
        }
        when (order) {
            Order.CHARGE_THEN_X402 -> { charge(); x402() }
            Order.X402_THEN_CHARGE -> { x402(); charge() }
        }
        return builder.build()
    }

    @Test
    fun aChargeCapAlsoBindsX402WhateverTheRegistrationOrder() {
        // x402 answers first, so a cap given to charge() must not let it sign
        // more. Over the cap it falls back to the MPP charge under it.
        for (order in Order.values()) {
            val offer = dualOffer(x402Amount = "5000")
            assertEquals(Rail.MPP, payOnce(cappedClient(order, cap = 1000), offer), "$order")
        }
    }

    @Test
    fun anX402OfferAtTheCapIsPaid() {
        // Positive control: equal to the cap is allowed, as for MPP.
        for (order in Order.values()) {
            assertEquals(Rail.X402, payOnce(cappedClient(order, cap = 1000), dualOffer()), "$order")
        }
    }

    @Test
    fun nothingIsSignedWhenEveryOfferIsOverTheCap() {
        for (order in Order.values()) {
            server.enqueue(dualOffer())
            assertFailsWith<Exception>("$order") {
                runBlocking { cappedClient(order, cap = 999).get(server.url("/paid").toString()) }
            }
            assertEquals(1, server.requestCount, "$order")
            restartServer()
        }
    }

    @Test
    fun anX402OnlyClientHonoursItsOwnCap() {
        val client = PayKitClient.Builder()
            .signer(signer)
            .x402(
                rpcBlockhashProvider = { ByteArray(32) },
                selection = ChallengeSelection(network = "devnet"),
                maxAmountBaseUnits = BigInteger.valueOf(999),
            )
            .build()
        server.enqueue(dualOffer(mpp = false))
        assertFailsWith<IllegalArgumentException> {
            runBlocking { client.get(server.url("/paid").toString()) }
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun mppFirstPaysOverMppWhateverTheRegistrationOrder() {
        for (order in Order.values()) {
            val client = client(order, ProtocolPreference.MPP_FIRST)
            assertEquals(Rail.MPP, payOnce(client, dualOffer()), "$order")
        }
    }

    @Test
    fun theOnlyOfferedProtocolIsPaidUnderEitherPreference() {
        for (order in Order.values()) {
            for (preference in ProtocolPreference.values()) {
                val label = "$order $preference"
                assertEquals(Rail.MPP, payOnce(client(order, preference), dualOffer(x402 = false)), label)
                assertEquals(Rail.X402, payOnce(client(order, preference), dualOffer(mpp = false)), label)
            }
        }
    }

    @Test
    fun aChargeOnlyClientStillRejectsA402WithoutAChargeChallenge() {
        val client = PayKitClient.Builder()
            .signer(signer)
            .charge(blockhashProvider = BlockhashProvider { ByteArray(32) })
            .preference(ProtocolPreference.MPP_FIRST)
            .build()
        server.enqueue(dualOffer(mpp = false))
        assertFailsWith<MppException.InvalidPaymentScheme> {
            runBlocking { client.get(server.url("/paid").toString()) }
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun a402AnswerToThePaidRetryIsReturnedWithoutPayingOverTheOtherRail() = runBlocking {
        for ((order, preference) in cases) {
            server.enqueue(dualOffer())
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setResponseCode(200))

            val result = client(order, preference).get(server.url("/paid").toString())
            try {
                assertEquals(402, result.status, "$order")
                assertTrue(result.paymentSent, "$order")
            } finally {
                result.response.close()
            }
            assertOneCredential(order, preference)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }

    @Test
    fun aLostResponseToThePaidRetryPropagatesWithoutPayingOverTheOtherRail() {
        for ((order, preference) in cases) {
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
            server.enqueue(MockResponse().setResponseCode(200))

            assertFailsWith<IOException>("$order") {
                runBlocking { client(order, preference).get(server.url("/paid").toString()) }
            }
            assertOneCredential(order, preference)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }

    @Test
    fun aSettledPaidRetryIsReturnedToTheCaller() = runBlocking {
        for ((order, preference) in cases) {
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setResponseCode(200).setBody("ok"))

            val result = client(order, preference).get(server.url("/paid").toString())
            try {
                assertEquals(200, result.status, "$order")
                assertTrue(result.paymentSent, "$order")
            } finally {
                result.response.close()
            }
            assertOneCredential(order, preference)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }
}
