package com.solana.paykit.client

import com.solana.paykit.paycore.Base64Url
import com.solana.paykit.paycore.MemorySigner
import com.solana.paykit.paycore.Network
import com.solana.paykit.protocols.mpp.client.BlockhashProvider
import com.solana.paykit.protocols.x402.client.exact.ChallengeSelection
import java.io.IOException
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

    private enum class Order { CHARGE_THEN_X402, X402_THEN_CHARGE }

    private fun client(order: Order): PayKitClient {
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
        return builder.build()
    }

    /** A 402 offering both an MPP charge and an x402 `exact` payment. */
    private fun dualOffer(): MockResponse {
        val request = Base64Url.encode(
            """{"amount":"1000","currency":"SOL","recipient":"CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY","methodDetails":{"network":"localnet","recentBlockhash":"11111111111111111111111111111111"}}""".encodeToByteArray(),
        )
        val accepts = """{"accepts":[{
            "scheme":"exact",
            "network":"${Network.SOLANA_DEVNET}",
            "asset":"SOL",
            "amount":"1000",
            "payTo":"CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
        }]}"""
        return MockResponse()
            .setResponseCode(402)
            .addHeader(
                "WWW-Authenticate",
                """Payment id="abc", realm="api", method="solana", intent="charge", request="$request"""",
            )
            .addHeader("payment-required", Base64.getEncoder().encodeToString(accepts.toByteArray()))
    }

    private fun assertOneCredential(order: Order) {
        assertEquals(2, server.requestCount, "one probe and one paid retry, never a second payment")
        val probe = server.takeRequest()
        assertNull(probe.getHeader("Authorization"))
        assertNull(probe.getHeader("Payment-Signature"))
        val paid = server.takeRequest()
        // OkHttp hands the response to the last registered interceptor first.
        when (order) {
            Order.CHARGE_THEN_X402 -> {
                assertNotNull(paid.getHeader("Payment-Signature"))
                assertNull(paid.getHeader("Authorization"))
            }
            Order.X402_THEN_CHARGE -> {
                assertTrue(paid.getHeader("Authorization")!!.startsWith("Payment "))
                assertNull(paid.getHeader("Payment-Signature"))
            }
        }
    }

    @Test
    fun a402AnswerToThePaidRetryIsReturnedWithoutPayingOverTheOtherRail() = runBlocking {
        for (order in Order.values()) {
            server.enqueue(dualOffer())
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setResponseCode(200))

            val result = client(order).get(server.url("/paid").toString())
            try {
                assertEquals(402, result.status, "$order")
                assertTrue(result.paymentSent, "$order")
            } finally {
                result.response.close()
            }
            assertOneCredential(order)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }

    @Test
    fun aLostResponseToThePaidRetryPropagatesWithoutPayingOverTheOtherRail() {
        for (order in Order.values()) {
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
            server.enqueue(MockResponse().setResponseCode(200))

            assertFailsWith<IOException>("$order") {
                runBlocking { client(order).get(server.url("/paid").toString()) }
            }
            assertOneCredential(order)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }

    @Test
    fun aSettledPaidRetryIsReturnedToTheCaller() = runBlocking {
        for (order in Order.values()) {
            server.enqueue(dualOffer())
            server.enqueue(MockResponse().setResponseCode(200).setBody("ok"))

            val result = client(order).get(server.url("/paid").toString())
            try {
                assertEquals(200, result.status, "$order")
                assertTrue(result.paymentSent, "$order")
            } finally {
                result.response.close()
            }
            assertOneCredential(order)
            server.shutdown()
            server = MockWebServer().apply { start() }
        }
    }
}
