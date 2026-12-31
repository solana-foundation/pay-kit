<?php

declare(strict_types=1);

namespace PayKit\Tests\Protocols\X402;

use Nyholm\Psr7\Factory\Psr17Factory;
use PayKit\Config;
use PayKit\Gate;
use PayKit\Operator;
use PayKit\PayCore\Network;
use PayKit\PayCore\Solana\Mints;
use PayKit\Price;
use PayKit\Protocols\X402\Adapter;
use PayKit\Signer;
use PayKit\Store\MemoryStore;
use PayKit\Tests\PayCore\Rpc\FakeRpcGateway;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SolanaPhpSdk\Keypair\Keypair;
use SolanaPhpSdk\Keypair\PublicKey;
use SolanaPhpSdk\Programs\ComputeBudgetProgram;
use SolanaPhpSdk\Programs\MemoProgram;
use SolanaPhpSdk\Programs\TokenProgram;
use SolanaPhpSdk\Transaction\MessageV0;
use SolanaPhpSdk\Transaction\VersionedTransaction;

/**
 * The receipt of an x402 `exact` payment names the wallet that paid.
 *
 * x402 v1 §5.3.2 requires `payer`, v2 §5.3.2 allows it; both define it as
 * "Address of the payer's wallet". It is read from the verified transfer, so
 * nothing the client writes beside the transaction can change it.
 */
final class ReceiptPayerTest extends TestCase
{
    /** @return array<string, array{int, string, string}> */
    public static function wires(): array
    {
        return [
            'v2' => [2, 'PAYMENT-SIGNATURE', 'payment-response'],
            'v1' => [1, 'X-PAYMENT', 'x-payment-response'],
        ];
    }

    #[DataProvider('wires')]
    public function testReceiptNamesTheWalletThatPaid(int $version, string $header, string $receiptHeader): void
    {
        $facilitator = Signer::generate();
        $client = Keypair::generate();
        $adapter = new Adapter(
            new Config(
                network: Network::SolanaDevnet,
                operator: new Operator(recipient: Signer::generate()->pubkey(), signer: $facilitator, feePayer: true),
                preflight: false,
            ),
            replayStore: new MemoryStore(),
            recentBlockhashProvider: fn () => null,
            rpc: new FakeRpcGateway(signature: 'sigPaid'),
            confirmationDelayMicros: 0,
        );
        $gate = new Gate(amount: Price::usd('0.10'));
        $request = (new Psr17Factory())->createServerRequest('GET', '/paid');
        $offer = $adapter->acceptsEntry($gate, $request);

        $envelope = $version === 2
            ? ['x402Version' => 2, 'accepted' => $offer]
            : ['x402Version' => 1, 'scheme' => 'exact', 'network' => 'solana-devnet'];
        $envelope['payload'] = [
            'transaction'     => self::pay($offer, $client, $facilitator->pubkey()),
            // Not part of the SVM payload: must not reach the receipt.
            'transactionHash' => 'chosen by the client',
        ];
        $payment = $adapter->verifyAndSettle(
            $gate,
            $request->withHeader($header, base64_encode(json_encode($envelope, JSON_THROW_ON_ERROR))),
        );

        $receipt = json_decode(
            (string) base64_decode($payment->settlementHeaders[$receiptHeader], true),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        self::assertIsArray($receipt);
        self::assertTrue($receipt['success']);
        self::assertSame('sigPaid', $receipt['transaction']);
        self::assertSame($client->getPublicKey()->toBase58(), $receipt['payer']);
    }

    /** @param array<string, mixed> $offer */
    private static function pay(array $offer, Keypair $client, string $facilitator): string
    {
        self::assertIsArray($offer['extra']);
        $tokenProgram = new PublicKey((string) $offer['extra']['tokenProgram']);
        $tx = new VersionedTransaction(MessageV0::compile(
            new PublicKey($facilitator),
            [
                ComputeBudgetProgram::setComputeUnitLimit(200000),
                ComputeBudgetProgram::setComputeUnitPrice(1),
                TokenProgram::transferChecked(
                    Keypair::generate()->getPublicKey(),
                    new PublicKey((string) $offer['asset']),
                    new PublicKey(Mints::deriveAta(
                        (string) $offer['payTo'],
                        (string) $offer['asset'],
                        $tokenProgram->toBase58(),
                    )),
                    $client->getPublicKey(),
                    (int) $offer['amount'],
                    (int) $offer['extra']['decimals'],
                    $tokenProgram,
                ),
                MemoProgram::create((string) $offer['extra']['memo']),
            ],
            str_repeat("\x09", 32),
        ));
        $tx->partialSign($client);

        return base64_encode($tx->serialize(verifySignatures: false));
    }
}
