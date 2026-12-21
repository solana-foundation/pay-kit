# frozen_string_literal: true

require_relative "../../../test_helper"

# B34: push-mode credentials (`type=signature`) must be rejected on routes
# that use a server-side fee payer. Verified directly against the Solana
# verifier so the reject runs before any RPC call. Mirrors the Rust spine
# unit test and matches PHP #100 / Python #106.
class PushModeRejectionTest < Minitest::Test
  include RubyMppTestHelpers

  def test_rejects_signature_credential_when_fee_payer_true
    request = charge_request(method_details: {"network" => "localnet", "feePayer" => true, "feePayerKey" => pubkey(7)})
    credential = stub_credential(payload: {"type" => "signature", "signature" => "x" * 88})
    challenge = stub_challenge(request)

    verifier = PayKit::Protocols::Mpp::Protocol::Solana::Verifier.new(accept_push_mode: true)
    result = verifier.verify(credential, challenge, expected_request: request)

    refute result.ok?
    assert_match(/push-mode credentials are not allowed/i, result.reason)
    assert_equal ::PayCore::ErrorCodes::CODE_CHARGE_REQUEST_MISMATCH, result.code
  end

  def test_only_explicit_opt_in_accepts_a_signature
    request = charge_request
    signature = ::PayCore::Solana::Base58.encode("a" * 64)
    credential = stub_credential(payload: {"type" => "signature", "signature" => signature})
    challenge = stub_challenge(request)
    options = {recipient: request.recipient, currency: "SOL", rpc: Object.new}

    path = File.expand_path("../../../../../harness/test/fixtures/charge-push-policy.json", __dir__)
    JSON.parse(File.read(path)).each do |policy|
      flags = policy.key?("acceptPushMode") ? {accept_push_mode: policy["acceptPushMode"]} : {}
      method = PayKit::Protocols::Mpp::Protocol::Solana.charge(**options, **flags)
      result = method.verifier.verify(credential, challenge)
      assert_equal policy.fetch("allowed"), result.ok?, policy.fetch("name")
      next if result.ok?

      assert_equal ::PayCore::ErrorCodes::CODE_PAYMENT_INVALID, result.code
      assert_match(/push-mode credentials are not accepted/i, result.reason)
    end
  end

  # A fee-sponsored route rejects every push credential, so opting in beside
  # a fee payer is refused when the method is built, not at the first payment.
  def test_charge_refuses_push_opt_in_beside_a_fee_payer
    options = {recipient: pubkey(1), currency: "SOL", rpc: Object.new, fee_payer: Object.new}

    error = assert_raises(PayKit::Protocols::Mpp::Error) do
      PayKit::Protocols::Mpp::Protocol::Solana.charge(**options, accept_push_mode: true)
    end
    assert_match(/accept_push_mode cannot be combined with a fee payer/, error.message)

    # Positive controls: the fee payer alone, and a non-boolean flag (which
    # never opts in), both build a method.
    [{}, {accept_push_mode: false}, {accept_push_mode: "true"}].each do |flags|
      method = PayKit::Protocols::Mpp::Protocol::Solana.charge(**options, **flags)
      refute_nil method.fee_payer, flags.inspect
    end
  end

  private

  def stub_credential(payload:)
    Struct.new(:payload).new(payload)
  end

  def stub_challenge(request)
    Struct.new(:decode_request).new(request.to_h)
  end
end
