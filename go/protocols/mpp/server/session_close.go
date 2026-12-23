package server

// Cooperative close: a client-signed channel presents its final voucher, an
// operator-signed channel the payer proof bound at open. The close records
// close-pending atomically; settlement is driven by the host afterwards.

import (
	"context"
	"fmt"
	"time"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// ProcessClose records close-pending and accepts the final voucher.
//
// Once CloseRequestedAt is set, vouchers, uses, deliveries, commits and
// top-ups are refused. Until the channel is sealed a close may be
// re-driven, but only with the recorded final voucher.
func (s *SessionServer) ProcessClose(ctx context.Context, payload *intents.ClosePayload) (ChannelState, error) {
	voucher := payload.Voucher
	// Same routing-key invariant as the voucher action.
	if voucher != nil && voucher.Data.ChannelID != payload.ChannelID {
		return ChannelState{}, fmt.Errorf("close voucher channelId %q does not match the close channelId %q",
			voucher.Data.ChannelID, payload.ChannelID)
	}
	now := uint64(time.Now().Unix())
	return s.store.UpdateChannel(ctx, payload.ChannelID, func(current *ChannelState) (ChannelState, error) {
		if current == nil {
			return ChannelState{}, fmt.Errorf("channel %s not found", payload.ChannelID)
		}
		if current.Sealed {
			return ChannelState{}, fmt.Errorf("channel %s is already sealed", payload.ChannelID)
		}
		redrive := current.CloseRequestedAt != nil
		if err := checkCloseAuthorization(current, payload); err != nil {
			return ChannelState{}, err
		}
		next := current.clone()
		if voucher != nil {
			if err := s.acceptFinalVoucher(&next, current, voucher, redrive); err != nil {
				return ChannelState{}, err
			}
		}
		if !redrive {
			next.CloseRequestedAt = &now
		}
		next.LastActivityAtMs = time.Now().UnixMilli()
		return next, nil
	})
}

// checkCloseAuthorization requires the final voucher of a client-signed
// channel, or exactly the proof bound at open of an operator-signed one.
func checkCloseAuthorization(current *ChannelState, payload *intents.ClosePayload) error {
	if current.VoucherSigner != intents.SessionVoucherSignerOperator {
		if payload.Authentication != nil {
			return fmt.Errorf("client close must use a final voucher, not authentication")
		}
		if payload.Voucher == nil {
			return fmt.Errorf("client close requires a final voucher")
		}
		return nil
	}
	if payload.Voucher != nil {
		return fmt.Errorf("operator close must use authentication, not a client voucher")
	}
	if payload.Authentication == nil || current.Authentication == nil {
		return fmt.Errorf("operator close requires authentication")
	}
	if *payload.Authentication != *current.Authentication {
		return fmt.Errorf("session authentication does not match the proof bound at open")
	}
	if !payload.Authentication.Verify(payload.ChannelID) {
		return fmt.Errorf("invalid session authentication signature")
	}
	return nil
}

// acceptFinalVoucher records a final voucher above the watermark, or
// accepts an idempotent replay of the highest voucher; both must still
// outlast the settlement window, except a replay while a settlement is
// pending, whose resend is checked before it is signed.
func (s *SessionServer) acceptFinalVoucher(next, current *ChannelState, voucher *intents.SignedVoucher, redrive bool) error {
	cumulative, err := voucher.Data.CumulativeBaseUnits()
	if err != nil {
		return fmt.Errorf("invalid cumulative in final voucher: %w", err)
	}
	if redrive && cumulative != current.Cumulative {
		return fmt.Errorf("close is pending; a retried close must present the recorded final voucher")
	}
	expiresAt := voucher.Data.ExpiresAtOrZero()
	if cumulative <= current.Cumulative {
		replay := cumulative == current.Cumulative && current.HighestVoucherSignature != nil &&
			*current.HighestVoucherSignature == voucher.Signature
		if !replay {
			return fmt.Errorf("final voucher cumulative %d must exceed watermark %d", cumulative, current.Cumulative)
		}
		if current.unconfirmedSettlement() != "" {
			err = verifyVoucherSignatureBytes(*voucher, current.AuthorizedSigner)
		} else {
			err = verifySessionVoucher(*voucher, current.AuthorizedSigner, s.settlementWindow())
		}
		if err != nil {
			return err
		}
		if next.HighestVoucherExpiresAt == nil {
			next.HighestVoucherExpiresAt = &expiresAt
		}
		return nil
	}
	if cumulative > current.Deposit {
		return fmt.Errorf("final voucher exceeds deposit")
	}
	if err := verifySessionVoucher(*voucher, current.AuthorizedSigner, s.settlementWindow()); err != nil {
		return err
	}
	signature := voucher.Signature
	next.Cumulative = cumulative
	next.HighestVoucherSignature, next.HighestVoucherExpiresAt = &signature, &expiresAt
	return nil
}
