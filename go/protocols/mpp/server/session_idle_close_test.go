package server

// The idle close of channels opened with a negotiated idleTimeoutSeconds,
// on testing/synctest's fake clock.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// openIdle opens a channel that negotiated idleSeconds.
func openIdle(t *testing.T, idleSeconds uint32) openedSession {
	t.Helper()
	return openIdleWith(t, idleSeconds, func(*SessionOptions) {})
}

func openIdleWith(t *testing.T, idleSeconds uint32, mutate func(*SessionOptions)) openedSession {
	t.Helper()
	opened := newPendingOpenWith(t, func(o *SessionOptions) {
		o.IdleTimeoutOptionsSeconds = []uint32{30, 600, 86_400}
		mutate(o)
	}, client.PaymentChannelSessionOpenOptions{IdleTimeoutSeconds: &idleSeconds})
	opened.verify(t, opened.action)
	return opened
}

func (o openedSession) verify(t *testing.T, action intents.SessionAction) {
	t.Helper()
	if _, err := o.session.VerifyCredential(context.Background(), credentialFor(t, o.challenge, action), SessionChallengeOptions{}, ""); err != nil {
		t.Fatal(err)
	}
}

func (o openedSession) pay(t *testing.T) {
	t.Helper()
	voucher, err := o.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	o.verify(t, voucher)
}

// restart replaces the session with a new one over the same store, as a new
// process would.
func (o *openedSession) restart(t *testing.T) {
	t.Helper()
	o.session.Shutdown()
	previous := o.session
	o.session = newTestSession(t, func(options *SessionOptions) {
		options.Network, options.RPC, options.Signer = "devnet", previous.rpc, previous.signer
		options.Store = previous.core.store
	})
}

func (o openedSession) state(t *testing.T) ChannelState {
	t.Helper()
	state, err := o.session.core.store.GetChannel(context.Background(), o.channelID)
	if err != nil || state == nil {
		t.Fatalf("channel: %+v %v", state, err)
	}
	return *state
}

// requireOpenAfter and requireSettledAfter advance the clock, then check the
// stored channel.
func (o openedSession) requireOpenAfter(t *testing.T, elapsed time.Duration) {
	t.Helper()
	time.Sleep(elapsed)
	synctest.Wait()
	if state := o.state(t); state.CloseRequestedAt != nil || state.Sealed {
		t.Fatalf("closed %s after the last activity, negotiated %ds",
			time.Since(time.UnixMilli(state.LastActivityAtMs)), *state.IdleTimeoutSeconds)
	}
}

func (o openedSession) requireSettledAfter(t *testing.T, elapsed time.Duration) {
	t.Helper()
	time.Sleep(elapsed)
	synctest.Wait()
	if state := o.state(t); state.CloseRequestedAt == nil || !state.Sealed || state.SettledSignature == nil {
		t.Fatalf("not settled %s after the last activity", time.Since(time.UnixMilli(state.LastActivityAtMs)))
	}
}

func TestIdleCloseWaitsForTheNegotiatedTimeout(t *testing.T) {
	for _, idleSeconds := range []uint32{30, 600, 86_400} {
		synctest.Test(t, func(t *testing.T) {
			idle := time.Duration(idleSeconds) * time.Second
			opened := openIdle(t, idleSeconds)
			opened.requireOpenAfter(t, idle-time.Millisecond)
			opened.pay(t)
			opened.requireOpenAfter(t, idle-time.Millisecond)
			opened.requireSettledAfter(t, time.Millisecond)
		})
	}
}

func TestIdleTimersAreRestoredFromTheStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		opened.requireOpenAfter(t, 4*time.Minute)
		opened.restart(t)
		opened.requireOpenAfter(t, 6*time.Minute-time.Millisecond)
		opened.requireSettledAfter(t, time.Millisecond)
	})
}

func TestAChannelThatWentIdleWhileDownClosesOnRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		opened.session.Shutdown()
		opened.requireOpenAfter(t, time.Hour)
		opened.restart(t)
		opened.requireSettledAfter(t, 0)
		sent := len(opened.fake.Sent)
		opened.restart(t)
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(opened.fake.Sent) != sent {
			t.Fatal("a sealed channel was settled again after a restart")
		}
	})
}

type unlistableStore struct{ ChannelStore }

func (unlistableStore) ListChannels(context.Context, *ListChannelsFilter) ([]ChannelState, error) {
	return nil, errors.New("store down")
}

func TestNewSessionFailsWhenIdleTimersCannotBeRestored(t *testing.T) {
	session := newTestSession(t, nil)
	_, err := NewSession(SessionOptions{
		Recipient: sessionTestRecipient, Amount: 100, Network: "localnet", SecretKey: sessionMethodSecret,
		RPC: session.rpc, Store: unlistableStore{NewMemoryChannelStore()},
	})
	if err == nil {
		t.Fatal("started without the stored channels' idle timers")
	}
}

// Two sessions share a store, as replicas do. Activity on one moves the
// deadline the other's timer was armed for. Only one of them settles, and
// the other still does when the active one is gone.
func TestIdleCloseRechecksActivitySeenByAnotherReplica(t *testing.T) {
	for name, activeReplicaStops := range map[string]bool{"both running": false, "active one stopped": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opened := openIdle(t, 600)
				newTestSession(t, func(o *SessionOptions) {
					o.Network, o.RPC, o.Signer = "devnet", opened.session.rpc, opened.session.signer
					o.Store = opened.session.core.store
				})
				opened.requireOpenAfter(t, 5*time.Minute)
				opened.pay(t)
				if activeReplicaStops {
					opened.session.Shutdown()
				}
				opened.requireOpenAfter(t, 10*time.Minute-time.Millisecond)
				opened.requireSettledAfter(t, time.Hour)
				if sent := len(opened.fake.Sent); sent != 2 {
					t.Fatalf("broadcast %d transactions, want the open and one settlement", sent)
				}
			})
		})
	}
}

// otherSettlements are sessions that could not settle the channel openIdle
// opens.
var otherSettlements = map[string]func(*SessionOptions){
	"currency":  func(o *SessionOptions) { o.Currency = "USDT" },
	"recipient": func(o *SessionOptions) { o.Recipient = paycore.USDCDevnetMint },
	"network":   func(o *SessionOptions) { o.Network, o.Currency = "localnet", paycore.USDCDevnetMint },
	"program": func(o *SessionOptions) {
		canary := solana.MustPublicKeyFromBase58(paymentchannels.CanaryProgramID)
		o.ChannelProgram = &canary
	},
	"splits": func(o *SessionOptions) {
		o.Splits = []Split{{Recipient: solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint), BPS: 100}}
	},
}

// startOther starts another session over the channel's store.
func (o openedSession) startOther(t *testing.T, mutate func(*SessionOptions)) (*Session, *testutil.FakeRPC) {
	t.Helper()
	fake := testutil.NewFakeRPC()
	fake.Slot = sessionTestSlot
	return newTestSession(t, func(options *SessionOptions) {
		options.Network, options.RPC, options.Signer = "devnet", fake, o.session.signer
		options.Store = o.session.core.store
		mutate(options)
	}), fake
}

func TestASessionLeavesChannelsItCannotSettleOpen(t *testing.T) {
	for name, mutate := range otherSettlements {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opened := openIdle(t, 600)
				opened.pay(t)
				opened.session.Shutdown()
				_, running := opened.startOther(t, mutate)
				opened.requireOpenAfter(t, time.Hour)
				_, late := opened.startOther(t, mutate)
				opened.requireOpenAfter(t, time.Hour)
				if sent := len(running.Sent) + len(late.Sent); sent != 0 {
					t.Fatalf("broadcast %d settlements of another session's channel", sent)
				}
				opened.restart(t)
				opened.requireSettledAfter(t, 0)
			})
		})
	}
}

func TestActivitySeenByAnotherSessionDoesNotHandItTheIdleClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		other, fake := opened.startOther(t, otherSettlements["currency"])
		opened.session.Shutdown()
		other.touch(context.Background(), opened.channelID)
		opened.requireOpenAfter(t, time.Hour)
		if len(fake.Sent) != 0 {
			t.Fatal("settled another session's channel")
		}
	})
}

// The same settings can be written as a symbol or as the mint it stands for.
func TestIdleTimersAreRestoredWhenTheCurrencyIsWrittenAsItsMint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		opened.session.Shutdown()
		opened.startOther(t, func(o *SessionOptions) { o.Currency, o.RPC = paycore.USDCDevnetMint, opened.session.rpc })
		opened.requireOpenAfter(t, 10*time.Minute-time.Millisecond)
		opened.requireSettledAfter(t, time.Millisecond)
	})
}

// jsonStore keeps the record as a durable store does.
type jsonStore struct {
	ChannelStore
	rewrite func(record map[string]any)
}

func (s jsonStore) ListChannels(ctx context.Context, filter *ListChannelsFilter) ([]ChannelState, error) {
	channels, err := s.ChannelStore.ListChannels(ctx, filter)
	if err != nil {
		return nil, err
	}
	for i := range channels {
		if channels[i], err = s.reload(channels[i]); err != nil {
			return nil, err
		}
	}
	return channels, nil
}

func (s jsonStore) reload(state ChannelState) (ChannelState, error) {
	record := map[string]any{}
	data, err := json.Marshal(state)
	if err != nil {
		return ChannelState{}, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return ChannelState{}, err
	}
	s.rewrite(record)
	if data, err = json.Marshal(record); err != nil {
		return ChannelState{}, err
	}
	var out ChannelState
	return out, json.Unmarshal(data, &out)
}

func TestIdleTimersAreRestoredFromADurableRecord(t *testing.T) {
	for name, c := range map[string]struct {
		rewrite func(map[string]any)
		closes  bool
	}{
		"as written":                   {func(map[string]any) {}, true},
		"without its settlement terms": {func(record map[string]any) { delete(record, "settlement_terms") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opened := openIdle(t, 600)
				opened.session.Shutdown()
				opened.startOther(t, func(o *SessionOptions) {
					o.RPC, o.Store = opened.session.rpc, jsonStore{opened.session.core.store, c.rewrite}
				})
				opened.requireOpenAfter(t, 10*time.Minute-time.Millisecond)
				if c.closes {
					opened.requireSettledAfter(t, time.Millisecond)
				} else {
					opened.requireOpenAfter(t, time.Hour)
				}
			})
		})
	}
}

func TestSettlementTermsTreatNetworkAliasesAsOneNetwork(t *testing.T) {
	terms := func(network string) SettlementTerms {
		t.Helper()
		terms, err := NewSessionServer(SessionConfig{Network: network, Currency: "USDC", Recipient: sessionTestRecipient}, NewMemoryChannelStore()).settlementTerms()
		if err != nil {
			t.Fatal(err)
		}
		return terms
	}
	if terms("mainnet") != terms("mainnet-beta") {
		t.Fatal("mainnet-beta is another network than mainnet")
	}
}

// A reservation is not channel activity; a commit is.
func TestOnlyChannelActivityPostponesTheIdleClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		routes := opened.session.Routes()
		reserve := func(id string) {
			t.Helper()
			if code, body := postJSON(t, routes.Deliveries, http.MethodPost,
				`{"sessionId":"`+opened.channelID+`","amount":"100","deliveryId":"`+id+`"}`); code != http.StatusOK {
				t.Fatalf("reserve: %d %v", code, body)
			}
		}
		reserve("d1")
		opened.requireOpenAfter(t, 5*time.Minute)
		voucher, err := opened.client.SignIncrement(100)
		if err != nil {
			t.Fatal(err)
		}
		commit, err := json.Marshal(map[string]any{"deliveryId": "d1", "voucher": voucher})
		if err != nil {
			t.Fatal(err)
		}
		if code, body := postJSON(t, routes.Commit, http.MethodPost, string(commit)); code != http.StatusOK {
			t.Fatalf("commit: %d %v", code, body)
		}
		opened.requireOpenAfter(t, 9*time.Minute)
		reserve("d2")
		opened.requireOpenAfter(t, time.Minute-time.Millisecond)
		opened.requireSettledAfter(t, time.Millisecond)
	})
}

func TestIdleCloseComesBeforeTheStoredVoucherExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 86_400)
		opened.client.SetExpiresAt(time.Now().Unix() + int64(DefaultGracePeriodSeconds) + 60)
		opened.pay(t)
		opened.requireOpenAfter(t, time.Minute-time.Millisecond)
		opened.requireSettledAfter(t, time.Millisecond)
	})
}

// flakyStore stalls or fails the next calls made to it.
type flakyStore struct {
	ChannelStore
	stallRead, failRead, failUpdate atomic.Bool
}

func (s *flakyStore) GetChannel(ctx context.Context, channelID string) (*ChannelState, error) {
	state, err := s.ChannelStore.GetChannel(ctx, channelID)
	if s.stallRead.CompareAndSwap(true, false) {
		time.Sleep(time.Second)
	}
	if s.failRead.CompareAndSwap(true, false) {
		return nil, errors.New("store down")
	}
	return state, err
}

func (s *flakyStore) UpdateChannel(ctx context.Context, channelID string, mutator ChannelMutator) (ChannelState, error) {
	if s.failUpdate.CompareAndSwap(true, false) {
		return ChannelState{}, errors.New("store down")
	}
	return s.ChannelStore.UpdateChannel(ctx, channelID, mutator)
}

func openIdleOnFlakyStore(t *testing.T, idleSeconds uint32) (openedSession, *flakyStore) {
	t.Helper()
	store := &flakyStore{ChannelStore: NewMemoryChannelStore()}
	return openIdleWith(t, idleSeconds, func(o *SessionOptions) { o.Store = store }), store
}

// One request reads the channel and stalls while another stores a voucher
// that must be settled within the minute.
func TestAStaleReadDoesNotPostponeTheIdleClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened, store := openIdleOnFlakyStore(t, 86_400)
		store.stallRead.Store(true)
		go opened.session.touch(context.Background(), opened.channelID)
		synctest.Wait()
		opened.client.SetExpiresAt(time.Now().Unix() + int64(DefaultGracePeriodSeconds) + 60)
		opened.pay(t)
		opened.requireOpenAfter(t, time.Minute-time.Millisecond)
		opened.requireSettledAfter(t, time.Millisecond)
	})
}

func TestIdleCloseSurvivesAStoreFailure(t *testing.T) {
	t.Run("while re-arming after a voucher", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			opened, store := openIdleOnFlakyStore(t, 86_400)
			opened.client.SetExpiresAt(time.Now().Unix() + int64(DefaultGracePeriodSeconds) + 120)
			voucher, err := opened.client.VoucherAction(100)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := opened.session.core.VerifyVoucher(context.Background(), voucher.Voucher, 100); err != nil {
				t.Fatal(err)
			}
			store.failRead.Store(true)
			opened.session.touch(context.Background(), opened.channelID)
			opened.requireOpenAfter(t, 2*time.Minute-time.Millisecond)
			opened.requireSettledAfter(t, time.Millisecond)
		})
	})
	t.Run("when the timer fires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			opened, store := openIdleOnFlakyStore(t, 600)
			opened.requireOpenAfter(t, 10*time.Minute-time.Millisecond)
			store.failUpdate.Store(true)
			opened.requireOpenAfter(t, time.Millisecond)
			opened.requireSettledAfter(t, idleRetryDelay)
		})
	})
}

func TestAClosedChannelIsNotClosedAgainWhenIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdle(t, 600)
		closing, err := opened.client.CloseAction(100)
		if err != nil {
			t.Fatal(err)
		}
		opened.verify(t, closing)
		sent := len(opened.fake.Sent)
		opened.requireSettledAfter(t, time.Hour)
		if len(opened.fake.Sent) != sent {
			t.Fatal("the idle timer settled a closed channel again")
		}
		signature, err := opened.session.closeAndSettleChannel(context.Background(), opened.channelID)
		if err != nil || signature != *opened.state(t).SettledSignature {
			t.Fatalf("settling a sealed channel returned %q %v, want the recorded signature", signature, err)
		}
		opened.session.closeOnIdle(opened.channelID)
		opened.session.closeOnIdle("unknown-channel")
		if len(opened.fake.Sent) != sent {
			t.Fatal("a stale idle timer settled a closed channel again")
		}
	})
}

func TestIdleCloseWithoutASignerOnlyFlagsTheClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opened := openIdleWith(t, 600, func(o *SessionOptions) { o.Signer = nil })
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if state := opened.state(t); state.CloseRequestedAt == nil || state.Sealed {
			t.Fatalf("without a signer the close is only requested: %+v", state)
		}
	})
}
