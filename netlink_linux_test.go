package dnssd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// netlink closes the update channel when receiving fails (ENOBUFS during a
// burst of link events, for instance): the responder must subscribe again
// instead of reading the closed channel forever.
func TestLinkSubscribeAgainWhenUpdatesEnd(t *testing.T) {
	subscribed := make(chan struct{}, 2)
	calls := 0
	originalSubscribe, originalDelay := subscribeLinks, linkResubscribeDelay
	t.Cleanup(func() { subscribeLinks, linkResubscribeDelay = originalSubscribe, originalDelay })
	linkResubscribeDelay = 10 * time.Millisecond
	subscribeLinks = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ netlink.LinkSubscribeOptions) error {
		calls++
		subscribed <- struct{}{}
		if calls == 1 {
			close(ch) // the first subscription fails at once
		}
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go newResponder(newTestConn()).linkSubscribe(ctx)

	for i := 1; i <= 2; i++ {
		select {
		case <-subscribed:
		case <-time.After(time.Second):
			t.Fatalf("subscription %d not made", i)
		}
	}
}

// Without netlink (a sandbox refusing the socket), the responder stops following links instead of
// retrying and re-announcing without any network change.
func TestLinkSubscribeStopsWhenRefused(t *testing.T) {
	originalSubscribe, originalDelay := subscribeLinks, linkResubscribeDelay
	t.Cleanup(func() { subscribeLinks, linkResubscribeDelay = originalSubscribe, originalDelay })
	linkResubscribeDelay = time.Millisecond
	calls := 0
	subscribeLinks = func(chan<- netlink.LinkUpdate, <-chan struct{}, netlink.LinkSubscribeOptions) error {
		calls++
		return errors.New("refused")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	newResponder(newTestConn()).linkSubscribe(ctx)
	if calls != 1 || ctx.Err() != nil {
		t.Fatalf("%d subscriptions, context %v", calls, ctx.Err())
	}
}
