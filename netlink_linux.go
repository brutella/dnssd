package dnssd

import (
	"context"
	"net"
	"time"

	"github.com/brutella/dnssd/log"
	"github.com/vishvananda/netlink"
)

// linkResubscribeDelay is the wait before subscribing again to link updates
// after the subscription ended.
var linkResubscribeDelay = 5 * time.Second

// subscribeLinks is netlink.LinkSubscribeWithOptions, replaced in tests.
var subscribeLinks = netlink.LinkSubscribeWithOptions

// linkSubscribe subscribes to network interface updates (Ethernet cable is plugged in) via the netlink API.
// For simplicity reasons, all network interfaces are re-announced, when network interfaces change.
// netlink ends a subscription when receiving fails (the socket buffer overflows during a burst
// of link events, for instance): subscribe again after a delay, and re-announce, since changes
// made meanwhile were missed.
func (r *responder) linkSubscribe(ctx context.Context) {
	for r.watchLinks(ctx) {
		select {
		case <-time.After(linkResubscribeDelay):
		case <-ctx.Done():
			return
		}
		r.announceAll()
	}
}

// watchLinks re-announces the services on every link update, until ctx is done (false) or the
// subscription ends (true).
func (r *responder) watchLinks(ctx context.Context) bool {
	done := make(chan struct{})
	defer close(done)

	ch := make(chan netlink.LinkUpdate, 1)
	options := netlink.LinkSubscribeOptions{ErrorCallback: func(err error) {
		log.Info.Println("link updates:", err)
	}}
	if err := subscribeLinks(ch, done, options); err != nil {
		log.Info.Println("link updates:", err)
		return true
	}

	log.Debug.Println("waiting for link updates...")

	for {
		select {
		case update, ok := <-ch:
			if !ok {
				return true
			}
			iface, err := net.InterfaceByIndex(int(update.Index))
			if err != nil {
				log.Info.Println(err)
				continue
			}

			if isInterfaceUpAndRunning(iface) {
				log.Debug.Printf("interface %s is up", iface.Name)

				addrs, err := iface.Addrs()
				if err == nil {
					log.Debug.Printf("addrs %+v", addrs)
				}
			} else {
				log.Debug.Printf("interface %s is down", iface.Name)
			}

			log.Debug.Println("announcing services after link update")
			r.announceAll()
		case <-ctx.Done():
			return false
		}
	}
}

func (r *responder) announceAll() {
	r.mutex.Lock()
	r.announce(services(r.managed))
	r.mutex.Unlock()
}

func isInterfaceUpAndRunning(iface *net.Interface) bool {
	return iface.Flags&net.FlagUp == net.FlagUp && iface.Flags&net.FlagRunning == net.FlagRunning
}
