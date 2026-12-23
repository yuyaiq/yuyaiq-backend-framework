package eventnats

// WorkSnapshot is a point-in-time diagnostic of the current connection. It
// does not count remote work; counters reset when a socket is replaced.
type WorkSnapshot struct {
	Connected      bool
	BufferedBytes  int
	Subscriptions  int
	Sent, Received uint64
}

// Work reports actual SDK client buffering/subscriptions without exposing
// subjects, connection addresses, credentials, errors or payload.
func (c *Client) Work() WorkSnapshot {
	c.mu.Lock()
	nc := c.conn
	c.mu.Unlock()
	if nc == nil || !nc.IsConnected() {
		return WorkSnapshot{}
	}
	pending, err := nc.Buffered()
	if err != nil {
		return WorkSnapshot{}
	}
	s := nc.Stats()
	return WorkSnapshot{Connected: true, BufferedBytes: pending, Subscriptions: nc.NumSubscriptions(), Sent: s.OutMsgs, Received: s.InMsgs}
}
