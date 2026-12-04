package egress

// NewRegistryClient uses the same outbound policy as other HTTPS clients.
func NewRegistryClient() *Client {
	client := New()
	configureRegistryFixture(client)
	return client
}
