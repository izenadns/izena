package secrets

// ConnectionFieldAAD binds a credential to its connection, provider and field.
func ConnectionFieldAAD(id, provider, field string) []byte {
	return []byte("dns-connection\x00" + id + "\x00" + provider + "\x00" + field)
}
