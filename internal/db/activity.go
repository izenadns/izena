package db

// Operational probes are excluded from the administrative writes chart.
var excludedActivityActions = []string{"server.test"}
