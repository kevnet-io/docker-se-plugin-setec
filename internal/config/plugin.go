package config

const (
	PluginName    = "setec"
	PluginVersion = "v0.1.0"

	// Realm is the first ID component this plugin owns. Docker ID
	// `setec/prod/api-token` maps to setec secret name `prod/api-token`.
	Realm     = "setec"
	RealmGlob = "setec/**"

	// EnvelopeSchemaVersion describes the payload shape we return (raw bytes).
	// It is reported in envelope metadata rather than in Envelope.Version,
	// which carries the secret's own setec version — see provider.envelope.
	EnvelopeSchemaVersion = "0.0.1"
)
