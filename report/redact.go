package report

import "github.com/Autumn-27/artex/traffic"

// ExportOptions controls shared export behavior across report renderers.
// Redact defaults to true via DefaultExportOptions().
type ExportOptions struct {
	Redact bool
}

// DefaultExportOptions returns the default fail-closed export options with
// redaction enabled.
func DefaultExportOptions() ExportOptions {
	return ExportOptions{Redact: true}
}

func redactorFor(opts ExportOptions) traffic.ExportRedactor {
	if opts.Redact {
		return traffic.DefaultExportRedactor()
	}
	return traffic.NoopExportRedactor()
}
