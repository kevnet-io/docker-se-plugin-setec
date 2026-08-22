// Package logging provides the plugin.Logger implementation used throughout
// the plugin.
package logging

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/docker/secrets-engine/plugin"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/config"
)

// Logger adapts *slog.Logger to the plugin SDK's Printf/Warnf/Errorf interface.
type Logger struct{ l *slog.Logger }

var _ plugin.Logger = (*Logger)(nil)

// New returns a Logger that writes to stdout.
//
// Stdout, not stderr: launchd captures the two streams to separate files (see
// the plist), and routing ordinary logging to stdout keeps the .err file
// meaningful — anything that lands there is a real failure. slog's default
// logger writes to stderr, which would collapse that distinction.
func New() *Logger {
	return &Logger{
		l: slog.New(slog.NewTextHandler(os.Stdout, nil)).With("plugin", config.PluginName),
	}
}

func (s *Logger) Printf(f string, v ...any) { s.l.Info(fmt.Sprintf(f, v...)) }
func (s *Logger) Warnf(f string, v ...any)  { s.l.Warn(fmt.Sprintf(f, v...)) }
func (s *Logger) Errorf(f string, v ...any) { s.l.Error(fmt.Sprintf(f, v...)) }
