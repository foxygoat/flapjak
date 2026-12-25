// Command flapjak is a very lightweight (featherweight) LDAP server that
// serves static records read-only.
//
//	Usage: flapjak --entries=STRING [flags]
//
//	flapjak is a simple server of static LDAP records.
//
//	Flags:
//	  -h, --help                       Show context-sensitive help.
//	      --entries=STRING             Name of jsonnet file containing LDAP entries
//	  -J, --jpath=dir                  Add a library search dir
//	      --max-stack=500              Number of allowed stack frames of jsonnet VM
//	      --max-trace=20               Maximum number of stack frames output on
//	                                   error
//	  -V, --ext-str=var[=str]          Set extVar string (str from env if omitted)
//	      --ext-str-file=var[=filename]
//	                                   Set extVar string from a file (filename from
//	                                   env if omitted)
//	      --ext-code=var[=code]        Set extVar code (code from env if omitted)
//	      --ext-code-file=var[=filename]
//	                                   Set extVar code from a file (filename from
//	                                   env if omitted)
//	  -A, --tla-str=var[=str]          Set top-level arg string (str from env if
//	                                   omitted)
//	      --tla-str-file=var[=filename]
//	                                   Set top-level arg string from a file
//	                                   (filename from env if omitted)
//	      --tla-code=var[=code]        Set top-level arg code (code from env if
//	                                   omitted)
//	      --tla-code-file=var[=filename]
//	                                   Set top-level arg code from a file (filename
//	                                   from env if omitted)
//	      --listen=":10389"            LDAP listen address, empty to disable
//	      --listen-tls=STRING          LDAPS listen address, empty to disable
//	      --tls-cert=STRING            TLS certificate file, also enables StartTLS
//	      --tls-key=STRING             TLS private key file
//	      --tls-client-ca=FILE         CA certificate files for verifying client
//	                                   certificates
//	      --tls-require-client-cert    Refuse TLS connections without a client
//	                                   certificate
//	      --idle-timeout=15m           Idle timeout (0 to disable)
//	      --write-timeout=30s          Write timeout (0 to disable)
//	      --log-level="info"           Log messages of level and higher
//	                                   (debug,info,warn,error)
//	      --log-format="default"       Log output format (default,json,text)
//	      --version                    Print program version
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	jnxkong "foxygo.at/jsonnext/kong"
	"github.com/alecthomas/kong"
)

var version string = "v0.0.0" // overridden in Makefile with `git describe` output.

const description = `
flapjak is a simple server of static LDAP records.
`

type CLI struct {
	Entries string           `required:"" help:"Name of jsonnet file containing LDAP entries"`
	Jnx     jnxkong.Config   `embed:""`
	Server  ServerConfig     `embed:""`
	Log     LogFlags         `embed:"" prefix:"log-"`
	Version kong.VersionFlag `help:"Print program version"`
}

func main() {
	cli := &CLI{
		Jnx: *jnxkong.NewConfig(),
	}
	kctx := kong.Parse(cli,
		kong.Description(description),
		kong.Vars{"version": version},
	)
	err := kctx.Run(cli)
	kctx.FatalIfErrorf(err)
}

func (cli *CLI) Run() error {
	// Shut down cleanly on SIGINT and SIGTERM so that in-flight
	// operations get a chance to finish.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Hand the signal back once the first one arrives, so a second Ctrl-C
	// kills the process rather than being swallowed by the grace period.
	go func() {
		<-ctx.Done()
		stop()
	}()

	vm := cli.Jnx.MakeVM("FLAPJAK_PATH")
	jsonEntries, err := vm.EvaluateFile(cli.Entries)
	if err != nil {
		return fmt.Errorf("could not read entries: %w", err)
	}
	slog.Info("Loading entries", "filename", cli.Entries)
	entries, err := ReadJSON(strings.NewReader(jsonEntries))
	if err != nil {
		return fmt.Errorf("could not load entries: %w", err)
	}

	db := NewDB()
	if err := db.AddEntries(entries); err != nil {
		return fmt.Errorf("could not add entries to db: %w", err)
	}

	slog.Info("Entries loaded", "count", len(entries))

	server, err := NewServer(db, cli.Server)
	if err != nil {
		return err
	}
	return server.Run(ctx)
}
