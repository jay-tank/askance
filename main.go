// Command askance — a zero-config, cross-language static gate for OWASP LLM02
// (Insecure Output Handling): it flags code that treats an LLM's response as
// trusted and pipes it into a dangerous sink (exec/SQL/innerHTML/path/deser),
// and points you at the fix.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jay-tank/askance/sink"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	path := "."
	asJSON := false
	color := true
	strict := false

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			printHelp()
			return 0
		case "--version":
			fmt.Println("askance " + version)
			return 0
		case "--json":
			asJSON = true
		case "--no-color":
			color = false
		case "--strict":
			strict = true
		default:
			if len(args[i]) > 0 && args[i][0] == '-' {
				fmt.Fprintf(os.Stderr, "error: unknown flag %q\n", args[i])
				return 2
			}
			path = args[i]
		}
	}

	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(os.Stderr, "error: path not found: %s\n", path)
		return 2
	}

	ignores := sink.LoadIgnores(filepath.Join(path, ".askanceignore"))
	findings, err := sink.Scan(path, ignores)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	if asJSON {
		fmt.Println(sink.ToJSON(findings))
	} else {
		fmt.Print(sink.RenderText(findings, color))
	}

	if sink.HasBlocker(findings) {
		return 1
	}
	if strict && len(findings) > 0 {
		return 1
	}
	return 0
}

func printHelp() {
	fmt.Print(`askance — gate for insecure handling of LLM output (OWASP LLM02)

USAGE:
  askance [path] [flags]

  path            file or directory to scan (default: ".")

FLAGS:
  --strict        treat warnings (AO002) as failures too (exit 1)
  --json          machine-readable output
  --no-color      disable colored output
  --version       print version
  -h, --help      show this help

EXIT CODES:
  0  no insecure LLM-output handling found
  1  an LLM value reaching a dangerous sink (AO001), or any finding under --strict
  2  usage error

Ignore paths with a .askanceignore file (one path-substring per line), or add
an "askance:ignore" comment on a sink's line to skip that line.
`)
}
