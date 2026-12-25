// sage-vectors generates and checks the test vectors of the SAGE specification
// that this code implements, 0.9.0-draft.1.1, published in sage-spec v1/vectors.
//
//	sage-vectors check -dir ../sage-spec/v1/vectors   # check this implementation against them
//	sage-vectors gen   -dir ../sage-spec/v1/vectors   # write every suite again
//	sage-vectors list                                 # print suites and vector names
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/vectors/suites"
	"github.com/sage-x-project/sage/pkg/version"
)

const usage = "usage: sage-vectors <check|gen> -dir DIR, or sage-vectors <list|version>"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns the exit status: 1 for a failure and 2 for a wrong command line.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "directory with one JSON file per suite, for check and gen")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	command, ok := map[string]func(io.Writer, *vectors.Runner, string) error{
		"check": check, "gen": generate, "list": list, "version": printVersion,
	}[args[0]]
	needsDir := args[0] == "check" || args[0] == "gen"
	if !ok || flags.NArg() > 0 || needsDir != (*dir != "") {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	runner, err := suites.NewRunner()
	if err == nil {
		err = command(stdout, runner, *dir)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func check(out io.Writer, runner *vectors.Runner, dir string) error {
	if err := runner.Check(os.DirFS(dir)); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	_, err := fmt.Fprintf(out, "ok: %d vectors in %d suites hold (spec %s)\n", runner.Count(), len(runner.Suites()), core.V0_9_0_Draft1_1)
	return err
}

// generate keeps the random outputs that the directory already has. A symbolic
// link that is absolute or leads out of the directory is refused before
// anything is written; a hard link is not noticed.
func generate(out io.Writer, runner *vectors.Runner, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	files, err := runner.Generate(root.FS())
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	for _, suite := range runner.Suites() { // always in the same order
		name := vectors.FileName(suite.Name)
		if err := root.WriteFile(name, files[name], 0o644); err != nil { // the vectors are public
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	_, err = fmt.Fprintf(out, "wrote %d files to %s (spec %s)\n", len(files), dir, core.V0_9_0_Draft1_1)
	return err
}

func list(out io.Writer, runner *vectors.Runner, _ string) error {
	for _, suite := range runner.Suites() {
		if _, err := fmt.Fprintln(out, suite.Name); err != nil {
			return err
		}
		for _, c := range suite.Cases {
			if _, err := fmt.Fprintf(out, "  %-32s %s\n", c.Name, c.Mode); err != nil {
				return err
			}
		}
	}
	return nil
}

func printVersion(out io.Writer, _ *vectors.Runner, _ string) error {
	_, err := fmt.Fprintf(out, "sage-vectors %s (spec %s)\n", version.Version, core.V0_9_0_Draft1_1)
	return err
}
