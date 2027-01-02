package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/mbevc1/paddock/internal/applaunch"
	"github.com/mbevc1/paddock/internal/system"
	"github.com/mbevc1/paddock/internal/validate"
)

// runApp starts or checks an app vhost's program. Its unit and the agent run it as the vhost's
// own user in the vhost's sandbox; it refuses root.
func runApp(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	usage := errors.New("usage: paddock app run|check [flags]")
	about := "Start or check an app vhost's program. The vhost's unit and the agent run it as the vhost's user in its sandbox."
	if wantsHelp(args) {
		if err := groupHelp(stdout, usage, about); err != nil {
			return err
		}
		return flag.ErrHelp
	}
	if os.Geteuid() == 0 {
		return errors.New("refusing to run as root; a vhost's unit and the agent run this as the vhost's user")
	}
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "run":
		fs := newFlags("app run", "paddock app run -port PORT -- PROGRAM [ARGUMENT...]", about, stderr)
		port := fs.Int("port", 0, "the one TCP port the program may listen on")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := validate.AppPort(*port); err != nil {
			return err
		}
		return applaunch.Run(*port, fs.Args(), os.Environ())
	case "check":
		fs := newFlags("app check", "paddock app check -dir DIR -program PROGRAM", about, stderr)
		dir := fs.String("dir", "", "the folder the program is in")
		program := fs.String("program", "", "the program, relative to -dir")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || fs.NArg() > 0 {
			return usage
		}
		if err := validate.AppProgram(*program); err != nil {
			return err
		}
		res, err := applaunch.Inspect(ctx, system.Exec{}, *dir, *program)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	}
	return usage
}
