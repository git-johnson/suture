package main

import (
	"os"

	"github.com/git-johnson/suture/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
