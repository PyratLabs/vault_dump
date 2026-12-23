/*
Copyright © 2021 Xan Manning <xan@manning.io>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the copyright holder nor the names of its contributors
    may be used to endorse or promote products derived from this software
    without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
*/
package cmd

// docker run --rm --cap-add=IPC_LOCK -d -p 127.0.0.1:8201:8200 --name=dev-vault vault:1.8.2

import (
	"fmt"
	"runtime"

	core "github.com/PyratLabs/vault_dump/core"
	"github.com/spf13/cobra"
)

var (
	buildDate  string = "unknown"
	gitHash    string = "unknown"
	goCompiler string = runtime.Compiler
	goVersion  string = runtime.Version()
	platform   string = fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	version    string = "development"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:     "vault_dump",
	Short:   "Dump and restore secrets from Hashicorp Vault",
	Version: version, // cobra adds --version / -v on the root command only
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("vault_dump")
		fmt.Println("----------")
		fmt.Printf("  %s\n\n", cmd.Short)
		cmd.Usage()
	},
}

// addPassphraseFlags adds the ways to unlock a private key to a command.
func addPassphraseFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringVarP(&core.KeyPass, "passphrase", "p", "",
		"passphrase for private key (other users can see it in the process list)")

	cmd.PersistentFlags().StringVar(&core.PassFile, "passphrase-file", "",
		"file with the passphrase for private key (default: VAULT_DUMP_PASSPHRASE, or ask)")

	cmd.MarkFlagsMutuallyExclusive("passphrase", "passphrase-file")
}

func Execute() {
	cobra.CheckErr(rootCmd.Execute())
}

func init() {
	rootCmd.SetVersionTemplate(fmt.Sprintf(`vault_dump {{.Version}}
  git-hash:   %s
  build-date: %s
  platform:   %s
  go-version: %s (%s)
  url:        https://github.com/PyratLabs/vault_dump
  created by Xan Manning
`, gitHash, buildDate, platform, goVersion, goCompiler))

	rootCmd.PersistentFlags().BoolVarP(&core.LogFmt, "json", "j",
		false, "print logs in JSON format")

	rootCmd.PersistentFlags().BoolVarP(&core.Debug, "debug", "x",
		false, "enable debug output")
}
