package cmd

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ProtonMail/gopenpgp/v2/constants"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	auth "github.com/PyratLabs/vault_dump/auth"
	core "github.com/PyratLabs/vault_dump/core"
	"github.com/spf13/cobra"
)

// inspectCmd represents the inspect command
var inspectCmd = &cobra.Command{
	Use:   "inspect",
	Short: "Check a dump and list what is in it, without using Vault",
	Run: func(cmd *cobra.Command, args []string) {
		runInspect()
	},
}

func init() {
	rootCmd.AddCommand(inspectCmd)

	inspectCmd.PersistentFlags().StringSliceVarP(&core.KeyFile, "key", "k",
		nil, "gpg or age key file to use (private key required for decryption)")

	inspectCmd.PersistentFlags().StringVarP(&core.InFile, "file", "f",
		"", "dump file to inspect, - for stdin")

	addPassphraseFlags(inspectCmd)

	inspectCmd.PersistentFlags().StringVar(&core.VerifyKey, "verify-key", "",
		"gpg public key the dump must be signed with, also for age (see dump --sign-key)")

	inspectCmd.PersistentFlags().StringArrayVar(&core.Paths, "path", nil, core.PathUsage)
}

// printableList is for the values of --path.
func printableList(paths []string) string {
	var out []string
	for _, p := range paths {
		out = append(out, printable(p))
	}
	return strings.Join(out, ", ")
}

func runInspect() {
	core.Logger = core.CreateLogger("vault_dump", core.Debug, core.LogFmt)

	dump, unverified := openDump()
	if dump.Timestamp == 0 { // every dump has one
		core.Logger.Error("the file decrypts, but it is not a dump made by vault_dump", "file", core.InFile)
		os.Exit(1)
	}
	writeReport(os.Stdout, dump, signatureText(unverified))
}

func signatureText(unverified *crypto.SignatureVerificationError) string {
	switch {
	case unverified == nil && core.VerifyKey == "":
		return "valid, made with the key in --key"
	case unverified == nil:
		return "valid"
	case unverified.Status == constants.SIGNATURE_NOT_SIGNED:
		return "not signed"
	case unverified.Status == constants.SIGNATURE_NO_VERIFIER:
		return "not checked, use --verify-key with the public key of the signer"
	default:
		return "failed: " + unverified.Message
	}
}

// writeReport lists the paths in a dump, never the content of a secret.
func writeReport(w io.Writer, dump core.VaultDump, signature string) {
	secrets, keys := 0, 0
	var list strings.Builder
	slices.SortFunc(dump.Mounts, func(a, b core.MountDump) int { return strings.Compare(a.Mount, b.Mount) })
	for _, m := range dump.Mounts {
		var paths []string
		var info string
		if m.Type == "transit" {
			backups := 0
			for _, p := range m.Paths {
				line := printable(m.Mount + p.Path)
				if len(p.Secrets) > 0 {
					backups++
				} else { // dumps made up to v0.5.0 list these
					line += " (no backup in this dump)"
				}
				paths = append(paths, line)
			}
			keys += backups
			info = "transit, " + count(backups, "transit key")
		} else {
			for _, p := range m.Paths {
				paths = append(paths, printable(p.Path))
			}
			secrets += len(m.Paths)
			info = fmt.Sprintf("%s v%d, %s", printable(m.Type), m.Version, count(len(m.Paths), "secret"))
		}
		fmt.Fprintf(&list, "%s (%s)\n", printable(m.Mount), info)
		writePaths(&list, paths)
	}

	fmt.Fprintf(w, "Created:    %s\n", time.Unix(dump.Timestamp, 0).UTC().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(w, "Vault:      %s\n", printable(dump.Address))
	fmt.Fprintf(w, "Signature:  %s\n", signature)
	if len(dump.Only) > 0 { // a partial dump, not a full backup
		fmt.Fprintf(w, "Only:       %s\n", printableList(dump.Only))
	}
	if len(core.Paths) > 0 {
		fmt.Fprintf(w, "Showing:    %s\n", printableList(core.Paths))
	}
	fmt.Fprintf(w, "Contents:   %s, %s, %s", count(len(dump.Mounts), "mount"), count(secrets, "secret"), count(keys, "transit key"))
	if n := len(dump.Auth); n > 0 {
		fmt.Fprintf(w, ", %s", count(n, "login method"))
	}
	if n := len(dump.Policies); n == 1 {
		fmt.Fprint(w, ", 1 policy")
	} else if n > 1 {
		fmt.Fprintf(w, ", %d policies", n)
	}
	for _, m := range dump.Auth {
		var paths []string
		for _, p := range m.Paths {
			paths = append(paths, printable(p.Path))
		}
		fmt.Fprintf(&list, "%s (%s, %s)\n", printable(m.Mount), printable(m.Type), count(auth.CountRoles([]core.MountDump{m}), "role"))
		writePaths(&list, paths)
	}
	if dump.Auth == nil && dump.Skipped != nil && len(dump.Only) == 0 && len(core.Paths) == 0 && !slices.Contains(dump.Skipped, core.AuthPath) {
		dump.Skipped = append(dump.Skipped, core.AuthPath+" (the dump was made with v0.11.1 or older)")
	}
	if len(dump.Policies) > 0 {
		var paths []string
		for _, p := range dump.Policies {
			paths = append(paths, printable(core.PolicyPath+p.Name))
		}
		fmt.Fprintf(&list, "policies (%d)\n", len(paths))
		writePaths(&list, paths)
	} else if dump.Skipped != nil && len(dump.Only) == 0 && len(core.Paths) == 0 && !slices.Contains(dump.Skipped, core.PolicyPath) {
		// every Vault has policies, so this dump was made before they were included
		dump.Skipped = append(dump.Skipped, core.PolicyPath+" (the dump was made with v0.8.0 or older)")
	}
	fmt.Fprintf(w, "\n\n%s\nNot in this dump:", list.String())
	switch {
	case dump.Skipped == nil:
		fmt.Fprintln(w, " not recorded, the dump was made with v0.6.0 or older")
	case len(dump.Skipped) == 0:
		fmt.Fprintln(w, " nothing was skipped")
	default:
		fmt.Fprintln(w)
		var paths []string
		for _, p := range dump.Skipped {
			paths = append(paths, printable(p))
		}
		writePaths(w, paths)
	}
}

func writePaths(w io.Writer, paths []string) {
	slices.Sort(paths)
	for _, p := range paths {
		fmt.Fprintf(w, "  %s\n", p)
	}
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// printable quotes text with control characters: anyone with your public key can
// make a dump, and its paths must not be able to control your terminal.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}
