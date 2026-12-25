package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func printSSHAccounts(cfg *Config, p Paths) {
	fmt.Printf("SSH listen: %s  host key: %s\n", cfg.SSHListen, sshHostFingerprint(p))
	for _, a := range cfg.SSHAccounts {
		if a.Kind == "simple" {
			fmt.Printf("  simple   user=%s password=%s\n", a.Username, a.Password)
		} else {
			fmt.Printf("  advanced user=%s (key auth; private key in panel SSH page / dnspanel ssh output)\n", a.Username)
		}
	}
}

func cmdSSH(args []string) {
	p := defaultPaths()
	if len(args) == 0 {
		fatal("usage: dnspanel ssh list|add-simple [user]|add-advanced [user]|remove <user>|enable <user>|disable <user>|regen <user>|output|hostkey")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	addPathFlags(fs, &p)
	fs.Parse(rest)
	cfg := mustLoad(p)
	ensureKeys(p, cfg)
	save := func() {
		if err := saveConfig(p.Config, cfg); err != nil {
			fatal("%v", err)
		}
		// apply live if panel is running
		apiCall(p, cfg, "POST", "/api/service", map[string]string{"name": "ssh", "action": "restart"})
	}
	switch sub {
	case "list":
		printSSHAccounts(cfg, p)
		for _, a := range cfg.SSHAccounts {
			fmt.Printf("  %-10s %-8s enabled=%v expires=%s maxSessions=%d\n", a.Username, a.Kind, a.Enabled, a.Expires, a.maxSessions())
		}
	case "add-simple", "add-advanced":
		user := ""
		if fs.NArg() > 0 {
			user = fs.Arg(0)
		}
		var acct SSHAccount
		if sub == "add-simple" {
			acct = newSimpleAccount("simple", user)
		} else {
			var err error
			acct, err = newAdvancedAccount("advanced", user)
			if err != nil {
				fatal("%v", err)
			}
		}
		if cfg.findSSHAccount(acct.Username) != nil {
			fatal("username %s already exists", acct.Username)
		}
		cfg.SSHAccounts = append(cfg.SSHAccounts, acct)
		save()
		fmt.Println("added", acct.Kind, "account", acct.Username)
		if acct.Kind == "simple" {
			fmt.Println("password:", acct.Password)
		} else {
			fmt.Println("private key (save it now, also in `dnspanel ssh output`):")
			fmt.Print(acct.PrivateKeyPEM)
		}
	case "remove":
		if fs.NArg() < 1 {
			fatal("usage: dnspanel ssh remove <user>")
		}
		var kept []SSHAccount
		for _, a := range cfg.SSHAccounts {
			if a.Username != fs.Arg(0) {
				kept = append(kept, a)
			}
		}
		if len(kept) == len(cfg.SSHAccounts) {
			fatal("no such account %s", fs.Arg(0))
		}
		cfg.SSHAccounts = kept
		save()
		fmt.Println("removed", fs.Arg(0))
	case "enable", "disable":
		if fs.NArg() < 1 {
			fatal("usage: dnspanel ssh %s <user>", sub)
		}
		acct := cfg.findSSHAccount(fs.Arg(0))
		if acct == nil {
			fatal("no such account %s", fs.Arg(0))
		}
		acct.Enabled = sub == "enable"
		save()
		fmt.Println(fs.Arg(0), sub+"d")
	case "regen":
		if fs.NArg() < 1 {
			fatal("usage: dnspanel ssh regen <user>")
		}
		acct := cfg.findSSHAccount(fs.Arg(0))
		if acct == nil {
			fatal("no such account %s", fs.Arg(0))
		}
		if acct.Kind == "simple" {
			acct.Password = randString(24)
			save()
			fmt.Println("new password for", acct.Username+":", acct.Password)
		} else {
			pub, priv, err := genSSHKeypair(acct.Username)
			if err != nil {
				fatal("%v", err)
			}
			acct.PublicKey, acct.PrivateKeyPEM = pub, priv
			save()
			fmt.Println("new private key for", acct.Username+":")
			fmt.Print(priv)
		}
	case "output":
		fmt.Print(buildOutputs(cfg, p).format("ssh"))
	case "hostkey":
		fmt.Println("fingerprint:", sshHostFingerprint(p))
		fmt.Println("known_hosts:", sshKnownHostsLine(cfg, p))
	default:
		fatal("usage: dnspanel ssh list|add-simple [user]|add-advanced [user]|remove <user>|enable <user>|disable <user>|regen <user>|output|hostkey")
	}
}

func cmdUpdate(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	addPathFlags(fs, &p)
	checkOnly := fs.Bool("check", false, "only check, do not install")
	force := fs.Bool("force", false, "allow reinstall/downgrade")
	rootHelper := fs.Bool("root-helper", false, "internal: run as root from dnspanel-update.service")
	fs.Parse(args)
	cfg := mustLoad(p)
	ensureKeys(p, cfg)
	if *rootHelper {
		// Validate the request file: only {"action":"update"} semantics.
		b, err := os.ReadFile(p.updateRequest())
		if err != nil {
			fmt.Println("no update request, nothing to do")
			return
		}
		var req map[string]string
		if json.Unmarshal(b, &req) != nil || req["action"] != "update" {
			fmt.Println("invalid update request, ignoring")
			os.Remove(p.updateRequest())
			return
		}
		os.Remove(p.updateRequest())
		// version/URL derived from GitHub API inside performUpdate
		st, err := performUpdate(cfg, p, false, func(s updateStatus) {
			fmt.Println("update:", s.State, s.Detail)
		})
		_ = st
		if err != nil {
			fmt.Fprintln(os.Stderr, "update failed:", err)
			os.Exit(1)
		}
		return
	}
	st := checkForUpdate(cfg, p, true)
	fmt.Printf("current: %s  latest: %s  available: %v\n", version, st.Latest, st.Available)
	if st.ReleaseURL != "" {
		fmt.Println("release:", st.ReleaseURL)
	}
	if st.Error != "" {
		fmt.Println("check error:", st.Error)
	}
	if *checkOnly {
		return
	}
	if !st.Available && !*force {
		fmt.Println("Already up to date.")
		return
	}
	if os.Geteuid() != 0 {
		// unprivileged: go through the root oneshot if installed
		if _, err := os.Stat("/etc/systemd/system/dnspanel-update.path"); err == nil {
			id, err := requestUpdate(p)
			if err != nil {
				fatal("%v", err)
			}
			fmt.Println("Update requested via updater service (id", id+"). Watching status…")
			deadline := time.Now().Add(10 * time.Minute)
			for time.Now().Before(deadline) {
				s := readUpdateStatus(p)
				fmt.Println(" ", s.State, s.Detail)
				if s.State == "done" || s.State == "failed" {
					if s.State == "failed" {
						os.Exit(1)
					}
					return
				}
				time.Sleep(3 * time.Second)
			}
			fatal("timed out waiting for updater; check: systemctl status dnspanel-update; dnspanel status")
		}
		fmt.Println("Not root and updater service not installed; trying direct update (needs write access to install dir)…")
	}
	_, err := performUpdate(cfg, p, *force, func(s updateStatus) {
		fmt.Println("update:", s.State, s.Detail)
	})
	if err != nil {
		fatal("update failed: %v", err)
	}
	fmt.Println("Update complete. Config/keys/accounts preserved.")
	_ = strings.TrimSpace
}
