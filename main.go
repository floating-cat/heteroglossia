package main

import (
	"context"
	"fmt"
	_ "net/http/pprof"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/transport/http_socks"
	"github.com/floating-cat/heteroglossia/transport/router"
	"github.com/floating-cat/heteroglossia/transport/sq_carrier"
	"github.com/floating-cat/heteroglossia/transport/ss_carrier"
	"github.com/floating-cat/heteroglossia/transport/tr_np_carrier"
	"github.com/floating-cat/heteroglossia/util/cli"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/osutil"
	"github.com/floating-cat/heteroglossia/util/updater"
)

const DefaultDomainIPSetRulesDBFileName = "domain-ip-set-rules.db"

func main() {
	args := cli.Parse()
	var ruleDBFilePath = args.RulesDBFile
	if args.ShowInfo || args.ShowPeerTemplates {
		// The connection info and the config templates do not need the rules
		// data, so the rules DB file does not have to exist.
		ruleDBFilePath = ""
	} else if ruleDBFilePath == "" {
		ruleDBFilePath = filepath.Join(filepath.Dir(args.ConfigFile), DefaultDomainIPSetRulesDBFileName)
	}
	config, err := conf.Parse(args.ConfigFile, ruleDBFilePath)
	if err != nil {
		errors.PrintNoStack(err)
		osutil.Exit(1)
	}
	if args.ShowInfo || args.ShowPeerTemplates {
		w := os.Stdout
		if args.ShowInfo {
			cli.PrintInfo(w, args.ConfigFile, config)
		}
		if args.ShowInfo && args.ShowPeerTemplates {
			_, _ = fmt.Fprint(w, "\n=== Config Templates ===\n\n")
		}
		if args.ShowPeerTemplates {
			cli.PrintPeerTemplates(w, args.ConfigFile, config)
		}
		return
	}

	log.SetVerbose(config.Misc.VerboseLog)
	ctx := context.Background()
	if config.Misc.Profiling {
		go func() {
			profilingAddr := netutil.JoinHostPort(netutil.IPv4Localhost, config.Misc.ProfilingPort)
			err := netutil.ListenUnencryptedHTTPAndServe(ctx, profilingAddr, nil)
			if err != nil {
				log.Error("fail to start the profiling server", err)
			}
		}()
	}

	routerClient, err := router.NewClient(config.Routing, config.Outbounds,
		ruleDBFilePath, config.Misc.RulesFileAutoUpdate, config.Misc.TLSKeyLog)
	if err != nil {
		errors.PrintNoStack(err)
		osutil.Exit(1)
	}
	hg := config.Inbounds.Hg
	if hg != nil {
		if hg.TCPPort != nil {
			go func() {
				server := ss_carrier.NewServer(hg, routerClient)
				err := server.ListenAndServe(ctx)
				if err != nil {
					log.Fatal("fail to start the Shadowsocks server", err)
				}
			}()
		}
		fallbackHTTPServer := fallback_http.NewServer(ctx, hg)
		// The TLS and QUIC ports are never empty, so it is not necessary to
		// check them.
		go func() {
			server := tr_np_carrier.NewServer(hg, routerClient, fallbackHTTPServer)
			err := server.ListenAndServe(ctx)
			if err != nil {
				log.Fatal("fail to start the Trojan/NaiveProxy server", err)
			}
		}()
		go func() {
			server := sq_carrier.NewServer(hg, routerClient)
			err := server.ListenAndServe(ctx)
			if err != nil {
				log.Fatal("fail to start the SunnyQUIC server", err)
			}
		}()
	}
	if config.Inbounds.HTTPSOCKS != nil {
		go func() {
			server := http_socks.NewServer(config.Inbounds.HTTPSOCKS, routerClient)
			err := server.ListenAndServe(ctx)
			if err != nil {
				log.Fatal("fail to start the HTTP/SOCKS server", err)
			}
		}()
	}

	if config.Misc.HgBinaryAutoUpdate {
		go updater.StartUpdateCron(func() {
			latestVersion, err := updater.UpdateHgBinary(transport.NewRoutedHTTPClient(routerClient))
			if err != nil {
				log.WarnWithError("fail to update the hg binary", err)
			}
			if latestVersion == "" {
				return
			}

			log.Info("update to the latest hg binary successfully", "version", latestVersion)
			selfRestart()
		})
	}

	select {}
}

func selfRestart() {
	log.Info("trying to start the new hg binary")
	executablePath, err := os.Executable()
	if err != nil {
		log.Error("fail to get the current hg binary executable path", err)
		return
	}
	// Windows does not support 'syscall.Exec', so start the new hg binary as a
	// new process. Then exit, and do not wait for that process.
	if runtime.GOOS == "windows" {
		cmd := exec.Command(executablePath, os.Args[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		netutil.StopAllServerListeners()
		err = cmd.Start()
		if err != nil {
			log.Error("fail to start the new hg binary", errors.WithStack(err))
			osutil.Exit(1)
		}
		osutil.Exit(0)
	}
	err = syscall.Exec(executablePath, os.Args, os.Environ())
	if err != nil {
		log.Error("fail to start the new hg binary", err)
	}
}
