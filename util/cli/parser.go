package cli

import (
	"flag"
	"fmt"
	"os"

	"github.com/floating-cat/heteroglossia/util/osutil"
)

func Parse() Args {
	fs := flag.NewFlagSet(appName, flag.ExitOnError)
	var rulesDBFile string
	fs.StringVar(&rulesDBFile, "database", "", "")
	fs.StringVar(&rulesDBFile, "db", "", "")
	var showInfo bool
	fs.BoolVar(&showInfo, "info", false, "")
	fs.BoolVar(&showInfo, "i", false, "")
	var showPeerTemplates bool
	fs.BoolVar(&showPeerTemplates, "peer-templates", false, "")
	fs.BoolVar(&showPeerTemplates, "p", false, "")
	var showVersion bool
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "v", false, "")
	fs.Usage = func() {
		usage := fmt.Sprintf(`%v
Usage: %[2]v CONFIG_FILE
       %[2]v --database DB_FILE CONFIG_FILE
       %[2]v --info CONFIG_FILE
       %[2]v --peer-templates CONFIG_FILE

Positional argument:
  CONFIG_FILE              config file to use

Options:
  -db, --database DB_FILE  domain & IP set rules database file to use
  -h, --help               display this help and exit
  -i, --info               display connection info of CONFIG_FILE and exit
  -p, --peer-templates     display peer config templates of CONFIG_FILE and exit
  -v, --version            display version and exit`, appName+"(hg) "+Version, appName)
		_, _ = fmt.Fprintln(fs.Output(), usage)
	}

	_ = fs.Parse(os.Args[1:])
	if showVersion {
		fmt.Println(appName + "(hg) " + Version)
		osutil.Exit(0)
	}

	if len(fs.Args()) == 0 {
		if fs.NFlag() == 0 {
			fs.Usage()
			osutil.Exit(0)
		}
		// The user gave flags such as -i or -db without CONFIG_FILE. Report
		// this as a usage error with exit code 2. flag.ExitOnError uses the
		// same exit code.
		_, _ = fmt.Fprintln(fs.Output(), "missing CONFIG_FILE")
		fs.Usage()
		osutil.Exit(2)
	}
	return Args{ConfigFile: fs.Arg(0), RulesDBFile: rulesDBFile, ShowInfo: showInfo, ShowPeerTemplates: showPeerTemplates}
}

type Args struct {
	ConfigFile  string
	RulesDBFile string
	// ShowInfo reports whether to print ConfigFile's connection info and exit.
	ShowInfo bool
	// ShowPeerTemplates reports whether to print the config templates for the
	// other end of each connection in ConfigFile and exit.
	ShowPeerTemplates bool
}

const appName = "heteroglossia"

// Version must be a variable, so that -ldflags can set it.
var Version = "(unknown version)" // without the v prefix
