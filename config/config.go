package config

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/pkimetal/pkimetal/logger"

	"github.com/spf13/viper"

	"go.uber.org/zap"
)

// RemoteLinterConfig declares a remote linter: an external endpoint that pkimetal
// sends each artifact to, and whose findings it reports.  See
// doc/linters/remote.md.
type RemoteLinterConfig struct {
	Name          string        `mapstructure:"name"`
	URL           string        `mapstructure:"url"`
	NumGoroutines *int          `mapstructure:"numGoroutines"` // nil = default (1); 0 = disabled.
	Timeout       time.Duration `mapstructure:"timeout"`       // 0 = default.
	Artifacts     []string      `mapstructure:"artifacts"`
	// How the remote linter handles subject public keys.  The defaults (false) suit a linter that cannot parse ML-DSA keys and that does not need the real key.
	ParsesMLDSAKeys   bool                  `mapstructure:"parsesMLDSAKeys"`
	KeyPolicyAgnostic bool                  `mapstructure:"keyPolicyAgnostic"`
	RequiresRealKey   bool                  `mapstructure:"requiresRealKey"`
	ErrorSeverity     string                `mapstructure:"errorSeverity"`
	TimeoutSeverity   string                `mapstructure:"timeoutSeverity"`
	Version           string                `mapstructure:"version"`
	Headers           map[string]string     `mapstructure:"headers"`
	TLS               RemoteLinterTLSConfig `mapstructure:"tls"`
}

// RemoteLinterTLSConfig configures the TLS client used for a remote linter.
type RemoteLinterTLSConfig struct {
	CAFile   string `mapstructure:"caFile"`
	CertFile string `mapstructure:"certFile"`
	KeyFile  string `mapstructure:"keyFile"`
}

type config struct {
	Server struct {
		WebserverPort                  int           `mapstructure:"webserverPort"`
		WebserverPath                  string        `mapstructure:"webserverPath"`
		MonitoringPort                 int           `mapstructure:"monitoringPort"`
		MonitoringAddress              string        `mapstructure:"monitoringAddress"`
		MonitoringPath                 string        `mapstructure:"monitoringPath"`
		EnableDebugEndpoints           bool          `mapstructure:"enableDebugEndpoints"`
		SocketPermissions              os.FileMode   `mapstructure:"socketPermissions"`
		MaxRequestBodySize             int           `mapstructure:"maxRequestBodySize"`
		ReadTimeout                    time.Duration `mapstructure:"readTimeout"`
		IdleTimeout                    time.Duration `mapstructure:"idleTimeout"`
		DisableKeepalive               bool          `mapstructure:"disableKeepalive"`
		RequestTimeout                 time.Duration `mapstructure:"requestTimeout"`
		LivezTimeout                   time.Duration `mapstructure:"livezTimeout"`
		ReadyzTimeout                  time.Duration `mapstructure:"readyzTimeout"`
		ReadyzLinterQueueThresholdPerc int           `mapstructure:"readyzLinterQueueThresholdPerc"`
		RememberBusyTimeout            time.Duration `mapstructure:"rememberBusyTimeout"`
		MetricsTimeout                 time.Duration `mapstructure:"metricsTimeout"`
	}
	Linter struct {
		MaxQueueSize   int           `mapstructure:"maxQueueSize"`
		BackendTimeout time.Duration `mapstructure:"backendTimeout"`
		MaxIntegerBits int           `mapstructure:"maxIntegerBits"`
		Badkeys        struct {
			NumProcesses int    `mapstructure:"numProcesses"`
			PythonDir    string `mapstructure:"pythonDir"`
		}
		Certlint struct {
			NumProcesses int `mapstructure:"numProcesses"`
			RubyDir      string
		}
		Ctlint struct {
			NumGoroutines int `mapstructure:"numGoroutines"`
		}
		Dwklint struct {
			NumGoroutines   int    `mapstructure:"numGoroutines"`
			BlocklistDBPath string `mapstructure:"blocklistDBPath"`
		}
		Ftfy struct {
			NumProcesses int    `mapstructure:"numProcesses"`
			PythonDir    string `mapstructure:"pythonDir"`
		}
		Mtclint struct {
			NumGoroutines int `mapstructure:"numGoroutines"`
		}
		Paranoid struct {
			NumProcesses           int    `mapstructure:"numProcesses"`
			PythonDir              string `mapstructure:"pythonDir"`
			EnableCACertificates   bool   `mapstructure:"enableCACertificates"`
			EnableLeafCertificates bool   `mapstructure:"enableLeafCertificates"`
			EnableCRLs             bool   `mapstructure:"enableCRLs"`
			EnableOCSPResponses    bool   `mapstructure:"enableOCSPResponses"`
		}
		Pkilint struct {
			NumProcesses int    `mapstructure:"numProcesses"`
			PythonDir    string `mapstructure:"pythonDir"`
		}
		Pwnedkeys struct {
			NumGoroutines     int           `mapstructure:"numGoroutines"`
			APIErrorSeverity  string        `mapstructure:"apiErrorSeverity"`
			RateLimitSeverity string        `mapstructure:"rateLimitSeverity"`
			TimeoutSeverity   string        `mapstructure:"timeoutSeverity"`
			HTTPTimeout       time.Duration `mapstructure:"httpTimeout"`
		}
		RemoteLinters []RemoteLinterConfig `mapstructure:"remoteLinters"`
		Rocacheck     struct {
			NumGoroutines int `mapstructure:"numGoroutines"`
		}
		Section7 struct {
			NumGoroutines int    `mapstructure:"numGoroutines"`
			ProfilesDir   string `mapstructure:"profilesDir"`
		}
		X509lint struct {
			NumGoroutines int `mapstructure:"numGoroutines"`
		}
		Zlint struct {
			NumGoroutines int `mapstructure:"numGoroutines"`
		}
	}
	Response struct {
		DefaultFormat   string `mapstructure:"defaultFormat"`
		JsonPrettyPrint bool   `mapstructure:"jsonPrettyPrint"`
	}
	Logging struct {
		IsDevelopment      bool   `mapstructure:"isDevelopment"`
		Level              string `mapstructure:"level"`
		SamplingInitial    int    `mapstructure:"samplingInitial"`
		SamplingThereafter int    `mapstructure:"samplingThereafter"`
	}
}

type ResponseFormat int

const (
	RESPONSEFORMAT_HTML ResponseFormat = iota
	RESPONSEFORMAT_JSON
	RESPONSEFORMAT_TEXT
)

var (
	ApplicationName       string
	ApplicationNamespace  string
	Config                config
	DefaultResponseFormat = RESPONSEFORMAT_JSON

	// Automatically populated by the build system (see Makefile / Dockerfile).
	BuildTimestamp                              string
	Vcs, VcsModified, VcsRevision, VcsTimestamp string
	PkimetalVersion                             string
)

func init() {
	// Determine the application name and namespace.
	if path, err := os.Executable(); err != nil {
		panic(err)
	} else {
		ApplicationName = path[strings.LastIndex(path, "/")+1:]
		ApplicationNamespace = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(ApplicationName, "-", ""), "_", ""))
	}

	// Initialize Viper and Logger.
	if err := initViper(); err != nil {
		panic(err)
	} else if err = logger.InitLogger(Config.Logging.IsDevelopment, Config.Logging.Level, Config.Logging.SamplingInitial, Config.Logging.SamplingThereafter); err != nil {
		panic(err)
	}

	// Check the default response format.
	if DefaultResponseFormat = ParseResponseFormat(Config.Response.DefaultFormat); DefaultResponseFormat == -1 {
		panic(fmt.Sprintf("Invalid default response format: %s", Config.Response.DefaultFormat))
	}

	// Log build information.
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, bs := range bi.Settings {
			switch bs.Key {
			case "vcs":
				Vcs = bs.Value
			case "vcs.modified":
				VcsModified = bs.Value
			case "vcs.revision":
				VcsRevision = bs.Value
			case "vcs.time":
				VcsTimestamp = bs.Value
			}
		}
		logger.Logger.Info("Build information", zap.String("build_timestamp", BuildTimestamp), zap.String("vcs", Vcs), zap.String("vcs_modified", VcsModified), zap.String("vcs_revision", VcsRevision), zap.String("vcs_timestamp", VcsTimestamp))
	}

	if PkimetalVersion == "" {
		PkimetalVersion = VcsRevision
	}

	// Log RLIMIT_NOFILE soft and hard limits.
	var rlimit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlimit); err != nil {
		logger.Logger.Error("Getrlimit(RLIMIT_NOFILE) error", zap.Error(err))
	} else {
		logger.Logger.Info("Resource limits", zap.Uint64("rlimit_nofile_soft", rlimit.Cur), zap.Uint64("rlimit_nofile_hard", rlimit.Max), zap.String("gomemlimit", os.Getenv("GOMEMLIMIT")))
	}
}

func initViper() error {
	// Search these paths in order when no explicit config file is selected.
	viper.SetConfigName("config.yaml")
	viper.SetConfigType("yaml")
	viper.AddConfigPath("/config")  // /config/config.yaml
	viper.AddConfigPath("./config") // ./config/config.yaml
	viper.AddConfigPath(".")        // ./config.yaml

	// Setup Viper to also look at environment variables.
	viper.SetEnvPrefix(ApplicationNamespace)
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_")) // fix for nested struct references https://github.com/spf13/viper/issues/160#issuecomment-189551355
	viper.AutomaticEnv()

	// Enable environment variables to be unmarshalled to slices (https://stackoverflow.com/a/43241844).
	viper.SetTypeByDefaultValue(true)

	// Set defaults for all values in-order to use env config for all options.
	viper.SetDefault("server.webserverPort", 8080)
	viper.SetDefault("server.monitoringPort", 8081)
	viper.SetDefault("server.monitoringAddress", "")
	viper.SetDefault("server.enableDebugEndpoints", false)
	viper.SetDefault("server.socketPermissions", 0o600)
	viper.SetDefault("server.maxRequestBodySize", 10*1024*1024) // 10 MiB.
	viper.SetDefault("server.readTimeout", 30*time.Second)
	viper.SetDefault("server.idleTimeout", 30*time.Second)
	viper.SetDefault("server.disableKeepalive", false)
	viper.SetDefault("server.requestTimeout", 30*time.Second)
	viper.SetDefault("server.livezTimeout", 500*time.Millisecond)
	viper.SetDefault("server.readyzTimeout", 500*time.Millisecond)
	viper.SetDefault("server.readyzLinterQueueThresholdPerc", 90)
	viper.SetDefault("server.rememberBusyTimeout", 5*time.Second)
	viper.SetDefault("server.metricsTimeout", 8*time.Second)
	viper.SetDefault("linter.maxQueueSize", 8192)
	viper.SetDefault("linter.backendTimeout", 30*time.Second)
	viper.SetDefault("linter.maxIntegerBits", 16384) // Reject inputs containing larger INTEGERs (e.g. RSA moduli); 0 disables.
	viper.SetDefault("linter.badkeys.numProcesses", 1)
	viper.SetDefault("linter.badkeys.pythonDir", "autodetect")
	viper.SetDefault("linter.certlint.numProcesses", 1)
	viper.SetDefault("linter.certlint.rubyDir", "autodetect")
	viper.SetDefault("linter.ctlint.numGoroutines", 1)
	viper.SetDefault("linter.dwklint.numGoroutines", 1)
	viper.SetDefault("linter.dwklint.blocklistDBPath", "")
	viper.SetDefault("linter.ftfy.numProcesses", 1)
	viper.SetDefault("linter.ftfy.pythonDir", "autodetect")
	viper.SetDefault("linter.mtclint.numGoroutines", 1)
	viper.SetDefault("linter.paranoid.numProcesses", 1)
	viper.SetDefault("linter.paranoid.pythonDir", "autodetect")
	viper.SetDefault("linter.paranoid.enableCACertificates", true)
	viper.SetDefault("linter.paranoid.enableLeafCertificates", false)
	viper.SetDefault("linter.paranoid.enableCRLs", false)
	viper.SetDefault("linter.paranoid.enableOCSPResponses", false)
	viper.SetDefault("linter.pkilint.numProcesses", 1)
	viper.SetDefault("linter.pkilint.pythonDir", "autodetect")
	viper.SetDefault("linter.pwnedkeys.numGoroutines", 0)
	viper.SetDefault("linter.pwnedkeys.apiErrorSeverity", "bug")
	viper.SetDefault("linter.pwnedkeys.rateLimitSeverity", "notice")
	viper.SetDefault("linter.pwnedkeys.timeoutSeverity", "notice")
	viper.SetDefault("linter.pwnedkeys.httpTimeout", 5*time.Second)
	viper.SetDefault("linter.rocacheck.numGoroutines", 1)
	viper.SetDefault("linter.section7.numGoroutines", 0)
	viper.SetDefault("linter.section7.profilesDir", "")
	viper.SetDefault("linter.x509lint.numGoroutines", 1)
	viper.SetDefault("linter.zlint.numGoroutines", 1)
	viper.SetDefault("response.defaultFormat", "json")
	viper.SetDefault("response.jsonPrettyPrint", false)
	viper.SetDefault("logging.isDevelopment", false)
	viper.SetDefault("logging.level", "")
	viper.SetDefault("logging.samplingInitial", math.MaxInt)    // When both of these are set to MaxInt, sampling is disabled.
	viper.SetDefault("logging.samplingThereafter", math.MaxInt) // See https://pkg.go.dev/go.uber.org/zap/zapcore#NewSamplerWithOptions for more information.

	configFileEnv := strings.ToUpper(ApplicationNamespace) + "_CONFIG_FILE"
	if configFile, specified := os.LookupEnv(configFileEnv); specified {
		if configFile == "" {
			return fmt.Errorf("%s must not be empty", configFileEnv)
		}
		viper.SetConfigFile(configFile)
		if err := viper.ReadInConfig(); err != nil {
			return fmt.Errorf("reading config file %q: %w", configFile, err)
		}
	} else {
		_ = viper.ReadInConfig() // Preserve optional default-file behavior.
	}

	return viper.Unmarshal(&Config)
}

func ParseResponseFormat(format string) ResponseFormat {
	switch strings.ToLower(format) {
	case "html":
		return RESPONSEFORMAT_HTML
	case "json":
		return RESPONSEFORMAT_JSON
	case "text":
		return RESPONSEFORMAT_TEXT
	default:
		return -1
	}
}
