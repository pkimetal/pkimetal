package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func TestInitViperExplicitConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(path, []byte("linter:\n  zlint:\n    numGoroutines: 3\n  remoteLinters:\n    - name: example\n      url: http://localhost:8000/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("linter:\n  zlint:\n    numGoroutines: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	originalConfig := Config
	t.Cleanup(func() {
		viper.Reset()
		Config = originalConfig
	})
	configFileEnv := strings.ToUpper(ApplicationNamespace) + "_CONFIG_FILE"
	zlintEnv := strings.ReplaceAll(strings.ToUpper(ApplicationNamespace), ".", "_") + "_LINTER_ZLINT_NUMGOROUTINES"

	t.Run("loads selected file", func(t *testing.T) {
		viper.Reset()
		t.Setenv(configFileEnv, "custom.yaml")
		t.Setenv(zlintEnv, "")
		if err := initViper(); err != nil {
			t.Fatal(err)
		}
		if Config.Linter.Zlint.NumGoroutines != 3 || len(Config.Linter.RemoteLinters) != 1 || Config.Linter.RemoteLinters[0].Name != "example" {
			t.Fatalf("selected file was not loaded: %+v", Config.Linter)
		}
	})

	t.Run("default lookup", func(t *testing.T) {
		viper.Reset()
		t.Setenv(configFileEnv, "")
		if err := os.Unsetenv(configFileEnv); err != nil {
			t.Fatal(err)
		}
		t.Setenv(zlintEnv, "")
		if err := initViper(); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(viper.ConfigFileUsed(), "/config/") {
			t.Skip("an existing /config file takes precedence")
		}
		if got := Config.Linter.Zlint.NumGoroutines; got != 7 {
			t.Fatalf("got %d goroutines, want 7 from default config.yaml", got)
		}
	})

	t.Run("environment overrides file", func(t *testing.T) {
		viper.Reset()
		t.Setenv(configFileEnv, path)
		t.Setenv(zlintEnv, "5")
		if err := initViper(); err != nil {
			t.Fatal(err)
		}
		if got := Config.Linter.Zlint.NumGoroutines; got != 5 {
			t.Fatalf("got %d goroutines, want 5", got)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		viper.Reset()
		missing := filepath.Join(dir, "missing.yaml")
		t.Setenv(configFileEnv, missing)
		if err := initViper(); err == nil || !strings.Contains(err.Error(), missing) {
			t.Fatalf("got error %v, want error naming missing file", err)
		}
	})

	t.Run("invalid YAML", func(t *testing.T) {
		viper.Reset()
		invalid := filepath.Join(dir, "invalid.yaml")
		if err := os.WriteFile(invalid, []byte("linter: [\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(configFileEnv, invalid)
		if err := initViper(); err == nil || !strings.Contains(err.Error(), invalid) {
			t.Fatalf("got error %v, want error naming invalid file", err)
		}
	})

	t.Run("empty path", func(t *testing.T) {
		viper.Reset()
		t.Setenv(configFileEnv, "")
		if err := initViper(); err == nil || !strings.Contains(err.Error(), configFileEnv) {
			t.Fatalf("got error %v, want error naming empty environment variable", err)
		}
	})
}

func TestRemoteLintersUnmarshalFromYAML(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader(`
linter:
  remoteLinters:
    - name: mylinter
      url: https://mylinter.example/lint
      numGoroutines: 2
      timeout: 7s
      artifacts: [certificate, crl]
      errorSeverity: error
      timeoutSeverity: warning
      version: 1.0.0
      headers:
        Authorization: Bearer abc123
      tls:
        caFile: /config/ca.pem
        certFile: /config/client.pem
        keyFile: /config/client.key
    - name: minimal
      url: http://minimal:8000/
    - name: disabled
      url: http://disabled:8000/
      numGoroutines: 0
`)); err != nil {
		t.Fatalf("reading YAML: %v", err)
	}

	var c config
	if err := v.Unmarshal(&c); err != nil {
		t.Fatalf("unmarshalling: %v", err)
	}
	if len(c.Linter.RemoteLinters) != 3 {
		t.Fatalf("got %d remote linters, want 3: %+v", len(c.Linter.RemoteLinters), c.Linter.RemoteLinters)
	}

	two := 2
	want := RemoteLinterConfig{
		Name:            "mylinter",
		URL:             "https://mylinter.example/lint",
		NumGoroutines:   &two,
		Timeout:         7 * time.Second,
		Artifacts:       []string{"certificate", "crl"},
		ErrorSeverity:   "error",
		TimeoutSeverity: "warning",
		Version:         "1.0.0",
		Headers:         map[string]string{"authorization": "Bearer abc123"}, // viper lowercases map keys.
		TLS:             RemoteLinterTLSConfig{CAFile: "/config/ca.pem", CertFile: "/config/client.pem", KeyFile: "/config/client.key"},
	}
	if got := c.Linter.RemoteLinters[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("full entry:\ngot  %+v\nwant %+v", got, want)
	}

	minimal := c.Linter.RemoteLinters[1]
	if minimal.Name != "minimal" || minimal.URL != "http://minimal:8000/" || minimal.NumGoroutines != nil ||
		minimal.Timeout != 0 || len(minimal.Artifacts) != 0 || len(minimal.Headers) != 0 || minimal.TLS != (RemoteLinterTLSConfig{}) {
		t.Errorf("minimal entry: got %+v", minimal)
	}

	if disabled := c.Linter.RemoteLinters[2]; disabled.NumGoroutines == nil || *disabled.NumGoroutines != 0 {
		t.Errorf("disabled entry: numGoroutines should be an explicit 0, got %v", disabled.NumGoroutines)
	}
}
