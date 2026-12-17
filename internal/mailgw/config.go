package mailgw

import (
	"encoding/json"
	"fmt"
	"os"
)

// Relay is the SMTP relay the gateway sends through.
type Relay struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TLS      string `json:"tls"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	HeloName string `json:"helo_name,omitempty"`
}

// Owner holds one owner's sending limits.
type Owner struct {
	ID      int64 `json:"id"`
	PerHour int   `json:"per_hour"`
	PerDay  int   `json:"per_day"`
}

// Config is what the agent writes for the gateway. A nil Relay leaves messages waiting.
type Config struct {
	Relay         *Relay  `json:"relay,omitempty"`
	Sites         []Site  `json:"sites"`
	Owners        []Owner `json:"owners"`
	Limits        Limits  `json:"limits"`
	MaxQueued     int     `json:"max_queued"`
	RetentionDays int     `json:"retention_days"`
}

// LoadConfig reads the gateway's configuration.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from the gateway's flags.
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// SiteByUID returns the site whose Linux user has uid.
func (c Config) SiteByUID(uid uint32) (Site, bool) {
	for _, s := range c.Sites {
		if s.UID == uid {
			return s, true
		}
	}
	return Site{}, false
}

// SiteByID returns the site with the vhost ID id.
func (c Config) SiteByID(id string) (Site, bool) {
	for _, s := range c.Sites {
		if s.ID == id {
			return s, true
		}
	}
	return Site{}, false
}

// Owner returns an owner's limits; an owner the agent did not list may send nothing.
func (c Config) Owner(id int64) Owner {
	for _, o := range c.Owners {
		if o.ID == id {
			return o
		}
	}
	return Owner{ID: id}
}

// Where the gateway and sendmail meet, and where the gateway keeps its configuration and data.
const (
	ConfigPath   = "/etc/paddock/mailgw.json"
	SocketPath   = "/run/paddock/mail/gateway.sock"
	DBPath       = "/var/lib/paddock/mail/mail.db"
	SendmailPath = "/usr/libexec/paddock/sendmail"
)
