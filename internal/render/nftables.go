package render

import (
	"fmt"

	"github.com/mbevc1/paddock/internal/validate"
)

// NFTablesPath holds Paddock's firewall rules, which paddock-nft.service loads.
const NFTablesPath = "/etc/paddock/nftables.conf"

// MailCounters names the set that counts connections per vhost UID and mail port.
const MailCounters = "mail_out"

// NFTables renders Paddock's firewall rules. Sites and owner accounts reach mail only through
// the gateway's socket, so their connections to port 25 are refused, and logged at most six
// times a minute with the UID that tried. The connections sites open to outside mail services
// on the other mail ports are counted in the set MailCounters.
func NFTables() File {
	vhosts := fmt.Sprintf("%d-%d", validate.VhostUIDBase+1, validate.VhostUIDBase+validate.MaxVhostNumber)
	sites := fmt.Sprintf("{ %s, %d-%d }", vhosts,
		validate.OwnerUIDBase+1, validate.OwnerUIDBase+validate.MaxOwnerAccountID)
	data := `# Written by the Paddock agent; edits here are overwritten.
# Declaring and deleting the table first makes nft -f replace it in one transaction: the old
# rules stay in force until the new ones are in place, and a file that fails to load changes nothing.
table inet paddock
delete table inet paddock

table inet paddock {
    set ` + MailCounters + ` {
        typeof meta skuid . tcp dport
        size 65535
        flags dynamic
        counter
    }
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != "apache" reject
        ip daddr 127.0.0.1 tcp dport 81 meta skuid != "root" reject
        meta skuid ` + sites + ` tcp dport 25 limit rate 6/minute burst 10 packets log prefix "paddock-smtp-blocked: " flags skuid
        meta skuid ` + sites + ` tcp dport 25 counter reject with tcp reset
        # Counts each connection once, when it is answered; the mark tells it is counted.
        meta skuid ` + vhosts + ` tcp dport { 465, 587 } ct state established ct mark and 0x40000000 == 0 ct mark set ct mark or 0x40000000 add @` + MailCounters + ` { meta skuid . tcp dport }
    }
}
`
	return File{Path: NFTablesPath, Data: []byte(data), Mode: fileMode}
}
