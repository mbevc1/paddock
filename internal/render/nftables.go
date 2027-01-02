package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// NFTablesPath holds Paddock's firewall rules, which paddock-nft.service loads.
const NFTablesPath = "/etc/paddock/nftables.conf"

// MailCounters names the set that counts connections per vhost UID and mail port.
const MailCounters = "mail_out"

// NFTables renders Paddock's firewall rules. Port 25 is refused to every site and owner account,
// since they send through the gateway's socket, and the other mail ports to the vhosts numbered
// in noMail. Refused connections are logged at most six times a minute with the UID that tried.
// Connections sites open on the other mail ports are counted in the set MailCounters. Only the
// front Apache reaches the ports in apps, which app vhosts' programs may open on every address.
func NFTables(noMail, apps []int) File {
	vhosts := fmt.Sprintf("%d-%d", validate.VhostUIDBase+1, validate.VhostUIDBase+validate.MaxVhostNumber)
	sites := fmt.Sprintf("{ %s, %d-%d }", vhosts,
		validate.OwnerUIDBase+1, validate.OwnerUIDBase+validate.MaxOwnerAccountID)
	blocked := ""
	if len(noMail) > 0 {
		uids := make([]string, len(noMail))
		for i, n := range noMail {
			uids[i] = strconv.Itoa(validate.VhostUIDBase + n)
		}
		blocked = "        meta skuid { " + strings.Join(uids, ", ") + " } tcp dport { 465, 587 } jump mail_refused\n"
	}
	input, local := "", ""
	if len(apps) > 0 {
		ports := make([]string, len(apps))
		for i, p := range apps {
			ports[i] = strconv.Itoa(p)
		}
		set := "{ " + strings.Join(ports, ", ") + " }"
		input = "    chain input {\n        type filter hook input priority 0; policy accept;\n" +
			"        iifname != \"lo\" tcp dport " + set + " ct state new drop\n    }\n"
		local = "        fib daddr type local tcp dport " + set + " meta skuid != \"apache\" reject with tcp reset\n"
	}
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
    chain mail_refused {
        limit rate 6/minute burst 10 packets log prefix "paddock-smtp-blocked: " flags skuid
        counter reject with tcp reset
    }
` + input + `    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != "apache" reject
        ip daddr 127.0.0.1 tcp dport 81 meta skuid != "root" reject
` + local + `        meta skuid ` + sites + ` tcp dport 25 jump mail_refused
` + blocked + `        # Counts each connection once, when it is answered; the mark tells it is counted.
        meta skuid ` + vhosts + ` tcp dport { 465, 587 } ct state established ct mark and 0x40000000 == 0 ct mark set ct mark or 0x40000000 add @` + MailCounters + ` { meta skuid . tcp dport }
    }
}
`
	return File{Path: NFTablesPath, Data: []byte(data), Mode: fileMode}
}
