package mode_find

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/Manticore/network/ldap"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

func discoverComputers(ctx context.Context, creds *credentials.Credentials, controller string, port int, useLDAPS bool) ([]string, error) {
	if controller == "" {
		lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, records, err := net.DefaultResolver.LookupSRV(lookupCtx, "ldap", "tcp", "dc._msdcs."+creds.Domain+".")
		cancel()
		if err != nil {
			return nil, fmt.Errorf("discover domain controller for %s: %w (use --dc-ip to specify a controller)", creds.Domain, err)
		}
		if len(records) == 0 || records[0].Target == "." {
			return nil, fmt.Errorf("no LDAP domain controller advertised for %s (use --dc-ip to specify a controller)", creds.Domain)
		}
		controller = strings.TrimSuffix(records[0].Target, ".")
		if port == 0 && !useLDAPS {
			port = int(records[0].Port)
		}
	}
	if port == 0 {
		port = 389
		if useLDAPS {
			port = 636
		}
	}

	logger.Debugf("Querying LDAP on %s", net.JoinHostPort(controller, fmt.Sprint(port)))
	session, err := ldap.NewSession(controller, port, creds, useLDAPS, false)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	if !useLDAPS {
		session.SetNTLMSealing()
	}
	if _, err := session.Connect(); err != nil {
		return nil, fmt.Errorf("connect to LDAP on %s: %w", controller, err)
	}

	root, err := session.GetRootDSE()
	if err != nil {
		return nil, fmt.Errorf("read RootDSE on %s: %w", controller, err)
	}
	base := root.GetEqualFoldAttributeValue("defaultNamingContext")
	if !strings.EqualFold(ldap.GetDomainFromDistinguishedName(base), creds.Domain) {
		return nil, fmt.Errorf("LDAP controller %s returned default naming context %q for requested domain %q", controller, base, creds.Domain)
	}
	entries, err := session.QueryWholeSubtree(base, "(objectClass=computer)", []string{"dNSHostName"})
	if err != nil {
		return nil, fmt.Errorf("list domain computers: %w", err)
	}

	seen := make(map[string]bool)
	var computers []string
	skipped := 0
	for _, entry := range entries {
		hostname := strings.TrimSuffix(strings.TrimSpace(entry.GetEqualFoldAttributeValue("dNSHostName")), ".")
		if hostname == "" {
			skipped++
			continue
		}
		key := strings.ToLower(hostname)
		if !seen[key] {
			seen[key] = true
			computers = append(computers, key)
		}
	}
	if skipped > 0 {
		logger.Warnf("Skipped %d computer objects without a dNSHostName", skipped)
	}
	slices.Sort(computers)
	return computers, nil
}
