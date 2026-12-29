package mode_find

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"unicode"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-srvs"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

type computerResult struct {
	shares []mssrvs.ShareInfo
	err    error
}

// Run inventories uncommon SMB shares on computers listed by Active Directory.
//
// Parameters:
//
//	ctx (context.Context): Cancels host enumeration.
//	controller (string): An LDAP server override. Empty uses DNS SRV discovery.
//	ldapPort, smbPort (int): The directory and file server ports.
//	threads (int): The maximum number of concurrent SMB queries.
//	creds (*credentials.Credentials): The DNS domain and its account credentials.
//	useLDAPS (bool): Use TLS for LDAP instead of NTLM sealing.
//
// Returns:
//
//	An error if discovery or any host query fails, or enumeration is canceled.
func Run(ctx context.Context, controller string, ldapPort, smbPort, threads int, creds *credentials.Credentials, useLDAPS bool) error {
	if creds == nil || creds.Domain == "" || creds.Username == "" || creds.Password == "" {
		return fmt.Errorf("domain, username, and password are required")
	}
	if threads < 1 {
		return fmt.Errorf("--threads must be at least 1")
	}
	computers, err := discoverComputers(ctx, creds, controller, ldapPort, useLDAPS)
	if err != nil {
		return err
	}
	logger.Infof("Found %d computers with DNS hostnames in %s", len(computers), creds.Domain)

	results := make([]computerResult, len(computers))
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(threads, len(computers)) {
		workers.Go(func() {
			for i := range jobs {
				shares, err := listShares(ctx, computers[i], smbPort, creds)
				results[i] = computerResult{shares: uncommonShares(shares), err: err}
			}
		})
	}
	queued := 0
queue:
	for i := range computers {
		select {
		case <-ctx.Done():
			break queue
		case jobs <- i:
			queued++
		}
	}
	close(jobs)
	workers.Wait()

	failures, count, printed := 0, 0, 0
	for i, result := range results[:queued] {
		count += len(result.shares)
		if result.err != nil {
			failures++
			logger.Warnf("%s: %s", computers[i], result.err)
		}
	}
	logger.Print(fmt.Sprintf("[>] Uncommon shares (\x1b[93m%d\x1b[0m):", count))
	for i, result := range results[:queued] {
		for _, share := range result.shares {
			branch := "├──"
			printed++
			if printed == count {
				branch = "└──"
			}
			path := strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return unicode.ReplacementChar
				}
				return r
			}, "\\\\"+computers[i]+"\\"+share.Name)
			description := ""
			if share.Comment != "" {
				description = fmt.Sprintf(" %q", share.Comment)
			}
			logger.Print(fmt.Sprintf("  %s \x1b[94m%s\x1b[0m%s", branch, path, description))
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if failures > 0 {
		return fmt.Errorf("share enumeration failed or was incomplete on %d of %d computers", failures, len(computers))
	}
	return nil
}
