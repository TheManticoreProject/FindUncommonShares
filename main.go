package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/TheManticoreProject/FindUncommonShares/modes/mode_find"
	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	"github.com/TheManticoreProject/goopts/parser"
)

var (
	// Configuration
	debug   bool
	threads int

	// LDAP Connection Settings
	domainController string
	ldapPort         int
	useLDAPS         bool

	// SMB Connection Settings
	smbPort int

	// Authentication
	authDomain   string
	authUsername string
	authPassword string
)

func parseArgs() error {
	ap := parser.ArgumentsParser{Banner: "FindUncommonShares - by Podalirius @ TheManticoreProject"}
	ap.SetOptShowBannerOnHelp(true)
	ap.SetOptShowBannerOnRun(true)

	if err := mode_find.RegisterArguments(&ap, &debug, &threads, &domainController, &ldapPort, &useLDAPS, &smbPort, &authDomain, &authUsername, &authPassword); err != nil {
		return err
	}
	ap.Parse()
	return nil
}

func run() error {
	if err := parseArgs(); err != nil {
		return fmt.Errorf("configure command-line arguments: %w", err)
	}
	logger.SetLevel(logger.LevelInfo)
	if debug {
		logger.SetLevel(logger.LevelDebug)
	}
	if authPassword == "" {
		authPassword = os.Getenv("FINDUNCOMMONSHARES_PASSWORD")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(authDomain), ".")
	creds, err := credentials.NewCredentials(domain, strings.TrimSpace(authUsername), authPassword, "")
	if err != nil {
		return fmt.Errorf("create credentials: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mode_find.Run(ctx, domainController, ldapPort, smbPort, threads, creds, useLDAPS)
}

func main() {
	if err := run(); err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}
}
