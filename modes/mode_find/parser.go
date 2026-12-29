package mode_find

import (
	"errors"

	"github.com/TheManticoreProject/goopts/parser"
)

// RegisterArguments binds the inventory flags to the standalone command parser.
func RegisterArguments(ap *parser.ArgumentsParser, debug *bool, threads *int, domainController *string, ldapPort *int, useLDAPS *bool, smbPort *int, authDomain, authUsername, authPassword *string) error {
	config, err := ap.NewArgumentGroup("Configuration")
	if err != nil {
		return err
	}
	ldapSettings, err := ap.NewArgumentGroup("LDAP Connection Settings")
	if err != nil {
		return err
	}
	smbSettings, err := ap.NewArgumentGroup("SMB Connection Settings")
	if err != nil {
		return err
	}
	auth, err := ap.NewArgumentGroup("Authentication")
	if err != nil {
		return err
	}

	return errors.Join(
		config.NewBoolArgument(debug, "", "--debug", false, "Enable debug logging."),
		config.NewIntArgument(threads, "-t", "--threads", 16, false, "Maximum number of computers queried concurrently."),

		ldapSettings.NewStringArgument(domainController, "-dc", "--dc-ip", "", false, "Domain controller hostname or IP. Defaults to AD DNS SRV discovery."),
		ldapSettings.NewTcpPortArgument(ldapPort, "-lp", "--ldap-port", 0, false, "LDAP port override (normally 389 for LDAP and 636 for LDAPS)."),
		ldapSettings.NewBoolArgument(useLDAPS, "-L", "--use-ldaps", false, "Use certificate-verified LDAPS."),

		smbSettings.NewTcpPortArgument(smbPort, "", "--port", 445, false, "SMB port on each computer."),
		smbSettings.NewTcpPortArgument(smbPort, "", "--smb-port", 445, false, "Alias for --port."),

		auth.NewStringArgument(authDomain, "-d", "--domain", "", true, "Active Directory DNS domain."),
		auth.NewStringArgument(authUsername, "-u", "--username", "", true, "Domain account name (sAMAccountName)."),
		auth.NewStringArgument(authPassword, "-p", "--password", "", false, "Account password. Defaults to FINDUNCOMMONSHARES_PASSWORD."),
	)
}
