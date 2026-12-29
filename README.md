![FindUncommonShares, part of The Manticore Project](.github/banner.png)

<p align="center">
  A tool to discover computers and inventory uncommon SMB shares (UNC paths and comments) in Active Directory domains over LDAP and MS-SRVS.
  <br>
  <a href="https://github.com/TheManticoreProject/FindUncommonShares/actions/workflows/commit.yaml"><img alt="Build on commit" src="https://github.com/TheManticoreProject/FindUncommonShares/actions/workflows/commit.yaml/badge.svg"></a>
  <a href="https://github.com/TheManticoreProject/FindUncommonShares/actions/workflows/release.yaml"><img alt="Build and Release" src="https://github.com/TheManticoreProject/FindUncommonShares/actions/workflows/release.yaml/badge.svg"></a>
  <a href="https://github.com/TheManticoreProject/FindUncommonShares/releases"><img alt="Latest GitHub release" src="https://img.shields.io/github/v/release/TheManticoreProject/FindUncommonShares"></a>
  <a href="https://goreportcard.com/report/github.com/TheManticoreProject/FindUncommonShares"><img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/TheManticoreProject/FindUncommonShares"></a>
</p>

## Features

- Discover Active Directory computers with a `dNSHostName` through paged LDAP queries using a domain account.
- Query shares concurrently over SMB 2 or 3 and print each uncommon share's UNC path and any server-provided comment.
- Filter `ADMIN$`, `IPC$`, `PRINT$`, `FAX$`, `SYSVOL`, `NETLOGON`, and single-letter administrative shares such as `C$` and `D$`, regardless of case. Custom hidden shares such as `Archive$` are included.

## Usage

Download a binary from [GitHub Releases](https://github.com/TheManticoreProject/FindUncommonShares/releases) or build with Go 1.25 or later.

```sh
go build -o FindUncommonShares .
./FindUncommonShares -d corp.example.com -u inventory -p 'account-password'
```

Set `FINDUNCOMMONSHARES_PASSWORD` in the environment to omit `-p`. The username
is the account's `sAMAccountName`.

The tool discovers a domain controller through Active Directory DNS SRV
records. To select a controller and use certificate-verified LDAPS, run

```sh
./FindUncommonShares -d corp.example.com -u inventory -dc dc01.corp.example.com -L
```

LDAP uses NTLM sealing by default. SMB uses port 445 and queries up to 16
computers at once by default. Use `--port` (also available as `--smb-port`) to change the SMB port,
`--threads` to change concurrency, and `--help` to see all options. Each SMB
query has a 10-second deadline. If a host query fails, the tool continues,
prints available results, and exits with status 1.

### Command-line options

```text
$ ./FindUncommonShares --help
FindUncommonShares - by Podalirius @ TheManticoreProject

Usage: FindUncommonShares --domain <string> --username <string> [--password <string>] [--debug] [--threads <int>] [--dc-ip <string>] [--ldap-port <tcp port>] [--use-ldaps] [--port <tcp port>] [--smb-port <tcp port>]


  Authentication:
    -d, --domain <string>   Active Directory DNS domain.
    -u, --username <string> Domain account name (sAMAccountName).
    -p, --password <string> Account password. Defaults to FINDUNCOMMONSHARES_PASSWORD. (default: "")

  Configuration:
    --debug             Enable debug logging. (default: false)
    -t, --threads <int> Maximum number of computers queried concurrently. (default: 16)

  LDAP Connection Settings:
    -dc, --dc-ip <string>       Domain controller hostname or IP. Defaults to AD DNS SRV discovery. (default: "")
    -lp, --ldap-port <tcp port> LDAP port override (normally 389 for LDAP and 636 for LDAPS). (default: 0)
    -L, --use-ldaps             Use certificate-verified LDAPS. (default: false)

  SMB Connection Settings:
    --port <tcp port>     SMB port on each computer. (default: 445)
    --smb-port <tcp port> Alias for --port. (default: 445)

```

## Demonstration

Captured from a run against a local LDAP and SMB fixture.

```text
FindUncommonShares - by Podalirius @ TheManticoreProject

[2026-12-23 10h54m30s.205430] INFO: Found 1 computers with DNS hostnames in fixture.test
[2026-12-23 10h54m30s.207187] [>] Uncommon shares (2):
[2026-12-23 10h54m30s.207225]   ├── \\localhost\Archive$
[2026-12-23 10h54m30s.207227]   └── \\localhost\Public
```

## Contributing

Open an issue for bugs or feature requests. Pull requests are welcome.

## Credits

  - Thanks to [Remi GASCOU (Podalirius)](https://github.com/p0dalirius) for creating [pyFindUncommonShares](https://github.com/p0dalirius/pyFindUncommonShares), the Python tool this project is based on.
