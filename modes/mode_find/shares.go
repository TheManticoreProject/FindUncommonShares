package mode_find

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	srvsvc "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/4b324fc8-1670-01d3-1278-5a47bf6ee188/3.0"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/4b324fc8-1670-01d3-1278-5a47bf6ee188/3.0/functions"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-srvs"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ndr"
	rpcclient "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/client"
	smbpipe "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/transport/smb2"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/client"
	"github.com/TheManticoreProject/Manticore/network/tcp"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	srvstypes "github.com/TheManticoreProject/Manticore/windows/protocols/ms-srvs"
)

const shareTimeout = 10 * time.Second

func listShares(ctx context.Context, hostname string, port int, creds *credentials.Credentials) ([]mssrvs.ShareInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, shareTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(hostname, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("connect to SMB: %w", err)
	}
	// Closing the socket interrupts SMB reads and writes when the host deadline expires.
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	c := smbclient.NewFromTransport(tcp.NewTCPTransportFromConn(conn), conn.RemoteAddr().(*net.TCPAddr).IP, port)
	c.Connection.ServerName = hostname
	if err := c.Negotiate(); err != nil {
		return nil, fmt.Errorf("negotiate SMB: %w", err)
	}
	if err := c.SessionSetup(creds); err != nil {
		return nil, fmt.Errorf("authenticate to SMB: %w", err)
	}
	defer c.Logoff()
	if c.Session.IsGuest || c.Session.IsNull || c.Session.IsAnonymous {
		return nil, fmt.Errorf("SMB server established a guest or anonymous session")
	}
	if err := c.TreeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("connect to IPC$: %w", err)
	}
	defer c.TreeDisconnect()

	rpc := rpcclient.NewClient(smbpipe.New(c, srvsvc.PipeName))
	defer rpc.Close()
	if err := rpc.Bind(srvsvc.SyntaxID()); err != nil {
		return nil, fmt.Errorf("bind to srvsvc: %w", err)
	}
	return readSharePages(rpc)
}

func readSharePages(rpc ndr.Invoker) ([]mssrvs.ShareInfo, error) {
	info := srvstypes.SHARE_ENUM_STRUCT{
		Level: 1,
		ShareInfo: srvstypes.SHARE_ENUM_UNION{
			Tag:    1,
			Level1: &srvstypes.SHARE_INFO_1_CONTAINER{},
		},
	}
	resume := ndr.DWORD(0)
	seen := make(map[ndr.DWORD]bool)
	var shares []mssrvs.ShareInfo
	for {
		page, total, next, err := functions.NetrShareEnum(rpc, "", info, ndr.DWORD(mssrvs.MaxPreferredLength), &resume)
		if err != nil {
			return shares, err
		}
		if page.ShareInfo.Level1 != nil {
			for _, entry := range page.ShareInfo.Level1.Buffer {
				shares = append(shares, mssrvs.ShareInfo{
					Name:    string(entry.Shi1Netname),
					Type:    uint32(entry.Shi1Type),
					Comment: string(entry.Shi1Remark),
				})
			}
		}
		if next == nil || *next == 0 {
			if uint64(len(shares)) < uint64(total) {
				return shares, fmt.Errorf("srvsvc ended enumeration early (%d shares returned, %d reported)", len(shares), total)
			}
			return shares, nil
		}
		if seen[*next] {
			return shares, fmt.Errorf("srvsvc repeated share enumeration resume handle %d", *next)
		}
		resume = *next
		seen[resume] = true
	}
}

func uncommonShares(shares []mssrvs.ShareInfo) []mssrvs.ShareInfo {
	shares = slices.DeleteFunc(shares, func(share mssrvs.ShareInfo) bool {
		name := strings.ToUpper(share.Name)
		switch name {
		case "", "ADMIN$", "IPC$", "PRINT$", "FAX$", "SYSVOL", "NETLOGON":
			return true
		}
		return len(name) == 2 && name[0] >= 'A' && name[0] <= 'Z' && name[1] == '$'
	})
	slices.SortFunc(shares, func(a, b mssrvs.ShareInfo) int {
		return strings.Compare(strings.ToUpper(a.Name), strings.ToUpper(b.Name))
	})
	return shares
}
