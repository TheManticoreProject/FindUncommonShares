package mode_find

import (
	"context"
	"net"
	"testing"

	"github.com/TheManticoreProject/Manticore/crypto/nt"
	"github.com/TheManticoreProject/Manticore/network/smb/common/transport"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v20/server"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

func TestListUncommonShares(t *testing.T) {
	const domain, username, password = "LAB", "inventory", "test-fixture-password"
	srv, err := server.NewServer(server.Config{
		DomainName:     domain,
		RequireSigning: true,
		Authenticator:  smb1.StaticAccounts(smb1.Account{Domain: domain, Username: username, NTHash: nt.NTHash(password)}),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"SYSVOL", "netlogon", "d$", "Public", "Archive$"} {
		if err := srv.AddShare(&server.Share{Name: name, FS: smb1.NewMemoryFileSystem(name)}); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := transport.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = srv.Close()
	})
	go srv.Serve(listener)

	creds, err := credentials.NewCredentials(domain, username, password, "")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	shares, err := listShares(context.Background(), "127.0.0.1", port, creds)
	if err != nil {
		t.Fatal(err)
	}
	got := uncommonShares(shares)
	if len(got) != 2 || got[0].Name != "Archive$" || got[1].Name != "Public" {
		t.Fatalf("unexpected uncommon shares: %+v", got)
	}
}
