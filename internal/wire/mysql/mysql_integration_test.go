package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

// TestPreparedStatementMaskingAgainstLiveMySQL exercises COM_STMT_PREPARE and COM_STMT_EXECUTE
// through the real proxy and a real MySQL server. Set MYSQL_TEST_DSN to enable it; the DSN must
// target a disposable test database and must not require client-side TLS on the proxy connection.
func TestPreparedStatementMaskingAgainstLiveMySQL(t *testing.T) {
	dsn := os.Getenv("MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("set MYSQL_TEST_DSN to run the live MySQL prepared-statement integration test")
	}
	upstreamConfig, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MYSQL_TEST_DSN: %v", err)
	}
	if upstreamConfig.TLSConfig != "" {
		t.Skip("live proxy test requires a MySQL DSN without client TLS; the transparent proxy cannot inspect client TLS")
	}
	upstreamConfig.Net = "tcp"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminAgent, err := mysqldriver.NewConnector(upstreamConfig)
	if err != nil {
		t.Fatalf("create MySQL agent: %v", err)
	}
	adminDB := sql.OpenDB(adminAgent)
	defer adminDB.Close()
	if err := adminDB.PingContext(ctx); err != nil {
		t.Fatalf("connect to live MySQL: %v", err)
	}

	table := fmt.Sprintf("curlix_binary_mask_%d", time.Now().UnixNano())
	if _, err := adminDB.ExecContext(ctx, "CREATE TABLE "+table+" (id INT PRIMARY KEY, email VARCHAR(255) NOT NULL)"); err != nil {
		t.Fatalf("create test table: %v", err)
	}
	defer adminDB.ExecContext(context.Background(), "DROP TABLE IF EXISTS "+table)
	if _, err := adminDB.ExecContext(ctx, "INSERT INTO "+table+" (id, email) VALUES (?, ?)", 1, "alice@example.com"); err != nil {
		t.Fatalf("insert test row: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for proxy client: %v", err)
	}
	defer listener.Close()

	proxyCtx, stopProxy := context.WithCancel(ctx)
	defer stopProxy()
	proxyErr := make(chan error, 1)
	go func() {
		clientConn, err := listener.Accept()
		if err != nil {
			proxyErr <- err
			return
		}
		upstreamConn, err := net.DialTimeout("tcp", upstreamConfig.Addr, 5*time.Second)
		if err != nil {
			_ = clientConn.Close()
			proxyErr <- err
			return
		}
		engine := New().WithStrictMasking(true)
		proxyErr <- engine.Proxy(proxyCtx, clientConn, upstreamConn, mask.NewOverlay(map[string]string{
			"email": "[redacted]",
		}), wire.NoopRecorder{})
	}()

	clientConfig := *upstreamConfig
	clientConfig.Net = "tcp"
	clientConfig.Addr = listener.Addr().String()
	clientConfig.TLSConfig = ""
	clientAgent, err := mysqldriver.NewConnector(&clientConfig)
	if err != nil {
		t.Fatalf("create MySQL client agent: %v", err)
	}
	clientDB := sql.OpenDB(clientAgent)
	defer clientDB.Close()
	clientDB.SetMaxOpenConns(1)
	if err := clientDB.PingContext(ctx); err != nil {
		stopProxy()
		_ = clientDB.Close()
		t.Fatalf("connect through Curlix Gateway: %v", err)
	}

	stmt, err := clientDB.PrepareContext(ctx, "SELECT email FROM "+table+" WHERE id = ?")
	if err != nil {
		stopProxy()
		_ = clientDB.Close()
		t.Fatalf("prepare statement through Curlix Gateway: %v", err)
	}
	rows, err := stmt.QueryContext(ctx, 1)
	if err != nil {
		stopProxy()
		_ = stmt.Close()
		_ = clientDB.Close()
		t.Fatalf("execute prepared statement through Curlix Gateway: %v", err)
	}
	if !rows.Next() {
		_ = rows.Close()
		_ = stmt.Close()
		_ = clientDB.Close()
		t.Fatalf("expected one prepared-statement row; rows.Err() = %v", rows.Err())
	}
	var email string
	if err := rows.Scan(&email); err != nil {
		t.Fatalf("scan prepared-statement row: %v", err)
	}
	if email != "[redacted]" {
		t.Fatalf("prepared-statement email = %q, want [redacted]", email)
	}
	if rows.Next() {
		t.Fatal("expected exactly one prepared-statement row")
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate prepared-statement rows: %v", err)
	}
	_ = rows.Close()
	_ = stmt.Close()
	_ = clientDB.Close()
	stopProxy()

	select {
	case err := <-proxyErr:
		if err != nil {
			t.Fatalf("proxy session: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy session did not close after the client disconnected")
	}
}
