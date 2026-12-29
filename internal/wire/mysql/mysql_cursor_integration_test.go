package mysql

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"database/sql"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

// TestPreparedStatementCursorFetchMaskingAgainstLiveMySQL uses the native MySQL protocol rather
// than database/sql: go-sql-driver/mysql does not expose COM_STMT_FETCH cursor mode. It verifies
// that multiple server-side cursor batches are masked through the real proxy and MySQL server.
func TestPreparedStatementCursorFetchMaskingAgainstLiveMySQL(t *testing.T) {
	dsn := os.Getenv("MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("set MYSQL_TEST_DSN to run the live MySQL cursor-fetch integration test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MYSQL_TEST_DSN: %v", err)
	}
	if cfg.TLSConfig != "" {
		t.Skip("live proxy test requires a MySQL DSN without client TLS")
	}
	if cfg.Passwd == "" {
		t.Skip("live cursor-fetch test requires a password using mysql_native_password")
	}
	cfg.Net = "tcp"

	agent, err := mysqldriver.NewConnector(cfg)
	if err != nil {
		t.Fatalf("create MySQL agent: %v", err)
	}
	db := sql.OpenDB(agent)
	defer db.Close()
	table := fmt.Sprintf("curlix_cursor_mask_%d", time.Now().UnixNano())
	if _, err := db.Exec("CREATE TABLE " + table + " (id INT PRIMARY KEY, email VARCHAR(255) NOT NULL)"); err != nil {
		t.Fatalf("create cursor test table: %v", err)
	}
	defer db.Exec("DROP TABLE IF EXISTS " + table)
	for i, email := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		if _, err := db.Exec("INSERT INTO "+table+" (id,email) VALUES (?,?)", i+1, email); err != nil {
			t.Fatalf("insert cursor test row: %v", err)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for proxy: %v", err)
	}
	defer listener.Close()
	proxyErr := make(chan error, 1)
	go func() {
		client, err := listener.Accept()
		if err != nil {
			proxyErr <- err
			return
		}
		upstream, err := net.DialTimeout("tcp", cfg.Addr, 5*time.Second)
		if err != nil {
			_ = client.Close()
			proxyErr <- err
			return
		}
		proxyErr <- New().WithStrictMasking(true).Proxy(t.Context(), client, upstream,
			mask.NewOverlay(map[string]string{"email": "[redacted]"}), wire.NoopRecorder{})
	}()

	client, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("connect through Curlix Gateway: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReader(client)
	if err := mysqlNativeLogin(client, reader, cfg.User, cfg.Passwd, cfg.DBName); err != nil {
		t.Fatalf("MySQL protocol login: %v", err)
	}

	stmtID, columns := mysqlPrepare(client, reader, "SELECT email FROM "+table+" ORDER BY id")
	if columns != 1 {
		t.Fatalf("prepared statement columns = %d, want 1", columns)
	}
	mysqlExecuteCursor(client, reader, stmtID)
	seen := 0
	for batch := 0; batch < 3; batch++ {
		mysqlFetch(client, stmtID, 2)
		rows, last := readCursorBatch(reader)
		for _, row := range rows {
			seen++
			if !bytes.Contains(row, []byte("[redacted]")) {
				t.Fatalf("cursor row %d does not contain redaction token: %x", seen, row)
			}
			for _, secret := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
				if bytes.Contains(row, []byte(secret)) {
					t.Fatalf("cursor row %d leaked %q", seen, secret)
				}
			}
		}
		if last {
			break
		}
	}
	if seen != 3 {
		t.Fatalf("received %d cursor rows, want 3", seen)
	}
	closePayload := []byte{comStmtClose, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(closePayload[1:], stmtID)
	if err := writePacket(client, 0, closePayload); err != nil {
		t.Fatalf("close prepared statement: %v", err)
	}
	_ = client.Close()
	select {
	case err := <-proxyErr:
		if err != nil && !strings.Contains(err.Error(), "closed") && !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("proxy session: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy session did not close")
	}
}

func mysqlNativeLogin(conn net.Conn, reader *bufio.Reader, user, password, database string) error {
	_, greeting, _, err := readPacket(reader)
	if err != nil {
		return err
	}
	if len(greeting) < 34 || greeting[0] != 10 {
		return fmt.Errorf("unsupported MySQL greeting")
	}
	off := 1
	for off < len(greeting) && greeting[off] != 0 {
		off++
	}
	off++
	off += 4
	if off+8+1+2 > len(greeting) {
		return fmt.Errorf("truncated MySQL greeting")
	}
	scramble := append([]byte(nil), greeting[off:off+8]...)
	off += 9
	lower := binary.LittleEndian.Uint16(greeting[off : off+2])
	off += 2
	if off+1+2+2 > len(greeting) {
		return fmt.Errorf("truncated MySQL capabilities")
	}
	off++
	off += 2
	upper := binary.LittleEndian.Uint16(greeting[off : off+2])
	serverCaps := uint32(lower) | uint32(upper)<<16
	off += 2
	authLen := byte(0)
	if off < len(greeting) {
		authLen = greeting[off]
	}
	off += 1 + 10
	if off < len(greeting) {
		n := int(authLen) - 8
		if n < 13 {
			n = 13
		}
		if n > len(greeting)-off {
			n = len(greeting) - off
		}
		scramble = append(scramble, bytes.TrimRight(greeting[off:off+n], "\x00")...)
	}
	if serverCaps&capClientDeprecateEOF == 0 {
		return fmt.Errorf("test requires server CLIENT_DEPRECATE_EOF support")
	}
	if serverCaps&0x00080000 == 0 || !bytes.Contains(greeting, []byte("mysql_native_password\x00")) {
		return fmt.Errorf("test requires server mysql_native_password authentication")
	}
	token := mysqlNativePasswordToken(password, bytes.TrimRight(scramble, "\x00"))
	caps := uint32(0x00000001 | 0x00000004 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00020000 | 0x00080000 | capClientDeprecateEOF)
	caps &= serverCaps
	if database != "" {
		caps |= 0x00000008
	}
	resp := make([]byte, 32)
	binary.LittleEndian.PutUint32(resp[0:4], caps)
	binary.LittleEndian.PutUint32(resp[4:8], 1<<24)
	resp[8] = 45
	resp = append(resp, user...)
	resp = append(resp, 0, byte(len(token)))
	resp = append(resp, token...)
	if database != "" {
		resp = append(resp, database...)
		resp = append(resp, 0)
	}
	resp = append(resp, "mysql_native_password"...)
	resp = append(resp, 0)
	if err := writePacket(conn, 1, resp); err != nil {
		return err
	}
	_, authResult, _, err := readPacket(reader)
	if err != nil {
		return err
	}
	if len(authResult) == 0 || authResult[0] != pktOK {
		return fmt.Errorf("authentication rejected (packet %x)", authResult)
	}
	return nil
}

func mysqlNativePasswordToken(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	first := sha1.Sum([]byte(password))
	second := sha1.Sum(first[:])
	h := sha1.New()
	_, _ = h.Write(scramble)
	_, _ = h.Write(second[:])
	third := h.Sum(nil)
	token := make([]byte, len(first))
	for i := range first {
		token[i] = first[i] ^ third[i]
	}
	return token
}

func mysqlPrepare(conn net.Conn, reader *bufio.Reader, query string) (uint32, int) {
	payload := append([]byte{0x16}, []byte(query)...)
	if err := writePacket(conn, 0, payload); err != nil {
		panic(err)
	}
	_, response, _, err := readPacket(reader)
	if err != nil || len(response) < 12 || response[0] != 0 {
		panic(fmt.Sprintf("COM_STMT_PREPARE failed: %x (%v)", response, err))
	}
	stmtID := binary.LittleEndian.Uint32(response[1:5])
	columns := int(binary.LittleEndian.Uint16(response[5:7]))
	params := int(binary.LittleEndian.Uint16(response[7:9]))
	for i := 0; i < params; i++ {
		if _, _, _, err := readPacket(reader); err != nil {
			panic(err)
		}
	}
	for i := 0; i < columns; i++ {
		if _, _, _, err := readPacket(reader); err != nil {
			panic(err)
		}
	}
	return stmtID, columns
}

func mysqlExecuteCursor(conn net.Conn, reader *bufio.Reader, stmtID uint32) {
	p := []byte{comStmtExecute, 0, 0, 0, 0, 1, 1, 0, 0, 0}
	binary.LittleEndian.PutUint32(p[1:5], stmtID)
	if err := writePacket(conn, 0, p); err != nil {
		panic(err)
	}
	_, count, _, err := readPacket(reader)
	if err != nil || len(count) == 0 {
		panic(fmt.Sprintf("cursor execute result header: %x (%v)", count, err))
	}
	n, _, ok := readLenEncInt(count, 0)
	if !ok || n == 0 {
		panic(fmt.Sprintf("invalid cursor column count: %x", count))
	}
	for i := uint64(0); i < n; i++ {
		if _, _, _, err := readPacket(reader); err != nil {
			panic(err)
		}
	}
	_, eof, _, err := readPacket(reader)
	if err != nil || !isTerminator(eof, true) || resultStatus(eof, true)&statusCursorExists == 0 {
		panic(fmt.Sprintf("server did not open cursor: %x (%v)", eof, err))
	}
}

func mysqlFetch(conn net.Conn, stmtID uint32, count uint32) {
	p := make([]byte, 9)
	p[0] = comStmtFetch
	binary.LittleEndian.PutUint32(p[1:5], stmtID)
	binary.LittleEndian.PutUint32(p[5:9], count)
	if err := writePacket(conn, 0, p); err != nil {
		panic(err)
	}
}

func readCursorBatch(reader *bufio.Reader) ([][]byte, bool) {
	var rows [][]byte
	for {
		_, p, _, err := readPacket(reader)
		if err != nil {
			panic(err)
		}
		if isTerminator(p, true) {
			return rows, resultStatus(p, true)&0x0080 != 0
		}
		if len(p) == 0 || p[0] != 0 {
			panic(fmt.Sprintf("unexpected cursor fetch packet: %x", p))
		}
		rows = append(rows, p)
	}
}
