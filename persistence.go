package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"
	"github.com/forsyth/auth/secstore"
	dbus "github.com/godbus/dbus/v5"
)

const (
	keyringFileName      = "keyring.login"
	keyringService       = "keyring"
	maxFactotumRPC       = 2048
	maxFactotumKeyFields = 256
)

type keyringBackend interface {
	Load() (collectionMetadata, []*storedRecord, bool, error)
	Save(collectionMetadata, []*storedRecord) error
	Remove() error
	Apply([]*storedRecord) error
	List() ([]*itemRecord, error)
	GetSecret(*itemRecord) ([]byte, error)
}

type collectionMetadata struct {
	label             string
	created, modified uint64
}

type secstoreBackend struct {
	requestPassword func() ([]byte, error)
	requestPIN      func() (string, error)
	connect         func([]byte, func() (string, error)) (secstoreSession, []byte, error)
	beforeWrite     func() error
}

type secstoreSession interface {
	Files() ([]secstore.DirEntry, error)
	GetFile(string, uint64) ([]byte, error)
	PutFile(string, []byte) error
	Remove(string) error
	Close()
}

func mountFactotum() (*client.Fsys, error) {
	current, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("determine factotum user: %w", err)
	}
	namespace := client.Namespace()
	if err := validateFactotumNamespace(namespace); err != nil {
		return nil, err
	}
	conn, err := client.Dial("unix", filepath.Join(namespace, "factotum"))
	if err != nil {
		return nil, err
	}
	fs, err := conn.Attach(nil, current.Username, "")
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.Release(); err != nil {
		fs.Close()
		return nil, err
	}
	return fs, nil
}

func validateFactotumNamespace(namespace string) error {
	info, err := os.Lstat(namespace)
	if err != nil {
		return fmt.Errorf("inspect factotum namespace %q: %w", namespace, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refuse factotum namespace symlink %q", namespace)
	}
	if !info.IsDir() {
		return fmt.Errorf("factotum namespace %q is not a directory", namespace)
	}
	if err := validateOwnedNamespaceMode(namespace, info); err != nil {
		return fmt.Errorf("unsafe factotum namespace %q: %w", namespace, err)
	}

	socketPath := filepath.Join(namespace, "factotum")
	socketInfo, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("inspect factotum socket %q: %w", socketPath, err)
	}
	if socketInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refuse factotum socket symlink %q", socketPath)
	}
	if socketInfo.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("factotum service %q is not a Unix socket", socketPath)
	}
	if err := validateOwned(socketPath, socketInfo); err != nil {
		return fmt.Errorf("unsafe factotum socket %q: %w", socketPath, err)
	}
	return nil
}

func validateOwned(path string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect ownership")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s is owned by uid %d, not uid %d", path, stat.Uid, os.Geteuid())
	}
	return nil
}

func validateOwnedPrivateMode(path string, info os.FileInfo) error {
	if err := validateOwned(path, info); err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s permissions are %04o, not private", path, info.Mode().Perm())
	}
	return nil
}

func validateOwnedNamespaceMode(path string, info os.FileInfo) error {
	if err := validateOwnedPrivateMode(path, info); err != nil {
		return err
	}
	if info.Mode().Perm() != 0700 {
		return fmt.Errorf("%s permissions are %04o, want 0700", path, info.Mode().Perm())
	}
	return nil
}

func (secstoreBackend) GetSecret(record *itemRecord) (value []byte, err error) {
	value = make([]byte, maxFactotumRPC)
	n, err := readFactotumSecret(record, value)
	if err != nil {
		clear(value)
		return nil, err
	}
	return value[:n], nil
}

func readFactotumSecret(record *itemRecord, value []byte) (int, error) {
	collection, id, err := recordIdentifiers(record)
	if err != nil {
		return 0, err
	}
	text, err := textSecret(record.contentType)
	if err != nil {
		return 0, err
	}
	fs, err := mountFactotum()
	if err != nil {
		return 0, fmt.Errorf("connect to factotum 9P service: %w", err)
	}
	defer fs.Close()
	rpc, err := fs.Open("rpc", plan9.ORDWR)
	if err != nil {
		return 0, fmt.Errorf("open factotum rpc: %w", err)
	}
	defer rpc.Close()
	start := "start proto=pass role=client service=" + quoteFactotum(keyringService) +
		" collection=" + quoteFactotum(collection) + " id=" + quoteFactotum(id)
	if _, err := factotumRPC(rpc, []byte(start), false, false, nil); err != nil {
		return 0, err
	}
	var n int
	withSecretMode(func() {
		n, err = factotumRPC(rpc, []byte("read "), true, !text, value)
	})
	return n, err
}

type factotumRPCFile interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
}

func factotumRPC(rpc factotumRPCFile, request []byte, readSecret, encoded bool, output []byte) (int, error) {
	n, err := rpc.Write(request)
	if err != nil {
		return 0, fmt.Errorf("write factotum rpc: %w", err)
	}
	if n != len(request) {
		return 0, errors.New("short write to factotum rpc")
	}
	buffer := make([]byte, maxFactotumRPC)
	defer clear(buffer)
	n, err = rpc.Read(buffer)
	if err != nil {
		return 0, fmt.Errorf("read factotum rpc: %w", err)
	}
	reply := buffer[:n]
	if !bytes.Equal(reply, []byte("ok")) && !bytes.HasPrefix(reply, []byte("ok ")) {
		for _, status := range []string{"needkey", "badkey", "phase", "toosmall", "error", "done"} {
			if bytes.Equal(reply, []byte(status)) || bytes.HasPrefix(reply, []byte(status+" ")) {
				return 0, fmt.Errorf("factotum rpc returned %s", status)
			}
		}
		return 0, errors.New("factotum rpc did not return ok")
	}
	if !readSecret {
		return 0, nil
	}
	if len(reply) < 3 {
		return 0, errors.New("factotum returned no password")
	}
	rest := reply[3:]
	_, rest, err = nextFactotumToken(rest)
	if err != nil {
		return 0, err
	}
	password, rest, err := nextFactotumToken(rest)
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return 0, errors.New("invalid factotum password response")
	}
	if encoded {
		if len(output) < base64.StdEncoding.DecodedLen(len(password)) {
			return 0, errors.New("factotum password response is too large")
		}
		n, err = base64.StdEncoding.Decode(output, password)
		if err != nil {
			clear(output)
			return 0, errors.New("invalid base64 password from factotum")
		}
		return n, nil
	}
	if len(output) < len(password) {
		return 0, errors.New("factotum password response is too large")
	}
	if err := validateTextSecret(password); err != nil {
		return 0, fmt.Errorf("invalid factotum password response: %w", err)
	}
	return copy(output, password), nil
}

func nextFactotumToken(input []byte) ([]byte, []byte, error) {
	input = bytes.TrimLeft(input, " \t")
	if len(input) == 0 {
		return nil, nil, errors.New("missing factotum response field")
	}
	quoted := false
	end := 0
	for i := 0; i < len(input); i++ {
		switch {
		case input[i] == '\'':
			if quoted && i+1 < len(input) && input[i+1] == '\'' {
				input[end] = '\''
				end++
				i++
			} else {
				quoted = !quoted
			}
		case !quoted && (input[i] == ' ' || input[i] == '\t'):
			return input[:end], input[i:], nil
		default:
			input[end] = input[i]
			end++
		}
	}
	if quoted {
		return nil, nil, errors.New("unterminated factotum response field")
	}
	return input[:end], nil, nil
}

func (b *secstoreBackend) Load() (collectionMetadata, []*storedRecord, bool, error) {
	return collectionMetadata{}, nil, false, errors.New("secstore credentials are required to unlock the collection")
}

func (b *secstoreBackend) LoadWithCredentials(password []byte, promptPIN func() (string, error)) (metadata collectionMetadata, records []*storedRecord, exists bool, err error) {
	withSecretMode(func() {
		var session secstoreSession
		var fileKey []byte
		session, fileKey, err = b.connectWithCredentials(password, promptPIN)
		if err != nil {
			return
		}
		defer session.Close()
		defer secstore.EraseKey(fileKey)
		metadata, records, exists, err = loadSecstoreSession(session, fileKey)
	})
	if err != nil {
		return collectionMetadata{}, nil, false, err
	}
	return metadata, records, exists, nil
}

func loadSecstoreSession(session secstoreSession, fileKey []byte) (collectionMetadata, []*storedRecord, bool, error) {
	files, err := session.Files()
	if err != nil {
		return collectionMetadata{}, nil, false, fmt.Errorf("list secstore files: %w", err)
	}
	found := false
	for _, file := range files {
		if file.Name == keyringFileName {
			found = true
			break
		}
	}
	if !found {
		return collectionMetadata{}, []*storedRecord{}, false, nil
	}

	encrypted, err := session.GetFile(keyringFileName, 0)
	if err != nil {
		return collectionMetadata{}, nil, true, fmt.Errorf("read secstore %q: %w", keyringFileName, err)
	}
	defer clear(encrypted)
	if len(encrypted) < 32 {
		return collectionMetadata{}, nil, true, fmt.Errorf("secstore %q is too short to be a valid encrypted file", keyringFileName)
	}
	plain, err := secstore.Decrypt(encrypted, fileKey)
	if err != nil {
		return collectionMetadata{}, nil, true, fmt.Errorf("decrypt secstore %q: %w", keyringFileName, err)
	}
	defer clear(plain)
	metadata, records, err := parseKeyring(plain)
	return metadata, records, true, err
}

func (b *secstoreBackend) Save(metadata collectionMetadata, records []*storedRecord) (err error) {
	withSecretMode(func() {
		var session secstoreSession
		var fileKey []byte
		session, fileKey, err = b.open()
		if err != nil {
			return
		}
		defer session.Close()
		defer secstore.EraseKey(fileKey)
		if b.beforeWrite != nil {
			if err = b.beforeWrite(); err != nil {
				return
			}
		}
		err = saveSecstoreSession(metadata, records, session, fileKey)
	})
	return err
}

func (b *secstoreBackend) Remove() (err error) {
	withSecretMode(func() {
		var session secstoreSession
		var fileKey []byte
		session, fileKey, err = b.open()
		if err != nil {
			return
		}
		defer session.Close()
		defer secstore.EraseKey(fileKey)
		if b.beforeWrite != nil {
			if err = b.beforeWrite(); err != nil {
				return
			}
		}
		err = removeSecstoreFile(session)
	})
	return err
}

func (b *secstoreBackend) open() (secstoreSession, []byte, error) {
	if b.requestPassword == nil {
		return nil, nil, errors.New("secstore credentials are required")
	}
	password, err := b.requestPassword()
	if err != nil {
		clear(password)
		return nil, nil, fmt.Errorf("request secstore password: %w", err)
	}
	return b.connectWithCredentials(password, b.requestPIN)
}

func (b *secstoreBackend) connectWithCredentials(password []byte, promptPIN func() (string, error)) (secstoreSession, []byte, error) {
	if b.connect != nil {
		return b.connect(password, promptPIN)
	}
	return openSecstoreWithCredentials(password, promptPIN)
}

func removeSecstoreFile(session secstoreSession) error {
	files, err := session.Files()
	if err != nil {
		return fmt.Errorf("list secstore files before removal: %w", err)
	}
	found := false
	for _, file := range files {
		if file.Name == keyringFileName {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	if err := session.Remove(keyringFileName); err != nil {
		return fmt.Errorf("remove secstore %q: %w", keyringFileName, err)
	}
	files, err = session.Files()
	if err != nil {
		return fmt.Errorf("verify secstore %q removal: %w", keyringFileName, err)
	}
	for _, file := range files {
		if file.Name == keyringFileName {
			return fmt.Errorf("secstore %q still exists after removal", keyringFileName)
		}
	}
	return nil
}

func saveSecstoreSession(metadata collectionMetadata, records []*storedRecord, session secstoreSession, fileKey []byte) error {
	plain, err := serializeKeyring(metadata, records)
	if err != nil {
		return err
	}
	defer clear(plain)

	encrypted, err := secstore.Encrypt(plain, fileKey)
	if err != nil {
		return fmt.Errorf("encrypt secstore %q: %w", keyringFileName, err)
	}
	if err := session.PutFile(keyringFileName, encrypted); err != nil {
		return fmt.Errorf("write secstore %q: %w", keyringFileName, err)
	}

	written, err := session.GetFile(keyringFileName, 0)
	if err != nil {
		return fmt.Errorf("verify secstore %q after write: %w", keyringFileName, err)
	}
	defer clear(written)
	verified, err := secstore.Decrypt(written, fileKey)
	if err != nil {
		return fmt.Errorf("decrypt secstore %q after write: %w", keyringFileName, err)
	}
	defer clear(verified)
	if !bytes.Equal(verified, plain) {
		return fmt.Errorf("secstore %q did not retain the written contents", keyringFileName)
	}
	return nil
}

func (secstoreBackend) Apply(records []*storedRecord) error {
	return applyFactotumRecords(records)
}

func (secstoreBackend) List() ([]*itemRecord, error) {
	filesystem, err := mountFactotum()
	if err != nil {
		return nil, fmt.Errorf("connect to factotum 9P service: %w", err)
	}
	defer filesystem.Close()

	control, err := filesystem.Open("ctl", plan9.OREAD)
	if err != nil {
		return nil, fmt.Errorf("open factotum ctl: %w", err)
	}
	defer control.Close()

	var contents []byte
	buffer := make([]byte, 8192)
	for {
		n, readErr := control.Read(buffer)
		contents = append(contents, buffer[:n]...)
		if readErr != nil && readErr != io.EOF {
			clear(contents)
			return nil, fmt.Errorf("read factotum ctl: %w", readErr)
		}
		if n == 0 || readErr == io.EOF {
			break
		}
	}
	defer clear(contents)
	return parseFactotumList(contents)
}

func openSecstoreWithCredentials(password []byte, promptPIN func() (string, error)) (*secstore.Secstore, []byte, error) {
	defer secstore.EraseKey(password)
	if len(password) == 0 {
		return nil, nil, errors.New("secstore password is empty")
	}
	username := os.Getenv("SECSTORE_USER")
	if username == "" {
		current, err := user.Current()
		if err == nil {
			username = current.Username
		}
		if username == "" {
			username = os.Getenv("USER")
		}
	}
	if username == "" {
		return nil, nil, errors.New("cannot determine secstore user; set SECSTORE_USER")
	}

	address, err := secstoreAddress(os.Getenv("secstore"))
	if err != nil {
		return nil, nil, err
	}
	session, err := secstore.Dial("tcp", address)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to secstore at %s: %w", address, err)
	}

	passwordHash := secstore.KeyHash(password)
	defer secstore.EraseKey(passwordHash)
	if err := session.Auth(username, passwordHash); err != nil {
		session.Close()
		return nil, nil, fmt.Errorf("authenticate to secstore as %s: %w", username, err)
	}
	if session.NeedPIN {
		if promptPIN == nil {
			session.Close()
			return nil, nil, errors.New("secstore requires an additional PIN")
		}
		pin, err := promptPIN()
		if err != nil {
			session.Close()
			return nil, nil, fmt.Errorf("request secstore PIN: %w", err)
		}
		if err := session.SendPIN(pin); err != nil {
			session.Close()
			return nil, nil, fmt.Errorf("authenticate secstore PIN: %w", err)
		}
	}

	fileKey := secstore.FileKey(password)
	return session, fileKey, nil
}

func secstoreAddress(address string) (string, error) {
	if address == "" {
		address = "secstore"
	}
	if strings.Contains(address, "!") {
		parts := strings.Split(address, "!")
		if len(parts) < 2 || len(parts) > 3 || parts[0] != "tcp" || parts[1] == "" {
			return "", fmt.Errorf("invalid secstore address %q", address)
		}
		port := secstore.Port
		if len(parts) == 3 {
			if parts[2] == "" {
				return "", fmt.Errorf("invalid secstore address %q", address)
			}
			port = parts[2]
		}
		return net.JoinHostPort(parts[1], port), nil
	}
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address, nil
	}
	if !strings.Contains(address, ":") || net.ParseIP(address) != nil {
		return net.JoinHostPort(address, secstore.Port), nil
	}
	return "", fmt.Errorf("invalid secstore address %q", address)
}

func applyFactotumRecords(records []*storedRecord) error {
	for _, record := range records {
		var formatErr error
		withSecretMode(func() {
			line, err := formatFactotumRecord(record)
			formatErr = err
			clear(line)
		})
		if formatErr != nil {
			return formatErr
		}
	}
	filesystem, err := mountFactotum()
	if err != nil {
		return fmt.Errorf("connect to factotum 9P service: %w", err)
	}
	defer filesystem.Close()

	control, err := filesystem.Open("ctl", plan9.OWRITE)
	if err != nil {
		return fmt.Errorf("open factotum ctl: %w", err)
	}
	defer control.Close()

	err = writeFactotumControl(control, []byte("delkey proto=pass service="+keyringService+" collection=login\n"))
	if err != nil {
		var rpcErr client.Error
		if !errors.As(err, &rpcErr) || rpcErr != "found no keys to delete" {
			return err
		}
	}
	for _, record := range records {
		var applyErr error
		withSecretMode(func() {
			line, err := formatFactotumRecord(record)
			if err != nil {
				applyErr = err
				return
			}
			line = append(line, '\n')
			applyErr = writeFactotumControl(control, line)
			clear(line)
		})
		if applyErr != nil {
			return applyErr
		}
	}
	return nil
}

func writeFactotumControl(control *client.Fid, command []byte) error {
	n, err := control.Write(command)
	if err != nil {
		return fmt.Errorf("write factotum ctl: %w", err)
	}
	if n != len(command) {
		return fmt.Errorf("write factotum ctl: wrote %d of %d bytes", n, len(command))
	}
	return nil
}

func serializeKeyring(metadata collectionMetadata, records []*storedRecord) ([]byte, error) {
	if strings.ContainsAny(metadata.label, "\r\n") {
		return nil, errors.New("collection label cannot contain line breaks")
	}
	sorted := append([]*storedRecord(nil), records...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].path < sorted[j].path
	})
	lines := make([][]byte, 0, len(sorted))
	defer func() {
		for _, line := range lines {
			clear(line)
		}
	}()
	header := []byte(fmt.Sprintf("label=%s\nctime=%d\nmtime=%d\n", quoteFactotum(metadata.label), metadata.created, metadata.modified))
	size := len(header)
	for _, record := range sorted {
		line, err := formatFactotumRecord(record)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
		size += len(line) + 1
	}
	output := make([]byte, 0, size)
	output = append(output, header...)
	clear(header)
	for _, line := range lines {
		output = append(output, line...)
		output = append(output, '\n')
	}
	return output, nil
}

func formatFactotumRecord(record *storedRecord) ([]byte, error) {
	collection, itemID, err := recordIdentifiers(record.itemRecord)
	if err != nil {
		return nil, err
	}
	text, err := textSecret(record.contentType)
	if err != nil {
		return nil, err
	}
	if text {
		if err := validateTextSecret(record.value); err != nil {
			return nil, err
		}
	}
	values := []string{record.label, record.attributes["username"], record.contentType}
	for key, value := range record.attributes {
		values = append(values, key, value)
	}
	for _, value := range values {
		if strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("factotum keyring fields cannot contain line breaks")
		}
	}
	fields := []string{
		"key",
		"proto=pass",
		"service=" + quoteFactotum(keyringService),
		"collection=" + quoteFactotum(collection),
		"id=" + quoteFactotum(itemID),
		"label=" + quoteFactotum(record.label),
		"user=" + quoteFactotum(record.attributes["username"]),
		"ctime=" + strconv.FormatUint(record.created, 10),
		"mtime=" + strconv.FormatUint(record.modified, 10),
		"mimetype=" + quoteFactotum(record.contentType),
	}
	keys := make([]string, 0, len(record.attributes))
	for key := range record.attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := strings.ReplaceAll(strings.ReplaceAll(key, "%", "%25"), "=", "%3D")
		fields = append(fields, "attr="+quoteFactotum(name+"="+record.attributes[key]))
	}
	if len(fields)+1 > maxFactotumKeyFields {
		return nil, errors.New("too many fields for a factotum key")
	}
	if len(strings.Join(fields, " "))+len(" !password?\n") >= 4091 {
		return nil, errors.New("factotum key metadata is too large to list")
	}
	prefix := strings.Join(fields, " ") + " !password='"
	encodedLen := len(record.value) + bytes.Count(record.value, []byte("'"))
	if !text {
		encodedLen = base64.StdEncoding.EncodedLen(len(record.value))
	}
	if 3+len(quoteFactotum(record.attributes["username"]))+1+2+encodedLen > maxFactotumRPC {
		return nil, errors.New("secret and username are too large for a factotum RPC response")
	}
	line := make([]byte, len(prefix)+encodedLen+1, len(prefix)+encodedLen+2)
	copy(line, prefix)
	if text {
		pos := len(prefix)
		for _, b := range record.value {
			line[pos] = b
			pos++
			if b == '\'' {
				line[pos] = b
				pos++
			}
		}
	} else {
		base64.StdEncoding.Encode(line[len(prefix):len(prefix)+encodedLen], record.value)
	}
	line[len(line)-1] = '\''
	return line, nil
}

func textSecret(contentType string) (bool, error) {
	if contentType == "" {
		return false, nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false, fmt.Errorf("invalid secret content type: %w", err)
	}
	return strings.HasPrefix(mediaType, "text/"), nil
}

func validateTextSecret(value []byte) error {
	if !utf8.Valid(value) || bytes.ContainsAny(value, "\x00\r\n") {
		return errors.New("text secret must be valid UTF-8 without NUL or line breaks")
	}
	return nil
}

func validateSecret(contentType string, value []byte) error {
	text, err := textSecret(contentType)
	if err != nil {
		return err
	}
	if text {
		return validateTextSecret(value)
	}
	return nil
}

func recordIdentifiers(record *itemRecord) (string, string, error) {
	prefix := "/org/freedesktop/secrets/collection/"
	if !strings.HasPrefix(string(record.path), prefix) {
		return "", "", fmt.Errorf("invalid item path %q", record.path)
	}
	parts := strings.Split(strings.TrimPrefix(string(record.path), prefix), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid item path %q", record.path)
	}
	if parts[0] != "login" {
		return "", "", fmt.Errorf("item path %q is not in the login collection", record.path)
	}
	if strings.ContainsAny(parts[0]+parts[1], " \t\r\n=") {
		return "", "", fmt.Errorf("item path %q contains unsupported characters", record.path)
	}
	if !record.path.IsValid() || (record.collectionPath != "" && string(record.collectionPath) != prefix+parts[0]) {
		return "", "", fmt.Errorf("item path %q does not match its collection", record.path)
	}
	return parts[0], parts[1], nil
}

func quoteFactotum(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func parseKeyring(contents []byte) (collectionMetadata, []*storedRecord, error) {
	metadata := collectionMetadata{label: "Login"}
	var records []*storedRecord
	header := make(map[string]bool)
	keysStarted := false
	for _, line := range bytes.Split(contents, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if !keysStarted && (bytes.HasPrefix(line, []byte("label=")) ||
			bytes.HasPrefix(line, []byte("ctime=")) || bytes.HasPrefix(line, []byte("mtime="))) {
			name, value, err := parseCollectionHeaderLine(line)
			if err != nil {
				eraseRecordSecrets(records)
				return collectionMetadata{}, nil, err
			}
			if header[name] {
				eraseRecordSecrets(records)
				return collectionMetadata{}, nil, fmt.Errorf("duplicate collection metadata field %q", name)
			}
			header[name] = true
			switch name {
			case "label":
				metadata.label = value
			case "ctime":
				metadata.created, err = strconv.ParseUint(value, 10, 64)
			case "mtime":
				metadata.modified, err = strconv.ParseUint(value, 10, 64)
			}
			if err != nil {
				eraseRecordSecrets(records)
				return collectionMetadata{}, nil, fmt.Errorf("invalid collection metadata field %q: %w", name, err)
			}
			continue
		}
		if len(header) != 0 && len(header) != 3 && (keysStarted || bytes.HasPrefix(line, []byte("key "))) {
			eraseRecordSecrets(records)
			return collectionMetadata{}, nil, errors.New("incomplete collection metadata header")
		}
		if bytes.HasPrefix(line, []byte("label=")) || bytes.HasPrefix(line, []byte("ctime=")) || bytes.HasPrefix(line, []byte("mtime=")) {
			eraseRecordSecrets(records)
			return collectionMetadata{}, nil, errors.New("collection metadata header must precede key records")
		}
		keysStarted = true
		record, err := parseFactotumRecord(line)
		if err != nil {
			eraseRecordSecrets(records)
			return collectionMetadata{}, nil, err
		}
		if record == nil {
			eraseRecordSecrets(records)
			return collectionMetadata{}, nil, errors.New("unexpected key in login collection")
		}
		records = append(records, record)
	}
	if len(header) != 0 && len(header) != 3 {
		eraseRecordSecrets(records)
		return collectionMetadata{}, nil, errors.New("incomplete collection metadata header")
	}
	return metadata, records, nil
}

func parseCollectionHeaderLine(line []byte) (string, string, error) {
	raw := string(line)
	token, rest, err := nextFactotumToken(line)
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return "", "", errors.New("invalid collection metadata header line")
	}
	index := bytes.IndexByte(token, '=')
	if index < 1 {
		return "", "", errors.New("invalid collection metadata header line")
	}
	name, value := string(token[:index]), string(token[index+1:])
	switch name {
	case "label":
		if !strings.HasPrefix(raw, "label='") || raw != "label="+quoteFactotum(value) {
			return "", "", errors.New("invalid quoted collection label")
		}
	case "ctime", "mtime":
		rawValue := strings.TrimPrefix(raw, name+"=")
		if len(value) == 0 || bytes.IndexFunc([]byte(rawValue), func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return "", "", fmt.Errorf("invalid collection metadata field %q", name)
		}
	default:
		return "", "", fmt.Errorf("unknown collection metadata field %q", name)
	}
	return name, value, nil
}

func parseFactotumRecord(line []byte) (*storedRecord, error) {
	record, _, err := parseFactotumKey(line, true)
	return record, err
}

func parseFactotumList(contents []byte) ([]*itemRecord, error) {
	var records []*itemRecord
	for _, line := range bytes.Split(contents, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || (!bytes.HasPrefix(line, []byte("key ")) && !bytes.HasPrefix(line, []byte("key\t"))) {
			continue
		}
		_, record, err := parseFactotumKey(line, false)
		if err != nil {
			return nil, err
		}
		if record != nil {
			records = append(records, record)
		}
	}
	return records, nil
}

func parseFactotumKey(line []byte, includeSecret bool) (*storedRecord, *itemRecord, error) {
	first, rest, err := nextFactotumToken(line)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(first, []byte("key")) {
		return nil, nil, errors.New("invalid keyring record: expected key command")
	}
	fields := make(map[string][]string)
	var password []byte
	var encodedPasswords [][]byte
	passwordCount := 0
	malformed := false
	keepPassword := false
	defer func() {
		if !keepPassword {
			clear(password)
		}
		for _, encoded := range encodedPasswords {
			clear(encoded)
		}
	}()
	for len(bytes.TrimSpace(rest)) != 0 {
		token, remaining, err := nextFactotumToken(rest)
		if err != nil {
			return nil, nil, err
		}
		rest = remaining
		index := bytes.IndexByte(token, '=')
		if index < 1 {
			if bytes.Equal(token, []byte("!password?")) {
				continue
			}
			if includeSecret {
				return nil, nil, errors.New("invalid keyring field")
			}
			malformed = true
			continue
		}
		name := string(token[:index])
		if name == "!password" {
			passwordCount++
			if includeSecret {
				encodedPasswords = append(encodedPasswords, bytes.Clone(token[index+1:]))
			}
		} else {
			fields[name] = append(fields[name], string(token[index+1:]))
		}
	}
	if !containsFieldValue(fields["proto"], "pass") || !containsFieldValue(fields["service"], keyringService) {
		return nil, nil, nil
	}

	proto, err := requiredFactotumField(fields, "proto")
	if err != nil {
		return nil, nil, err
	}
	service, err := requiredFactotumField(fields, "service")
	if err != nil {
		return nil, nil, err
	}
	if proto != "pass" || service != keyringService {
		return nil, nil, nil
	}
	collection, err := requiredFactotumField(fields, "collection")
	if err != nil {
		return nil, nil, err
	}
	if collection != "login" {
		return nil, nil, nil
	}
	if malformed {
		return nil, nil, errors.New("invalid keyring field")
	}
	itemID, err := requiredFactotumField(fields, "id")
	if err != nil {
		return nil, nil, err
	}
	label, err := requiredFactotumField(fields, "label")
	if err != nil {
		return nil, nil, err
	}
	if includeSecret && passwordCount != 1 {
		return nil, nil, errors.New("keyring record must contain exactly one password field")
	}
	if !includeSecret && passwordCount > 1 {
		return nil, nil, errors.New("keyring record contains multiple password fields")
	}
	contentType, err := requiredFactotumField(fields, "mimetype")
	if err != nil {
		return nil, nil, err
	}
	text, err := textSecret(contentType)
	if err != nil {
		return nil, nil, err
	}
	if includeSecret {
		if text {
			password = bytes.Clone(encodedPasswords[0])
			if err := validateTextSecret(password); err != nil {
				return nil, nil, errors.New("invalid text keyring secret")
			}
		} else {
			password = make([]byte, base64.StdEncoding.DecodedLen(len(encodedPasswords[0])))
			n, err := base64.StdEncoding.Decode(password, encodedPasswords[0])
			if err != nil {
				return nil, nil, errors.New("invalid base64 keyring secret")
			}
			password = password[:n]
		}
	}
	createdText, err := requiredFactotumField(fields, "ctime")
	if err != nil {
		return nil, nil, err
	}
	created, err := strconv.ParseUint(createdText, 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode keyring creation time: %w", err)
	}
	modifiedText, err := requiredFactotumField(fields, "mtime")
	if err != nil {
		return nil, nil, err
	}
	modified, err := strconv.ParseUint(modifiedText, 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode keyring modification time: %w", err)
	}

	attributes := make(map[string]string)
	for _, value := range fields["attr"] {
		separator := strings.IndexByte(value, '=')
		if separator < 0 {
			return nil, nil, fmt.Errorf("invalid keyring attribute %q", value)
		}
		name, err := url.PathUnescape(value[:separator])
		if err != nil {
			return nil, nil, errors.New("invalid encoded keyring attribute name")
		}
		if _, exists := attributes[name]; exists {
			return nil, nil, fmt.Errorf("duplicate keyring attribute %q", name)
		}
		attributes[name] = value[separator+1:]
	}
	userName, err := requiredFactotumField(fields, "user")
	if err != nil {
		return nil, nil, err
	}
	if userName != "" {
		if existing, ok := attributes["username"]; ok && existing != userName {
			return nil, nil, errors.New("keyring user field conflicts with username attribute")
		}
		attributes["username"] = userName
	}

	collectionPath := dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	path := dbus.ObjectPath(fmt.Sprintf("%s/%s", collectionPath, itemID))
	if !collectionPath.IsValid() || !path.IsValid() {
		return nil, nil, errors.New("keyring record contains an invalid collection or item identifier")
	}
	item := &itemRecord{
		path:           path,
		collectionPath: collectionPath,
		label:          label,
		attributes:     attributes,
		contentType:    contentType,
		created:        created,
		modified:       modified,
	}
	if !includeSecret {
		return nil, item, nil
	}
	keepPassword = true
	return &storedRecord{itemRecord: item, value: password}, item, nil
}

func containsFieldValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func requiredFactotumField(fields map[string][]string, key string) (string, error) {
	values := fields[key]
	if len(values) != 1 {
		return "", fmt.Errorf("keyring record must contain exactly one %q field", key)
	}
	return values[0], nil
}
