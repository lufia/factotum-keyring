package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"
	"github.com/forsyth/auth/secstore"
	dbus "github.com/godbus/dbus/v5"
)

const (
	keyringFileName      = "keyring"
	keyringService       = "keyring"
	maxFactotumRPC       = 2048
	maxFactotumKeyFields = 256
)

type keyringBackend interface {
	Load() ([]*storedRecord, error)
	Save([]*storedRecord) error
	Apply([]*storedRecord) error
	GetSecret(*itemRecord) ([]byte, error)
}

type secstoreBackend struct{}

func mountFactotum() (*client.Fsys, error) {
	current, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("determine factotum user: %w", err)
	}
	conn, err := client.DialService("factotum")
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

func (secstoreBackend) GetSecret(record *itemRecord) (value []byte, err error) {
	value = make([]byte, base64.StdEncoding.DecodedLen(maxFactotumRPC))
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
	if _, err := factotumRPC(rpc, []byte(start), false, nil); err != nil {
		return 0, err
	}
	var n int
	withSecretMode(func() {
		n, err = factotumRPC(rpc, []byte("read "), true, value)
	})
	return n, err
}

type factotumRPCFile interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
}

func factotumRPC(rpc factotumRPCFile, request []byte, readSecret bool, output []byte) (int, error) {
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

func (secstoreBackend) Load() (records []*storedRecord, err error) {
	withSecretMode(func() {
		records, err = loadSecstore()
	})
	return records, err
}

func loadSecstore() ([]*storedRecord, error) {
	session, fileKey, err := openSecstore()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	defer secstore.EraseKey(fileKey)

	files, err := session.Files()
	if err != nil {
		return nil, fmt.Errorf("list secstore files: %w", err)
	}
	found := false
	for _, file := range files {
		if file.Name == keyringFileName {
			found = true
			break
		}
	}
	if !found {
		return []*storedRecord{}, nil
	}

	encrypted, err := session.GetFile(keyringFileName, 0)
	if err != nil {
		return nil, fmt.Errorf("read secstore %q: %w", keyringFileName, err)
	}
	defer clear(encrypted)
	if len(encrypted) < 32 {
		return nil, fmt.Errorf("secstore %q is too short to be a valid encrypted file", keyringFileName)
	}
	plain, err := secstore.Decrypt(encrypted, fileKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt secstore %q: %w", keyringFileName, err)
	}
	return parseKeyring(plain)
}

func (secstoreBackend) Save(records []*storedRecord) (err error) {
	withSecretMode(func() {
		err = saveSecstore(records)
	})
	return err
}

func saveSecstore(records []*storedRecord) error {
	plain, err := serializeKeyring(records)
	if err != nil {
		return err
	}
	defer clear(plain)
	session, fileKey, err := openSecstore()
	if err != nil {
		return err
	}
	defer session.Close()
	defer secstore.EraseKey(fileKey)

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
	if !bytes.Equal(verified, plain) {
		return fmt.Errorf("secstore %q did not retain the written contents", keyringFileName)
	}
	return nil
}

func (secstoreBackend) Apply(records []*storedRecord) error {
	return applyFactotumRecords(records)
}

func openSecstore() (*secstore.Secstore, []byte, error) {
	password := []byte(os.Getenv("SECSTORE_PASSWORD"))
	if len(password) == 0 {
		return nil, nil, errors.New("SECSTORE_PASSWORD is required")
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
		secstore.EraseKey(password)
		return nil, nil, errors.New("cannot determine secstore user; set SECSTORE_USER")
	}

	address := os.Getenv("SECSTORE")
	if address == "" {
		address = net.JoinHostPort("secstore", secstore.Port)
	}
	session, err := secstore.Dial("tcp", address)
	if err != nil {
		secstore.EraseKey(password)
		return nil, nil, fmt.Errorf("connect to secstore at %s: %w", address, err)
	}

	passwordHash := secstore.KeyHash(password)
	if err := session.Auth(username, passwordHash); err != nil {
		secstore.EraseKey(passwordHash)
		secstore.EraseKey(password)
		session.Close()
		return nil, nil, fmt.Errorf("authenticate to secstore as %s: %w", username, err)
	}
	secstore.EraseKey(passwordHash)
	if session.NeedPIN {
		pin := os.Getenv("SECSTORE_PIN")
		if pin == "" {
			secstore.EraseKey(password)
			session.Close()
			return nil, nil, errors.New("secstore requires a PIN; set SECSTORE_PIN")
		}
		if err := session.SendPIN(pin); err != nil {
			secstore.EraseKey(password)
			session.Close()
			return nil, nil, fmt.Errorf("authenticate secstore PIN: %w", err)
		}
	}

	fileKey := secstore.FileKey(password)
	secstore.EraseKey(password)
	return session, fileKey, nil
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

	err = writeFactotumControl(control, []byte("delkey service="+keyringService+"\n"))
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

func serializeKeyring(records []*storedRecord) ([]byte, error) {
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
	size := 0
	for _, record := range sorted {
		line, err := formatFactotumRecord(record)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
		size += len(line) + 1
	}
	output := make([]byte, 0, size)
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
	values := []string{record.collectionLabel, record.label, record.attributes["username"]}
	for key, value := range record.attributes {
		if strings.Contains(key, "=") {
			return nil, fmt.Errorf("attribute name %q contains '=' and cannot be stored in factotum", key)
		}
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
		"collection_label=" + quoteFactotum(record.collectionLabel),
		"label=" + quoteFactotum(record.label),
		"user=" + quoteFactotum(record.attributes["username"]),
		"created=" + strconv.FormatUint(record.created, 10),
		"modified=" + strconv.FormatUint(record.modified, 10),
		"content_type=" + quoteFactotum(base64.StdEncoding.EncodeToString([]byte(record.contentType))),
		"parameters=" + quoteFactotum(base64.StdEncoding.EncodeToString(record.parameters)),
	}
	keys := make([]string, 0, len(record.attributes))
	for key := range record.attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := key + "=" + record.attributes[key]
		fields = append(fields, "attr="+quoteFactotum(value))
	}
	if len(fields) > maxFactotumKeyFields {
		return nil, errors.New("too many fields for a factotum key")
	}
	prefix := strings.Join(fields, " ") + " !password='"
	encodedLen := base64.StdEncoding.EncodedLen(len(record.value))
	if 3+len(quoteFactotum(record.attributes["username"]))+1+2+encodedLen > maxFactotumRPC {
		return nil, errors.New("secret and username are too large for a factotum RPC response")
	}
	line := make([]byte, len(prefix)+encodedLen+1, len(prefix)+encodedLen+2)
	copy(line, prefix)
	base64.StdEncoding.Encode(line[len(prefix):len(prefix)+encodedLen], record.value)
	line[len(line)-1] = '\''
	return line, nil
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

func parseKeyring(contents []byte) ([]*storedRecord, error) {
	var records []*storedRecord
	for _, line := range bytes.Split(contents, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		record, err := parseFactotumRecord(line)
		if err != nil {
			eraseRecordSecrets(records)
			return nil, err
		}
		if record != nil {
			records = append(records, record)
		}
	}
	return records, nil
}

func parseFactotumRecord(line []byte) (*storedRecord, error) {
	first, rest, err := nextFactotumToken(line)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, []byte("key")) {
		return nil, errors.New("invalid keyring record: expected key command")
	}
	fields := make(map[string][]string)
	var password []byte
	passwordCount := 0
	keepPassword := false
	defer func() {
		if !keepPassword {
			clear(password)
		}
	}()
	for len(bytes.TrimSpace(rest)) != 0 {
		token, remaining, err := nextFactotumToken(rest)
		if err != nil {
			return nil, err
		}
		rest = remaining
		index := bytes.IndexByte(token, '=')
		if index < 1 {
			return nil, errors.New("invalid keyring field")
		}
		name := string(token[:index])
		if name == "!password" {
			passwordCount++
			if passwordCount != 1 {
				return nil, errors.New("keyring record contains multiple password fields")
			}
			encoded := token[index+1:]
			password = make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
			n, err := base64.StdEncoding.Decode(password, encoded)
			if err != nil {
				return nil, errors.New("invalid base64 keyring secret")
			}
			password = password[:n]
		} else {
			fields[name] = append(fields[name], string(token[index+1:]))
		}
	}
	proto, err := requiredFactotumField(fields, "proto")
	if err != nil {
		return nil, err
	}
	service, err := requiredFactotumField(fields, "service")
	if err != nil {
		return nil, err
	}
	if proto != "pass" || service != keyringService {
		return nil, nil
	}

	collection, err := requiredFactotumField(fields, "collection")
	if err != nil {
		return nil, err
	}
	itemID, err := requiredFactotumField(fields, "id")
	if err != nil {
		return nil, err
	}
	label, err := requiredFactotumField(fields, "label")
	if err != nil {
		return nil, err
	}
	collectionLabel, err := requiredFactotumField(fields, "collection_label")
	if err != nil {
		return nil, err
	}
	if passwordCount != 1 {
		return nil, errors.New("keyring record must contain exactly one password field")
	}
	encodedParameters, err := requiredFactotumField(fields, "parameters")
	if err != nil {
		return nil, err
	}
	parameters, err := base64.StdEncoding.DecodeString(encodedParameters)
	if err != nil {
		return nil, fmt.Errorf("decode keyring secret parameters: %w", err)
	}
	encodedContentType, err := requiredFactotumField(fields, "content_type")
	if err != nil {
		return nil, err
	}
	contentType, err := base64.StdEncoding.DecodeString(encodedContentType)
	if err != nil {
		return nil, fmt.Errorf("decode keyring content type: %w", err)
	}
	createdText, err := requiredFactotumField(fields, "created")
	if err != nil {
		return nil, err
	}
	created, err := strconv.ParseUint(createdText, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("decode keyring creation time: %w", err)
	}
	modifiedText, err := requiredFactotumField(fields, "modified")
	if err != nil {
		return nil, err
	}
	modified, err := strconv.ParseUint(modifiedText, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("decode keyring modification time: %w", err)
	}

	attributes := make(map[string]string)
	for _, value := range fields["attr"] {
		separator := strings.IndexByte(value, '=')
		if separator < 0 {
			return nil, fmt.Errorf("invalid keyring attribute %q", value)
		}
		name := value[:separator]
		if _, exists := attributes[name]; exists {
			return nil, fmt.Errorf("duplicate keyring attribute %q", name)
		}
		attributes[name] = value[separator+1:]
	}
	userName, err := requiredFactotumField(fields, "user")
	if err != nil {
		return nil, err
	}
	if userName != "" {
		if existing, ok := attributes["username"]; ok && existing != userName {
			return nil, errors.New("keyring user field conflicts with username attribute")
		}
		attributes["username"] = userName
	}

	collectionPath := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/%s", collection))
	path := dbus.ObjectPath(fmt.Sprintf("%s/%s", collectionPath, itemID))
	if !collectionPath.IsValid() || !path.IsValid() {
		return nil, errors.New("keyring record contains an invalid collection or item identifier")
	}
	keepPassword = true
	return &storedRecord{itemRecord: &itemRecord{
		path:            path,
		collectionPath:  collectionPath,
		collectionLabel: collectionLabel,
		label:           label,
		attributes:      attributes,
		parameters:      parameters,
		contentType:     string(contentType),
		created:         created,
		modified:        modified,
	}, value: password}, nil
}

func requiredFactotumField(fields map[string][]string, key string) (string, error) {
	values := fields[key]
	if len(values) != 1 {
		return "", fmt.Errorf("keyring record must contain exactly one %q field", key)
	}
	return values[0], nil
}
