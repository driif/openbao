// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

// Command kmipctl runs single KMIP operations against the OpenBao KMIP
// listener, one operation per invocation, so each one can be traced or
// debugged on its own.
//
//	kmipctl [global flags] <operation> [operation flags]
//
// Run `kmipctl help` for the list of operations.
package main

import (
	"context"
	"crypto/rand"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipclient"
	"github.com/ovh/kmip-go/payloads"
	"github.com/ovh/kmip-go/ttlv"
)

type globalOpts struct {
	addr, ca, cert, key, serverName, version string
	timeout                                  time.Duration
}

type operation struct {
	name    string
	summary string
	run     func(ctx context.Context, c *kmipclient.Client, args []string) error
}

var operations = []operation{
	{"create", "create an AES key (Create)", opCreate},
	{"register", "register client-supplied AES key material (Register)", opRegister},
	{"get", "fetch key material (Get)", opGet},
	{"get-attributes", "read attributes of an object (Get Attributes)", opGetAttributes},
	{"get-attribute-list", "list attribute names of an object (Get Attribute List)", opGetAttributeList},
	{"locate", "search objects by attributes (Locate)", opLocate},
	{"activate", "move an object to Active (Activate)", opActivate},
	{"revoke", "revoke an object (Revoke)", opRevoke},
	{"destroy", "destroy an object (Destroy)", opDestroy},
	{"add-attribute", "add Name / Object Group / Contact Information / x-* (Add Attribute)", opAddAttribute},
	{"modify-attribute", "modify an attribute value at an index (Modify Attribute)", opModifyAttribute},
	{"delete-attribute", "delete an attribute value at an index (Delete Attribute)", opDeleteAttribute},
	{"query", "list server operations, objects and vendor (Query)", opQuery},
	{"discover-versions", "list protocol versions the server supports (Discover Versions)", opDiscoverVersions},
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultWorkDir() string {
	if w := os.Getenv("WORK"); w != "" {
		return w
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "bao-kmip-debug")
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func run(args []string) error {
	work := defaultWorkDir()
	var g globalOpts
	fs := flag.NewFlagSet("kmipctl", flag.ContinueOnError)
	fs.StringVar(&g.addr, "addr", envOr("KMIP_ADDR", "127.0.0.1:5696"), "KMIP listener address (env KMIP_ADDR)")
	fs.StringVar(&g.ca, "ca", envOr("KMIP_CA", filepath.Join(work, "ca.pem")), "CA certificate of the listener (env KMIP_CA)")
	fs.StringVar(&g.cert, "cert", envOr("KMIP_CERT", filepath.Join(work, "client.pem")), "client certificate (env KMIP_CERT)")
	fs.StringVar(&g.key, "key", envOr("KMIP_KEY", filepath.Join(work, "client.key")), "client private key (env KMIP_KEY)")
	fs.StringVar(&g.serverName, "server-name", "localhost", "TLS server name")
	fs.StringVar(&g.version, "version", "", "force a KMIP protocol version (1.0-1.4); default: negotiate")
	fs.DurationVar(&g.timeout, "timeout", 5*time.Minute, "overall timeout (long, so you can sit at breakpoints)")
	fs.Usage = func() { usage(fs) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() == 0 || fs.Arg(0) == "help" {
		usage(fs)
		return nil
	}

	var op *operation
	for i := range operations {
		if operations[i].name == fs.Arg(0) {
			op = &operations[i]
		}
	}
	if op == nil {
		return fmt.Errorf("unknown operation %q (run `kmipctl help`)", fs.Arg(0))
	}

	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()

	opts := []kmipclient.Option{
		kmipclient.WithRootCAFile(g.ca),
		kmipclient.WithClientCertFiles(g.cert, g.key),
		kmipclient.WithServerName(g.serverName),
	}
	if g.version != "" {
		v, err := parseVersion(g.version)
		if err != nil {
			return err
		}
		opts = append(opts, kmipclient.WithKmipVersions(v))
	}
	client, err := kmipclient.DialContext(ctx, g.addr, opts...)
	if err != nil {
		return fmt.Errorf("dial %s: %w", g.addr, err)
	}
	defer client.Close()
	fmt.Fprintf(os.Stderr, "# connected to %s, KMIP %s\n", g.addr, client.Version())

	return op.run(ctx, client, fs.Args()[1:])
}

func usage(fs *flag.FlagSet) {
	out := fs.Output()
	fmt.Fprintln(out, "usage: kmipctl [global flags] <operation> [operation flags]")
	fmt.Fprintln(out, "\noperations (run `kmipctl <operation> -h` for flags):")
	for _, op := range operations {
		fmt.Fprintf(out, "  %-20s %s\n", op.name, op.summary)
	}
	fmt.Fprintln(out, "\nglobal flags:")
	fs.PrintDefaults()
}

// ---- flag helpers ----------------------------------------------------------

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func newFlags(name string) *flag.FlagSet {
	return flag.NewFlagSet("kmipctl "+name, flag.ExitOnError)
}

// parseArgs parses flags and returns the positional object id, which may come
// before or after the flags (Go's flag package stops at the first non-flag).
func parseArgs(fs *flag.FlagSet, args []string) string {
	var pos string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if pos == "" && fs.NArg() > 0 {
		pos = fs.Arg(0)
	}
	return pos
}

func requireID(id, pos string) (string, error) {
	if id == "" {
		id = pos
	}
	if id == "" {
		return "", errors.New("missing object id (-id <uid> or positional)")
	}
	return id, nil
}

func parseVersion(s string) (kmip.ProtocolVersion, error) {
	switch s {
	case "1.0":
		return kmip.V1_0, nil
	case "1.1":
		return kmip.V1_1, nil
	case "1.2":
		return kmip.V1_2, nil
	case "1.3":
		return kmip.V1_3, nil
	case "1.4":
		return kmip.V1_4, nil
	}
	return kmip.ProtocolVersion{}, fmt.Errorf("unsupported version %q (want 1.0-1.4)", s)
}

var usageBits = map[string]kmip.CryptographicUsageMask{
	"sign":         kmip.CryptographicUsageSign,
	"verify":       kmip.CryptographicUsageVerify,
	"encrypt":      kmip.CryptographicUsageEncrypt,
	"decrypt":      kmip.CryptographicUsageDecrypt,
	"wrap":         kmip.CryptographicUsageWrapKey,
	"unwrap":       kmip.CryptographicUsageUnwrapKey,
	"export":       kmip.CryptographicUsageExport,
	"mac-generate": kmip.CryptographicUsageMACGenerate,
	"mac-verify":   kmip.CryptographicUsageMACVerify,
	"derive":       kmip.CryptographicUsageDeriveKey,
}

func parseUsage(s string) (kmip.CryptographicUsageMask, error) {
	if n, err := strconv.ParseUint(s, 0, 32); err == nil {
		return kmip.CryptographicUsageMask(n), nil
	}
	var m kmip.CryptographicUsageMask
	for _, part := range strings.Split(s, ",") {
		b, ok := usageBits[strings.TrimSpace(strings.ToLower(part))]
		if !ok {
			return 0, fmt.Errorf("unknown usage %q (known: %s, or a number)", part, strings.Join(sortedKeys(usageBits), ","))
		}
		m |= b
	}
	return m, nil
}

var states = map[string]kmip.State{
	"preactive":             kmip.StatePreActive,
	"active":                kmip.StateActive,
	"deactivated":           kmip.StateDeactivated,
	"compromised":           kmip.StateCompromised,
	"destroyed":             kmip.StateDestroyed,
	"destroyed-compromised": kmip.StateDestroyedCompromised,
}

var revocationReasons = map[string]kmip.RevocationReasonCode{
	"unspecified":         kmip.RevocationReasonCodeUnspecified,
	"key-compromise":      kmip.RevocationReasonCodeKeyCompromise,
	"ca-compromise":       kmip.RevocationReasonCodeCACompromise,
	"affiliation-changed": kmip.RevocationReasonCodeAffiliationChanged,
	"superseded":          kmip.RevocationReasonCodeSuperseded,
	"cessation":           kmip.RevocationReasonCodeCessationOfOperation,
	"privilege-withdrawn": kmip.RevocationReasonCodePrivilegeWithdrawn,
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// parseTime accepts "now", a Go duration relative to now ("+1h", "-10m"),
// or an RFC 3339 timestamp.
func parseTime(s string) (time.Time, error) {
	if s == "now" {
		return time.Now(), nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(d), nil
	}
	return time.Parse(time.RFC3339, s)
}

// attrFlags holds the attributes shared by create, register and locate.
type attrFlags struct {
	names, groups, custom multiFlag
	contact               string
}

func (a *attrFlags) register(fs *flag.FlagSet) {
	fs.Var(&a.names, "name", "Name attribute (repeatable)")
	fs.Var(&a.groups, "group", "Object Group attribute (repeatable)")
	fs.Var(&a.custom, "attr", "custom attribute x-<name>=<value> (repeatable)")
}

func (a *attrFlags) attributes() ([]kmip.Attribute, error) {
	var out []kmip.Attribute
	for _, n := range a.names {
		out = append(out, kmip.Attribute{
			AttributeName:  kmip.AttributeNameName,
			AttributeValue: kmip.Name{NameValue: n, NameType: kmip.NameTypeUninterpretedTextString},
		})
	}
	for _, g := range a.groups {
		out = append(out, kmip.Attribute{AttributeName: kmip.AttributeNameObjectGroup, AttributeValue: g})
	}
	if a.contact != "" {
		out = append(out, kmip.Attribute{AttributeName: kmip.AttributeNameContactInformation, AttributeValue: a.contact})
	}
	for _, kv := range a.custom {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, "x-") {
			return nil, fmt.Errorf("invalid -attr %q, want x-<name>=<value>", kv)
		}
		out = append(out, kmip.Attribute{AttributeName: kmip.AttributeName(k), AttributeValue: v})
	}
	return out, nil
}

// ---- output helpers --------------------------------------------------------

func fmtValue(v any) string {
	switch t := v.(type) {
	case kmip.Name:
		return t.NameValue
	case time.Time:
		return t.Format(time.RFC3339)
	case kmip.RevocationReason:
		s := fmtValue(t.RevocationReasonCode)
		if t.RevocationMessage != "" {
			s += " (" + t.RevocationMessage + ")"
		}
		return s
	case encoding.TextMarshaler:
		if b, err := t.MarshalText(); err == nil {
			return string(b)
		}
	case ttlv.Value:
		return fmt.Sprintf("%v", t.Value)
	case *ttlv.Value:
		return fmt.Sprintf("%v", t.Value)
	}
	return fmt.Sprintf("%v", v)
}

func printAttributes(attrs []kmip.Attribute) {
	for _, a := range attrs {
		name := string(a.AttributeName)
		if a.AttributeIndex != nil {
			name = fmt.Sprintf("%s[%d]", name, *a.AttributeIndex)
		}
		fmt.Printf("%-32s %s\n", name, fmtEnum(a.AttributeValue))
	}
}

// fmtEnum renders KMIP enumerations by name where possible.
func fmtEnum(v any) string {
	switch t := v.(type) {
	case kmip.State:
		return ttlv.EnumStr(t)
	case kmip.ObjectType:
		return ttlv.EnumStr(t)
	case kmip.CryptographicAlgorithm:
		return ttlv.EnumStr(t)
	case kmip.Operation:
		return ttlv.EnumStr(t)
	}
	return fmtValue(v)
}

// ---- operations ------------------------------------------------------------

func opCreate(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("create")
	length := fs.Int("length", 256, "AES key length: 128 or 256")
	usage := fs.String("usage", "encrypt,decrypt", "usage mask: comma list or number")
	activation := fs.String("activation-date", "", "Activation Date: now, +1h, RFC 3339")
	var a attrFlags
	a.register(fs)
	fs.StringVar(&a.contact, "contact", "", "Contact Information attribute")
	_ = fs.Parse(args)

	mask, err := parseUsage(*usage)
	if err != nil {
		return err
	}
	attrs, err := a.attributes()
	if err != nil {
		return err
	}
	if *activation != "" {
		t, err := parseTime(*activation)
		if err != nil {
			return fmt.Errorf("activation-date: %w", err)
		}
		attrs = append(attrs, kmip.Attribute{AttributeName: kmip.AttributeNameActivationDate, AttributeValue: t})
	}
	resp, err := c.Create().AES(*length, mask).WithAttributes(attrs...).ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Println(resp.UniqueIdentifier)
	return nil
}

func opRegister(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("register")
	keyHex := fs.String("key-hex", "", "key material, hex")
	keyB64 := fs.String("key-b64", "", "key material, base64")
	random := fs.Int("random", 0, "generate random key material of this many bits (128 or 256)")
	usage := fs.String("usage", "encrypt,decrypt", "usage mask: comma list or number")
	var a attrFlags
	a.register(fs)
	fs.StringVar(&a.contact, "contact", "", "Contact Information attribute")
	_ = fs.Parse(args)

	var material []byte
	var err error
	switch {
	case *keyHex != "":
		material, err = hex.DecodeString(*keyHex)
	case *keyB64 != "":
		material, err = base64.StdEncoding.DecodeString(*keyB64)
	case *random > 0:
		material = make([]byte, *random/8)
		_, err = rand.Read(material)
		fmt.Fprintf(os.Stderr, "# generated key: %s\n", hex.EncodeToString(material))
	default:
		return errors.New("one of -key-hex, -key-b64 or -random is required")
	}
	if err != nil {
		return err
	}
	mask, err := parseUsage(*usage)
	if err != nil {
		return err
	}
	attrs, err := a.attributes()
	if err != nil {
		return err
	}
	resp, err := c.Register().SymmetricKey(kmip.CryptographicAlgorithmAES, mask, material).
		WithAttributes(attrs...).ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Println(resp.UniqueIdentifier)
	return nil
}

func opGet(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("get")
	id := fs.String("id", "", "object unique identifier")
	enc := fs.String("encoding", "hex", "output encoding: hex or base64")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	resp, err := c.Get(uid).ExecContext(ctx)
	if err != nil {
		return err
	}
	key, err := resp.SymmetricKey()
	if err != nil {
		return err
	}
	fmt.Printf("%-12s %s\n", "id", resp.UniqueIdentifier)
	fmt.Printf("%-12s %s\n", "type", ttlv.EnumStr(resp.ObjectType))
	fmt.Printf("%-12s %d\n", "bits", len(key)*8)
	if *enc == "base64" {
		fmt.Printf("%-12s %s\n", "key", base64.StdEncoding.EncodeToString(key))
	} else {
		fmt.Printf("%-12s %s\n", "key", hex.EncodeToString(key))
	}
	return nil
}

func opGetAttributes(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("get-attributes")
	id := fs.String("id", "", "object unique identifier")
	var names multiFlag
	fs.Var(&names, "attr", `attribute name to fetch, e.g. "State" or "x-owner" (repeatable; default: all)`)
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	var an []kmip.AttributeName
	for _, n := range names {
		an = append(an, kmip.AttributeName(n))
	}
	resp, err := c.GetAttributes(uid, an...).ExecContext(ctx)
	if err != nil {
		return err
	}
	printAttributes(resp.Attribute)
	return nil
}

func opGetAttributeList(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("get-attribute-list")
	id := fs.String("id", "", "object unique identifier")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	resp, err := c.GetAttributeList(uid).ExecContext(ctx)
	if err != nil {
		return err
	}
	for _, n := range resp.AttributeName {
		fmt.Println(n)
	}
	return nil
}

func opLocate(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("locate")
	length := fs.Int("length", 0, "Cryptographic Length filter")
	usage := fs.String("usage", "", "Cryptographic Usage Mask filter")
	state := fs.String("state", "", "State filter: "+strings.Join(sortedKeys(states), ", "))
	maxItems := fs.Int("max", 0, "Maximum Items")
	offset := fs.Int("offset", 0, "Offset Items (KMIP 1.3+)")
	var a attrFlags
	a.register(fs)
	_ = fs.Parse(args)

	attrs, err := a.attributes()
	if err != nil {
		return err
	}
	ex := c.Locate().WithAttributes(attrs...)
	if *length > 0 {
		ex = ex.WithAttribute(kmip.AttributeNameCryptographicLength, int32(*length))
	}
	if *usage != "" {
		m, err := parseUsage(*usage)
		if err != nil {
			return err
		}
		ex = ex.WithAttribute(kmip.AttributeNameCryptographicUsageMask, m)
	}
	if *state != "" {
		st, ok := states[strings.ToLower(*state)]
		if !ok {
			return fmt.Errorf("unknown state %q", *state)
		}
		ex = ex.WithAttribute(kmip.AttributeNameState, st)
	}
	if *maxItems > 0 {
		ex = ex.WithMaxItems(int32(*maxItems))
	}
	if *offset > 0 {
		ex = ex.WithOffset(int32(*offset))
	}
	resp, err := ex.ExecContext(ctx)
	if err != nil {
		return err
	}
	for _, id := range resp.UniqueIdentifier {
		fmt.Println(id)
	}
	if resp.LocatedItems != nil {
		fmt.Fprintf(os.Stderr, "# located items: %d\n", *resp.LocatedItems)
	}
	return nil
}

func opActivate(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("activate")
	id := fs.String("id", "", "object unique identifier")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	resp, err := c.Activate(uid).ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Println("activated", resp.UniqueIdentifier)
	return nil
}

func opRevoke(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("revoke")
	id := fs.String("id", "", "object unique identifier")
	reason := fs.String("reason", "cessation", "reason: "+strings.Join(sortedKeys(revocationReasons), ", "))
	msg := fs.String("message", "", "Revocation Message")
	compromise := fs.String("compromise-date", "", "Compromise Occurrence Date (now, -1h, RFC 3339); for key-compromise")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	code, ok := revocationReasons[*reason]
	if !ok {
		return fmt.Errorf("unknown reason %q", *reason)
	}
	ex := c.Revoke(uid).WithRevocationReasonCode(code)
	if *msg != "" {
		ex = ex.WithRevocationMessage(*msg)
	}
	if *compromise != "" {
		t, err := parseTime(*compromise)
		if err != nil {
			return fmt.Errorf("compromise-date: %w", err)
		}
		ex = ex.WithCompromiseOccurrenceDate(t)
	}
	resp, err := ex.ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Println("revoked", resp.UniqueIdentifier)
	return nil
}

func opDestroy(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("destroy")
	id := fs.String("id", "", "object unique identifier")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	resp, err := c.Destroy(uid).ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Println("destroyed", resp.UniqueIdentifier)
	return nil
}

// attrValue builds the value for Add/Modify Attribute: Name needs a Name
// structure, everything else supported is a Text String.
func attrValue(name, value string) any {
	if kmip.AttributeName(name) == kmip.AttributeNameName {
		return kmip.Name{NameValue: value, NameType: kmip.NameTypeUninterpretedTextString}
	}
	return value
}

func attrChangeFlags(op string) (*flag.FlagSet, *string, *string, *string, *int) {
	fs := newFlags(op)
	id := fs.String("id", "", "object unique identifier")
	name := fs.String("attr", "", `attribute name: "Name", "Object Group", "Contact Information" or x-<name>`)
	value := fs.String("value", "", "attribute value")
	index := fs.Int("index", -1, "Attribute Index (modify/delete; default 0)")
	return fs, id, name, value, index
}

func opAddAttribute(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs, id, name, value, _ := attrChangeFlags("add-attribute")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-attr is required")
	}
	resp, err := c.AddAttribute(uid, kmip.AttributeName(*name), attrValue(*name, *value)).ExecContext(ctx)
	if err != nil {
		return err
	}
	printAttributes([]kmip.Attribute{resp.Attribute})
	return nil
}

func opModifyAttribute(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs, id, name, value, index := attrChangeFlags("modify-attribute")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-attr is required")
	}
	ex := c.ModifyAttribute(uid, kmip.AttributeName(*name), attrValue(*name, *value))
	if *index >= 0 {
		ex = ex.WithIndex(int32(*index))
	}
	resp, err := ex.ExecContext(ctx)
	if err != nil {
		return err
	}
	printAttributes([]kmip.Attribute{resp.Attribute})
	return nil
}

func opDeleteAttribute(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs, id, name, _, index := attrChangeFlags("delete-attribute")
	pos := parseArgs(fs, args)
	uid, err := requireID(*id, pos)
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-attr is required")
	}
	ex := c.DeleteAttribute(uid, kmip.AttributeName(*name))
	if *index >= 0 {
		ex = ex.WithIndex(int32(*index))
	}
	resp, err := ex.ExecContext(ctx)
	if err != nil {
		return err
	}
	fmt.Print("deleted ")
	printAttributes([]kmip.Attribute{resp.Attribute})
	return nil
}

func opQuery(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("query")
	_ = fs.Parse(args)
	resp, err := c.Query().Operations().Objects().ServerInformation().ExecContext(ctx)
	if err != nil {
		return err
	}
	if resp.VendorIdentification != "" {
		fmt.Printf("%-12s %s\n", "vendor", resp.VendorIdentification)
	}
	var ops, objs []string
	for _, op := range resp.Operations {
		ops = append(ops, ttlv.EnumStr(op))
	}
	for _, ot := range resp.ObjectType {
		objs = append(objs, ttlv.EnumStr(ot))
	}
	fmt.Printf("%-12s %s\n", "operations", strings.Join(ops, ", "))
	fmt.Printf("%-12s %s\n", "objects", strings.Join(objs, ", "))
	return nil
}

func opDiscoverVersions(ctx context.Context, c *kmipclient.Client, args []string) error {
	fs := newFlags("discover-versions")
	_ = fs.Parse(args)
	resp, err := c.Request(ctx, &payloads.DiscoverVersionsRequestPayload{})
	if err != nil {
		return err
	}
	for _, v := range resp.(*payloads.DiscoverVersionsResponsePayload).ProtocolVersion {
		fmt.Println(v)
	}
	return nil
}
