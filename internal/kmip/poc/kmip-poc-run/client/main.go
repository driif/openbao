// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

// Command client exercises the OpenBao KMIP PoC listener with every
// supported protocol version (1.0-1.4) using github.com/ovh/kmip-go.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipclient"
	"github.com/ovh/kmip-go/ttlv"
)

var versions = []kmip.ProtocolVersion{kmip.V1_0, kmip.V1_1, kmip.V1_2, kmip.V1_3, kmip.V1_4}

func main() {
	addr := flag.String("addr", "127.0.0.1:5696", "KMIP listener address")
	ca := flag.String("ca", "", "CA certificate (PEM) of the KMIP listener")
	cert := flag.String("cert", "", "client certificate (PEM)")
	key := flag.String("key", "", "client private key (PEM)")
	serverName := flag.String("server-name", "localhost", "TLS server name")
	flag.Parse()

	failed := false
	for _, v := range versions {
		if err := run(*addr, *ca, *cert, *key, *serverName, v); err != nil {
			fmt.Printf("KMIP %s  FAIL  %v\n", v, err)
			failed = true
			continue
		}
		fmt.Printf("KMIP %s  OK\n", v)
	}
	if failed {
		os.Exit(1)
	}
}

func step(name string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	fmt.Printf("    %-22s ok\n", name)
	return nil
}

func run(addr, ca, cert, key, serverName string, v kmip.ProtocolVersion) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := kmipclient.DialContext(
		ctx, addr,
		kmipclient.WithRootCAFile(ca),
		kmipclient.WithClientCertFiles(cert, key),
		kmipclient.WithServerName(serverName),
		kmipclient.WithKmipVersions(v),
	)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer client.Close()
	fmt.Printf("KMIP %s  negotiated %s\n", v, client.Version())

	name := fmt.Sprintf("poc-key-%s-%d", v, time.Now().UnixNano())

	created, err := client.Create().
		AES(256, kmip.CryptographicUsageEncrypt|kmip.CryptographicUsageDecrypt).
		WithName(name).
		ExecContext(ctx)
	if err := step("Create", err); err != nil {
		return err
	}
	id := created.UniqueIdentifier
	fmt.Printf("    %-22s %s\n", "  unique identifier", id)

	_, err = client.Activate(id).ExecContext(ctx)
	if err := step("Activate", err); err != nil {
		return err
	}

	got, err := client.Get(id).ExecContext(ctx)
	if err := step("Get", err); err != nil {
		return err
	}
	material, err := got.SymmetricKey()
	if err := step("  decode key", err); err != nil {
		return err
	}
	fmt.Printf("    %-22s %d bits\n", "  key length", len(material)*8)

	located, err := client.Locate().WithName(name).ExecContext(ctx)
	if err == nil && (len(located.UniqueIdentifier) != 1 || located.UniqueIdentifier[0] != id) {
		err = fmt.Errorf("expected [%s], got %v", id, located.UniqueIdentifier)
	}
	if err := step("Locate by Name", err); err != nil {
		return err
	}

	_, err = client.AddAttribute(id, "x-owner", "poc").ExecContext(ctx)
	if err := step("Add Attribute", err); err != nil {
		return err
	}

	attrs, err := client.GetAttributes(id, kmip.AttributeNameState).ExecContext(ctx)
	if err == nil {
		if len(attrs.Attribute) != 1 || attrs.Attribute[0].AttributeValue != kmip.StateActive {
			err = fmt.Errorf("unexpected state %v", attrs.Attribute)
		}
	}
	if err := step("Get Attributes", err); err != nil {
		return err
	}

	_, err = client.Revoke(id).WithRevocationReasonCode(kmip.RevocationReasonCodeCessationOfOperation).ExecContext(ctx)
	if err := step("Revoke", err); err != nil {
		return err
	}

	_, err = client.Destroy(id).ExecContext(ctx)
	if err := step("Destroy", err); err != nil {
		return err
	}

	_, err = client.Get(id).ExecContext(ctx)
	if err == nil {
		return fmt.Errorf("Get after Destroy unexpectedly succeeded")
	}
	_ = step("Get after Destroy fails", nil)

	regKey := bytes.Repeat([]byte{0x5a}, 16)
	reg, err := client.Register().
		SymmetricKey(kmip.CryptographicAlgorithmAES, kmip.CryptographicUsageEncrypt, regKey).
		ExecContext(ctx)
	if err := step("Register", err); err != nil {
		return err
	}
	got, err = client.Get(reg.UniqueIdentifier).ExecContext(ctx)
	if err == nil {
		var m []byte
		if m, err = got.SymmetricKey(); err == nil && !bytes.Equal(m, regKey) {
			err = fmt.Errorf("registered key material mismatch")
		}
	}
	if err := step("Get registered", err); err != nil {
		return err
	}

	q, err := client.Query().Operations().Objects().ExecContext(ctx)
	if err := step("Query", err); err != nil {
		return err
	}
	if len(q.Operations) > 0 {
		var ops []string
		for _, op := range q.Operations {
			ops = append(ops, ttlv.EnumStr(op))
		}
		fmt.Printf("    %-22s %v\n", "  operations", ops)
	}
	return nil
}
