// Copyright IBM Corp. 2018, 2026
// SPDX-License-Identifier: MPL-2.0

package kerberos

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/ory/dockertest/v3"
	"gopkg.in/jcmturner/goidentity.v3"
)

func setupTestBackend(t *testing.T) (logical.Backend, logical.Storage) {
	b, storage := getTestBackend(t)

	data := map[string]interface{}{
		"keytab":          testValidKeytab,
		"service_account": "testuser",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      configPath,
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(context.Background(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err: %s resp: %#v\n", err, resp)
	}

	return b, storage
}

func TestValidateTicketRealm(t *testing.T) {
	kt, err := parseKeytab(testValidKeytab)
	if err != nil {
		t.Fatal(err)
	}
	const clientRealm = "CLIENT.EXAMPLE"
	const serviceRealm = "TEST.GOKRB5"
	cl := &client.Client{Credentials: credentials.New("alice", clientRealm)}
	principal, _ := types.ParseSPNString("sysHTTP")
	now := time.Now().UTC()
	ticket, key, err := messages.NewTicket(cl.Credentials.CName(), clientRealm, principal, serviceRealm,
		types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 2, now, now, now.Add(time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	init, err := spnego.NewNegTokenInitKRB5(cl, ticket, key)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := spnego.SPNEGOToken{Init: true, NegTokenInit: init}
	token, err := wrapped.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"SPNEGO": token, "raw": init.MechTokenBytes} {
		t.Run(name, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString(data)
			for _, tc := range []struct {
				identity, upn string
				wantOK        bool
			}{
				{clientRealm, clientRealm, true},
				{clientRealm, "", true},
				{serviceRealm, serviceRealm, false},
				{serviceRealm, "", false},
				{clientRealm, strings.ToLower(clientRealm), false},
			} {
				err := validateTicketRealm(encoded, kt, "sysHTTP", tc.identity, tc.upn)
				if (err == nil) != tc.wantOK {
					t.Errorf("identity %q, upndomain %q: got %v, want success=%t", tc.identity, tc.upn, err, tc.wantOK)
				}
			}
		})
	}
}

func TestLoginRejectsSpoofedRealm(t *testing.T) {
	kt, err := parseKeytab(testValidKeytab)
	if err != nil {
		t.Fatal(err)
	}
	cl := &client.Client{Credentials: credentials.New("alice", "LOCAL.LAB")}
	principal, _ := types.ParseSPNString("sysHTTP")
	now := time.Now().UTC()
	ticket, key, err := messages.NewTicket(cl.Credentials.CName(), "OTHER.LAB", principal, "TEST.GOKRB5",
		types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 2, now, now, now.Add(time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	newHeader := func() string {
		init, err := spnego.NewNegTokenInitKRB5(cl, ticket, key)
		if err != nil {
			t.Fatal(err)
		}
		token, err := (&spnego.SPNEGOToken{Init: true, NegTokenInit: init}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return "Negotiate " + base64.StdEncoding.EncodeToString(token)
	}

	var domain string
	inner := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		domain = r.Context().Value(goidentity.CTXKey).(goidentity.Identity).Domain()
	})
	httpReq := &http.Request{Header: http.Header{"Authorization": {newHeader()}}, RemoteAddr: "127.0.0.1:8080"}
	spnego.SPNEGOKRB5Authenticate(inner, kt, service.KeytabPrincipal("sysHTTP")).ServeHTTP(&simpleResponseWriter{}, httpReq)
	if domain != "LOCAL.LAB" {
		t.Fatalf("gokrb5 identity domain = %q, want client-claimed %q", domain, "LOCAL.LAB")
	}

	b, storage := getTestBackend(t)
	for path, data := range map[string]map[string]interface{}{
		configPath:   {"keytab": testValidKeytab, "service_account": "sysHTTP"},
		ldapConfPath: {"url": "ldap://127.0.0.1:1"},
	} {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation, Path: path, Storage: storage, Data: data,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("configuring %s: err: %v resp: %#v", path, err, resp)
		}
	}
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "login", Storage: storage,
		Headers:    map[string][]string{"Authorization": {newHeader()}},
		Connection: &logical.Connection{RemoteAddr: "127.0.0.1"},
	})
	if resp == nil {
		t.Fatalf("expected a response, got nil (err: %v)", err)
	}
	body, _ := resp.Data[logical.HTTPRawBody].(string)
	if !strings.Contains(body, "does not match the authenticated identity") {
		t.Fatalf("expected realm-mismatch rejection, got %#v", resp)
	}
}

func TestLogin(t *testing.T) {
	b, storage := setupTestBackend(t)

	cleanup, connURL := prepareLDAPTestContainer(t)
	defer cleanup()

	ldapReq := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      ldapConfPath,
		Storage:   storage,
		Data: map[string]interface{}{
			"url": connURL,
		},
	}

	resp, err := b.HandleRequest(context.Background(), ldapReq)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err: %s resp: %#v\n", err, resp)
	}

	data := map[string]interface{}{
		"authorization": "",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "login",
		Storage:   storage,
		Data:      data,
		Connection: &logical.Connection{
			RemoteAddr: connURL,
		},
	}

	resp, err = b.HandleRequest(context.Background(), req)
	if err == nil || resp == nil || resp.IsError() {
		t.Fatalf("err: %s resp: %#v\n", err, resp)
	}

	if e, ok := err.(logical.HTTPCodedError); !ok || e.Code() != 401 {
		t.Fatalf("no 401 thrown. err: %s resp: %#v\n", err, resp)
	}

	if headerVal, ok := resp.Headers["www-authenticate"]; ok {
		if strings.Compare(headerVal[0], "Negotiate") != 0 {
			t.Fatalf("www-authenticate not set to Negotiate. err: %s resp: %#v\n", err, resp)
		}
	} else {
		t.Fatalf("no www-authenticate header. err: %s resp: %#v\n", err, resp)
	}
}

func prepareLDAPTestContainer(t *testing.T) (cleanup func(), retURL string) {
	pool, err := dockertest.NewPool("")
	if err != nil {
		t.Fatalf("Failed to connect to docker: %s", err)
	}

	runOpts := &dockertest.RunOptions{
		Repository: "osixia/openldap",
		Tag:        "1.5.0",
		Env:        []string{"LDAP_TLS=false"},
	}
	resource, err := pool.RunWithOptions(runOpts)
	if err != nil {
		t.Fatalf("Could not start local MSSQL docker container: %s", err)
	}

	cleanup = func() {
		if err := pool.Purge(resource); err != nil {
			t.Fatalf("Failed to cleanup local container: %s", err)
		}
	}

	ldapAddr := fmt.Sprintf("localhost:%s", resource.GetPort("389/tcp"))
	retURL = "ldap://" + ldapAddr

	// exponential backoff-retry
	if err = pool.Retry(func() error {
		conn, err := ldap.Dial("tcp", ldapAddr)
		if err != nil {
			return err
		}
		defer conn.Close()

		if err := conn.Bind("cn=admin,dc=example,dc=org", "admin"); err != nil {
			return err
		}

		searchRequest := ldap.NewSearchRequest(
			"dc=example,dc=org",
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0,
			0,
			false,
			"(&(objectClass=*))",
			[]string{"dn", "cn"},
			nil,
		)
		if _, err := conn.Search(searchRequest); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("Could not connect to ldap auth docker container: %s", err)
	}

	return
}
