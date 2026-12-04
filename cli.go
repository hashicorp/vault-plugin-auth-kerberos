// Copyright IBM Corp. 2018, 2025
// SPDX-License-Identifier: MPL-2.0

package kerberos

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/hashicorp/errwrap"
	"github.com/hashicorp/vault/api"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

// CLIHandler fulfills Vault's LoginHandler interface.
type CLIHandler struct {
	// BinaryName is the executable shown in help. It defaults to "vault".
	BinaryName string
}

// Auth takes a client and a config map, and returns a secret if appropriate.
func (h *CLIHandler) Auth(c *api.Client, m map[string]string) (*api.Secret, error) {
	mount, ok := m["mount"]
	if !ok {
		mount = "kerberos"
	}
	service := m["service"]
	if service == "" {
		return nil, errors.New(`"service" is required`)
	}
	realm := m["realm"]
	username := m["username"]
	keytabPath := m["keytab_path"]
	if keytabPath != "" {
		if username == "" {
			return nil, errors.New(`"username" is required`)
		}
		if realm == "" {
			return nil, errors.New(`"realm" is required`)
		}
	}

	krb5ConfPath := m["krb5conf_path"]
	if krb5ConfPath == "" {
		return nil, errors.New(`"krb5conf_path" is required`)
	}

	disableFAST := false
	disableFASTNegotiation := m["disable_fast_negotiation"]
	if disableFASTNegotiation != "" {
		setting, err := strconv.ParseBool(disableFASTNegotiation)
		if err != nil {
			return nil, fmt.Errorf(`invalid value "%s" for disable_fast_negotiation, must be "true" or "false"`, disableFASTNegotiation)
		}
		disableFAST = setting
	}

	removeInstanceName := false
	removeinstanceNameRaw := m["remove_instance_name"]
	if removeinstanceNameRaw != "" {
		setting, err := strconv.ParseBool(removeinstanceNameRaw)
		if err != nil {
			return nil, fmt.Errorf(`invalid value "%s" for remove_instance_name, must be "true" or "false"`, removeinstanceNameRaw)
		}
		removeInstanceName = setting
	}

	loginCfg := &LoginCfg{
		Username:               username,
		Service:                service,
		Realm:                  realm,
		KeytabPath:             keytabPath,
		Krb5ConfPath:           krb5ConfPath,
		DisableFASTNegotiation: disableFAST,
		RemoveInstanceName:     removeInstanceName,
	}

	authHeaderVal, err := GetAuthHeaderVal(loginCfg)
	if err != nil {
		return nil, err
	}
	c.AddHeader(spnego.HTTPHeaderAuthRequest, authHeaderVal)

	path := fmt.Sprintf("auth/%s/login", mount)

	secret, err := c.Logical().Write(path, nil)
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, errors.New("empty response from credential provider")
	}
	return secret, nil
}

func (h *CLIHandler) Help() string {
	binaryName := h.BinaryName
	if binaryName == "" {
		binaryName = "vault"
	}

	help := `
Usage: ` + binaryName + ` login -method=kerberos [CONFIG K=V...]

  The Kerberos auth method allows users to authenticate using Kerberos
  combined with LDAP.

  Example authentication:

      $ ` + binaryName + ` login -method=kerberos \
            -username=grace \
            -service="HTTP/ab10dfy3be7v.matrix.lan:8200" \
            -realm=MATRIX.LAN \
            -keytab_path=/etc/krb5/krb5.keytab \
            -krb5conf_path=/etc/krb5.conf

Configuration:

  krb5conf_path=<string>
      The path to a valid krb5.conf file describing how to communicate with the Kerberos environment.

  keytab_path=<string>
      The path to the keytab in which the entry lives for the entity authenticating to Vault.

  username=<string>
      The username for the entry _within_ the keytab to use for logging into Kerberos.

  service=<string>
      The service principal name to use in obtaining a service ticket for gaining a SPNEGO token.

  realm=<string>
      The name of the Kerberos realm.

  disable_fast_negotiation=<bool>
      When set to true, disables the FAST pre-authentication framework.

  remove_instance_name=<bool>
      When set to true, strips instance names from the principal name in the keytab file.
`

	return strings.TrimSpace(help)
}

// LoginCfg is a struct with explicitly-named string fields to prevent
// bugs related to incorrectly ordering the strings being passed into
// GetAuthHeaderVal.
type LoginCfg struct {
	Username, Service, Realm, KeytabPath, Krb5ConfPath string

	// FAST is a pre-authentication framework for Kerberos. It includes
	// a mechanism for tunneling pre-authentication exchanges using armoured
	// KDC messages. FAST provides increased resistance to passive password
	// guessing attacks.
	// Some common Kerberos implementations do not support FAST negotiation.
	DisableFASTNegotiation bool

	// Some keytab creators include FQDN in the username, which can cause
	// issues during login when finding the user principal name in LDAP.
	// When true, we will strip out any data after the username.
	RemoveInstanceName bool
}

// FindCCache tries to find the kerberos ticket cache
func FindCCache() (string, error) {
	env := os.Getenv("KRB5CCNAME")
	if env != "" {
		if strings.HasPrefix(env, "FILE:") {
			return strings.Replace(env, "FILE:", "", 1), nil
		}
		return env, errors.New("invalid cache location (only FILE:/ supported)")
	}

	// The second step would be to look at the kerberos config, however libgokrb5 doesn't implement this particular
	// setting. Instead, we then default to "the default"
	return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid()), nil
}

// GetCCache makes sure we can read the ticket cache, if there is any
func GetCCache() (string, error) {
	val, err := FindCCache()
	if err != nil {
		return val, err
	}
	_, err = os.Stat(val)
	if err != nil {
		return "", errwrap.Wrapf("couldn't read ticket cache: {{err}}", err)
	}
	return val, nil
}

// GetAuthHeaderVal is a convenience function that takes a given loginCfg
// and returns the value for the "Authorization" header that should be
// provided to Vault for a successful SPNEGO login.
func GetAuthHeaderVal(loginCfg *LoginCfg) (string, error) {
	krb5Conf, err := config.Load(loginCfg.Krb5ConfPath)
	if err != nil {
		return "", errwrap.Wrapf("couldn't parse krb5Conf: {{err}}", err)
	}

	settings := []func(*client.Settings){
		client.AssumePreAuthentication(true),
	}
	if loginCfg.DisableFASTNegotiation {
		settings = append(settings, client.DisablePAFXFAST(true))
	}

	var cl *client.Client
	if loginCfg.KeytabPath != "" {
		kt, err := keytab.Load(loginCfg.KeytabPath)
		if err != nil {
			return "", errwrap.Wrapf("couldn't load keytab: {{err}}", err)
		}

		if loginCfg.RemoveInstanceName {
			removeInstanceNameFromKeytab(kt)
		}

		cl = client.NewWithKeytab(loginCfg.Username, loginCfg.Realm, kt, krb5Conf, settings...)
	} else {
		loc, err := GetCCache()
		if err != nil {
			return "", errwrap.Wrapf("couldn't find ticket cache: {{err}}", err)
		}
		ccache, err := credentials.LoadCCache(loc)
		if err != nil {
			return "", errwrap.Wrapf("couldn't load ticket cache: {{err}}", err)
		}
		cl, err = client.NewFromCCache(ccache, krb5Conf, settings...)
		if err != nil {
			return "", errwrap.Wrapf("couldn't create KRB client: {{err}}", err)
		}
	}

	if err := cl.Login(); err != nil {
		return "", errwrap.Wrapf("couldn't log in: {{err}}", err)
	}
	defer cl.Destroy()

	spnegoClient := spnego.SPNEGOClient(cl, loginCfg.Service)
	if err := spnegoClient.AcquireCred(); err != nil {
		return "", errwrap.Wrapf("couldn't acquire client credential: {{err}}", err)
	}

	spnegoToken, err := spnegoClient.InitSecContext()
	if err != nil {
		return "", errwrap.Wrapf("couldn't initialize context: {{err}}", err)
	}

	marshalledToken, err := spnegoToken.Marshal()
	if err != nil {
		return "", errwrap.Wrapf("couldn't marshal SPNEGO: {{err}}", err)
	}
	authHeaderVal := "Negotiate " + base64.StdEncoding.EncodeToString(marshalledToken)
	return authHeaderVal, nil
}

func removeInstanceNameFromKeytab(kt *keytab.Keytab) {
	for index := range kt.Entries {
		user := splitUsername(kt.Entries[index].Principal.String())
		if len(user) > 1 {
			kt.Entries[index].Principal.Components = []string{user[0]}
			kt.Entries[index].Principal.NumComponents = int16(len(kt.Entries[index].Principal.Components))
		}
	}
}

func splitUsername(username string) []string {
	return strings.Split(username, "/")
}
