## v0.18.2
### December 4, 2026

* VAULT-52848: chore: automated Go/dependency update via vault-plugin-release (#166)
* VAULT-52848: test: pin osixia/openldap image to 1.5.0 (#167)
* VAULT-51873: cli: support custom binary names in help (#165)
* Update changelog for v0.18.1 release (#164)

## v0.18.1
### October 23, 2026

* updated dependencies and go version (#163)
* Update changelog for v0.18.0 release (#161)

## v0.18.0
### September 11, 2026

* chore: automated Go/dependency update via vault-plugin-release (#159)
* Bump golang.org/x/crypto from 0.49.0 to 0.52.0 (#142)
* Update changelog for v0.17.1 release (#148)

## v0.17.1
### March 20, 2026

* golang vuln fix (#147)
* Automated dependency upgrades (#146)
* Update changelog for v0.17.0 release (#145)

## v0.17.0
### March 18, 2026

* prepare v0.17.0 release (#144)
* [COMPLIANCE] Update Copyright and License Headers (#143)
* chore: remove changie (#139)
* Update changelog for v0.16.0 release (#138)

## Unreleased
## v0.17.0
### March 17, 2026

IMPROVEMENTS:
* Update dependencies
  * go 1.25.1 => 1.26.1
  * github.com/hashicorp/cap/ldap v0.0.0-20250106213447-9047b8b3240f => v0.0.0-20250911140431-44d01434c285
  * github.com/hashicorp/vault/sdk v0.19.0 => v0.23.0
  * golang.org/x/text v0.27.0 => v0.31.0
  * golang.org/x/sys v0.34.0 => v0.38.0
  * golang.org/x/crypto v0.40.0 => v0.45.0
  * golang.org/x/net v0.42.0 => v0.47.0
  * github.com/hashicorp/vault/api v1.21.0 => v1.22.0
  * github.com/go-ldap/ldap/v3 v3.4.11 => v3.4.12

## v0.16.0
### October 3, 2025

* Upgrade Go Version (#137)
* Automated dependency upgrades (#128)
* init changie (#135)
* Add backport assistant workflow (#132)
* Add backport assistant workflow (#131)
* [Compliance] - PR Template Changes Required (#129)

## v0.15.0
### May 30, 2025

### IMPROVEMENTS
* Bump Go version to 1.24.3
* update dependencies
    * `github.com/go-ldap/ldap/v3` v3.4.10 -> v3.4.11\
    * `github.com/hashicorp/vault/sdk` v0.15.0 -> v0.17.0
    * `github.com/ory/dockertest/v3` v3.11.0 -> v3.12.0
    * `github.com/go-jose/go-jose/v4` v4.0.4 -> v4.0.5
    * `github.com/opencontainers/runc` v1.2.0 -> v1.2.6
    * `golang.org/x/crypto` v0.32.0 -> v0.36.0
    * `golang.org/x/net` v0.34.0 -> v0.37.0

## v0.14.0
### February 12, 2025

### IMPROVEMENTS
* Bump Go version to 1.23.6
* update dependencies
  * `github.com/go-ldap/ldap/v3` v3.4.8 -> v3.4.10
  * `github.com/hashicorp/vault/api` v1.14.0 -> v1.16.0
  * `github.com/hashicorp/vault/sdk` v0.13.0 -> v0.15.0
  * `github.com/ory/dockertest/v3` v3.10.0 -> v3.11.0

## v0.13.0
### September 3, 2024

### IMPROVEMENTS
* Bump Go version to 1.22.6
* update dependencies
  * `github.com/docker/docker v25.0.5+incompatible` -> v25.0.6+incompatible
  * `github.com/hashicorp/go-retryablehttp v0.7.6` -> v0.7.7
  * `github.com/hashicorp/vault/api` v1.13.0 -> v1.14.0
  * `github.com/hashicorp/vault/sdk` v0.12.0 -> v0.13.0

## v0.12.0
### May 21, 2024

### IMPROVEMENTS
* update dependencies

* `github.com/go-ldap/ldap/v3` v3.4.4 -> v3.4.8
* `github.com/hashicorp/go-hclog` v1.6.2 -> v1.6.3
* `github.com/hashicorp/vault/api` v1.11.0 -> v1.13.0
* `github.com/hashicorp/vault/sdk` v0.10.2 -> v0.12.0

## v0.11.0

### IMPROVEMENTS
* update dependencies
  * `github.com/go-ldap/ldap/v3` v3.4.4 -> v3.4.6
  * `github.com/hashicorp/go-hclog` v1.5.0 -> v1.6.2
  * `github.com/hashicorp/vault/api` v1.9.2 -> v1.11.0
  * `github.com/hashicorp/vault/sdk` v0.9.2 -> v0.10.29.2

## v0.10.1

### IMPROVEMENTS
* update dependencies
  * `github.com/hashicorp/vault/api` v1.9.2
  * `github.com/hashicorp/vault/sdk` v0.9.2

## v0.10.0

### IMPROVEMENTS

* enable plugin multiplexing [GH-82](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/82)
* update dependencies
  * `github.com/hashicorp/vault/api` v1.9.0
  * `github.com/hashicorp/vault/sdk` v0.8.1

## v0.9.0

### IMPROVEMENTS

* Update dependencies
  * Update gokbr5 lib [[GH-77](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/77)]
  * Update github.com/hashicorp/vault/sdk [[GH-81](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/81)]
  * Update github.com/hashicorp/vault/api [[GH-81](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/81)]
* Remove CreateOperation [[GH-79](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/79)]
  * This change is transparent to users.

## v0.8.0

* Plugin release milestone

## v0.7.3

### IMPROVEMENTS

* Add config parameter to include group aliases found in LDAP [[GH-73](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/73)]

## v0.7.2

### BUG FIXES

* Maintain headers set by the client [[GH-61](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/61)]

## v0.7.1

### IMPROVEMENTS

* Add remove_instance_name config to CLI and mount config  [[GH-68](https://github.com/hashicorp/vault-plugin-auth-kerberos/pull/68)]
