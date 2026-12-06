# Kerberos hardening

## userAccountControl

| Flag | Mask | Meaning |
| --- | --- | --- |
| `ADS_UF_ACCOUNTDISABLE` | `0x2` | Account disabled. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_PASSWD_NOTREQD` | `0x20` | Password is not required. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_SERVER_TRUST_ACCOUNT` | `0x2000` | Server trust account. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_DONT_EXPIRE_PASSWD` | `0x10000` | Password does not expire. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_TRUSTED_FOR_DELEGATION` | `0x80000` | Trusted for Kerberos delegation. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_NOT_DELEGATED` | `0x100000` | User context cannot be delegated to a service. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_USE_DES_KEY_ONLY` | `0x200000` | Restricts Kerberos keys to DES. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_DONT_REQUIRE_PREAUTH` | `0x400000` | Kerberos pre-authentication is not required. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |
| `ADS_UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` | `0x1000000` | Allows protocol transition. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol) |

## Encryption and RC4

The KDC uses `msDS-SupportedEncryptionTypes` when issuing service tickets. A user account without an SPN needs no value on this attribute. [Schema attribute](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes), [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

| Stored bit | Encryption type |
| --- | --- |
| `0x1` | DES_CBC_CRC. [Bit values](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) |
| `0x2` | DES_CBC_MD5. [Bit values](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) |
| `0x4` | RC4. [Bit values](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) |
| `0x8` | AES 128. [Bit values](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) |
| `0x10` | AES 256. [Bit values](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) |

`0x18` combines AES 128 and AES 256. The reference table describes `0` as undefined and lists RC4 as the fallback in that table. When the attribute is unset, the KDC applies `DefaultDomainSupportedEncTypes`. This makes an unset or zero value a lead to review the fallback configuration. [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

- November 8, 2022 updates changed the default for accounts without explicitly set encryption types to AES-SHA1. [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- Starting with Windows Server 2025, domain controllers do not issue RC4 TGTs. [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- The Learn page updated April 13, 2026 describes a plan to disable RC4 as the default assumed supported encryption type for AD domain controllers by the end of Q2 2026. Its statement describes planned timing. [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

## krbtgt password age

The audit reports the age where readable. Microsoft's forest recovery procedure for writable DCs calls for two resets because password history is two. Wait 10 hours between resets with default ticket lifetimes, or longer than the configured ticket lifetime if it differs. The procedure applies to forest recovery. [Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

## Delegation

- Unconstrained delegation uses `TRUSTED_FOR_DELEGATION`. A trusted service can impersonate a client. `NOT_DELEGATED` prevents delegation of the user context. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Constrained delegation uses the list of target SPNs in `msDS-AllowedToDelegateTo`. Protocol transition is set with `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION`. [msDS-AllowedToDelegateTo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto), [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Resource-based constrained delegation uses `msDS-AllowedToActOnBehalfOfOtherIdentity` on the target account. Its security descriptor is used to check which requestors can act on behalf of other identities to services running as that account. [msDS-AllowedToActOnBehalfOfOtherIdentity](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
