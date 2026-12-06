# Kerberos hardening

## userAccountControl

Flag values come from the [userAccountControl attribute reference](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol).

| Flag | Mask | Meaning |
| --- | --- | --- |
| `ADS_UF_ACCOUNTDISABLE` | `0x2` | Account disabled |
| `ADS_UF_PASSWD_NOTREQD` | `0x20` | Password is not required |
| `ADS_UF_SERVER_TRUST_ACCOUNT` | `0x2000` | Domain controller computer account |
| `ADS_UF_DONT_EXPIRE_PASSWD` | `0x10000` | Password does not expire |
| `ADS_UF_TRUSTED_FOR_DELEGATION` | `0x80000` | Trusted for Kerberos delegation |
| `ADS_UF_NOT_DELEGATED` | `0x100000` | User context cannot be delegated to a service |
| `ADS_UF_USE_DES_KEY_ONLY` | `0x200000` | Restricts Kerberos keys to DES |
| `ADS_UF_DONT_REQUIRE_PREAUTH` | `0x400000` | Kerberos pre-authentication is not required |
| `ADS_UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` | `0x1000000` | Allows protocol transition |

## Encryption and RC4

The KDC reads `msDS-SupportedEncryptionTypes` when it issues service tickets. A user account without an SPN needs no value on this attribute. See the [attribute reference](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes) and [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos), which is also the source for the bit values below.

| Stored bit | Encryption type |
| --- | --- |
| `0x1` | DES_CBC_CRC |
| `0x2` | DES_CBC_MD5 |
| `0x4` | RC4 |
| `0x8` | AES 128 |
| `0x10` | AES 256 |

The audit grades a mask by its AES bits. A mask with DES or RC4 and neither AES bit (`0x18` clear), such as `0x4`, is High. A mask that lists RC4 or DES next to AES, such as `0x1C`, is Information. That grade describes the mask only. An AES bit declares that the account supports AES; it does not show that the account holds AES keys, which requires the password to have been set after the domain could issue AES keys, or that its tickets use AES.

A value of `0` means not defined, and the KDC then applies `DefaultDomainSupportedEncTypes`. An SPN-bearing account with an unset value is therefore listed for review of that domain setting. Domain controllers on Windows Server 2025 do not issue RC4 TGTs, and updates from November 8, 2022 changed the default for accounts without `msDS-SupportedEncryptionTypes` to AES session keys. That change applies to session keys, not to ticket encryption.

## krbtgt password age

The audit reports the age where readable, without a threshold. Microsoft's forest recovery procedure resets the password twice because the password history holds two values, and waits 10 hours between resets with default ticket lifetimes. See [Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password).

## Delegation

Delegation flags use the userAccountControl values above.

- Unconstrained delegation sets `TRUSTED_FOR_DELEGATION`: the service can impersonate a client to other services. `NOT_DELEGATED` blocks delegation of a user context.
- Constrained delegation lists target SPNs in [`msDS-AllowedToDelegateTo`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto). `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` adds protocol transition.
- Resource-based constrained delegation stores a security descriptor in [`msDS-AllowedToActOnBehalfOfOtherIdentity`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity) on the target account. The descriptor names which principals may delegate to services running as that account.
