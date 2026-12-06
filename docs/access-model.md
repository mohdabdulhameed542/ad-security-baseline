# Enterprise access model

The enterprise access model builds on the AD tier model. It calls for hierarchy so lower planes cannot control higher ones, and ongoing audits for configurations that allow escalation. [Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)

| Legacy tier | Enterprise access model |
| --- | --- |
| Tier 0 | Expands into the control plane for centralized identity and network access control where it is the only option. [Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model) |
| Tier 1 | Splits into the management plane for enterprise-wide IT management and the data/workload plane for per-workload management, business data and apps. [Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model) |
| Tier 2 | Splits into user access and app access pathways. The model also describes privileged access pathways. [Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model) |

## Protected Users

Protected Users is a global security group with domain RID `525`. Members use AES for Kerberos and need AES keys. The domain functional level must be Windows Server 2012 R2 or later. Supported sign-in hosts are Windows 10, Windows 11, or Windows Server 2012 R2 or later with current updates. [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

For members, domain controllers block NTLM, DES or RC4 in Kerberos pre-authentication, and unconstrained and constrained delegation. TGT lifetime and renewal are fixed at four hours. Device protections also block offline sign-in. [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

Test highly privileged accounts before adding them to avoid lockout. Keep service and computer accounts out of the group. The built-in domain Administrator, RID `500`, is exempt from authentication policies. [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

## AdminSDHolder and adminCount

`CN=AdminSDHolder,CN=System` holds template permissions for protected accounts and groups. SDProp runs on the PDC Emulator every 60 minutes by default, resets protected ACLs to the template, and protected objects have inheritance disabled. [Protected accounts and groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

`adminCount` indicates that the system secured an object's ACL because of direct or transitive administrative group membership. The audit compares the attribute with the recursive membership it can read. [adminCount](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember)
