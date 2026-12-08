# Nexora Systems — Active Directory Red Team Simulation (`nexora.local`)
**Author:** Mugundhan — Cybersecurity Intern (Internmo)  
**Assessment Scope:** Internal Active Directory Red Team Simulation (Assumed-Breach)  
**Lab Environment:** Isolated VirtualBox Internal Network (`10.0.2.0/24` — Zero Internet Routing)  

---

## Overview
This repository documents a complete offensive security assessment conducted against a simulated enterprise Active Directory environment (**Nexora Systems — `nexora.local`**). Starting from an assumed-breach low-privilege domain user account (`j.doe`), the simulation chained directory enumeration, cleartext credential discovery, Kerberoasting, and Access Control List (ACL) privilege escalation to achieve **100% Domain Administrator compromise** via DCSync.

All findings are mapped to the **MITRE ATT&CK** framework, Windows Security Event Logs (`4624`, `5140`, `4769`, `4724`, `4662`) were captured for blue-team detection engineering, and prioritized remediation steps are detailed in the formal penetration test report.

---

## Lab Architecture & Isolation
* **Hypervisor:** Oracle VirtualBox (`Internal Network` — `10.0.2.0/24`, strictly isolated with no external route)
* **Target Domain Controller (`WIN-25IFE2U5098.nexora.local`):** Windows Server 2022 Standard Evaluation (`10.0.2.4`) configured with AD DS, DNS, 5 departmental OUs (`IT`, `HR`, `Finance`, `Engineering`, `Management`), 27 users, and 56 security groups
* **Attacker Workstation (`kali-nexora`):** Kali Linux (`10.0.2.5`) equipped with `NetExec` (`nxc`), `BloodHound.py`, `BloodHound CE`, `Impacket`, `Hashcat`, `rpcclient`, and `smbclient`
* **Baseline Recovery:** Verified VirtualBox snapshot (`Clean-Baseline-Nexora`) for deterministic lab resets

---

## Attack Chain & MITRE ATT&CK Mapping

| Phase | Tactic | Technique | MITRE ID | Tooling Used | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1** | Discovery | Account & Domain Discovery | `T1087.002` | `nxc smb`, `bloodhound-python`, `BloodHound CE` | Enumerated 27 users, 56 groups, 9 OUs, and mapped privilege escalation relationships. |
| **Path A** | Credential Access | Unsecured Credentials in Files (SMB) | `T1552.001` | `nxc smb`, `smbclient` | Read `\\10.0.2.4\DeploymentShare\deploy_config.ini`, recovering `svc_deploy` (`DeployMaster2026!`). |
| **Path B** | Credential Access | Kerberoasting | `T1558.003` | `impacket-GetUserSPNs`, `hashcat` | Extracted TGS ticket for `MSSQLSvc/dc01.nexora.local:1433` and cracked `svc_sql` (`Password123!`). |
| **Path C** | Privilege Escalation | Domain / ACL Modification (`GenericAll`) | `T1484.001` | `rpcclient`, `nxc smb` | Abused `svc_sql`'s `GenericAll` rights over `it_admin` to reset password (`HackedAdmin123!`). |
| **Stage 4** | Credential Access | OS Credential Dumping: DCSync | `T1003.006` | `impacket-secretsdump` | Replicated `NTDS.dit` secrets, dumping `Administrator` (RID 500) and `krbtgt` (RID 502) hashes. |

---

## Key Remediation Highlights
1. **Revoke Excessive ACL Delegations (`T1484.001`):** Audit Tier-0 accounts (`Domain Admins`) with PingCastle or BloodHound, remove `GenericAll` permissions granted to service accounts (`svc_sql`), and enforce `AdminSDHolder` protection.
2. **Eliminate Kerberoastable Passwords (`T1558.003`):** Migrate standard service accounts (`svc_sql`) to **Group Managed Service Accounts (gMSA)** with 120-character automated password rotation, and enforce AES-256 Kerberos encryption.
3. **Secure SMB File Shares (`T1552.001`):** Remove plaintext credentials from configuration files (`deploy_config.ini`), adopt a dedicated secrets manager, and restrict `DeploymentShare` permissions to authorized administrators.
4. **Restrict DCSync Replication (`T1003.006`):** Limit `DS-Replication-Get-Changes` rights strictly to Domain Controllers, add privileged admins to the **Protected Users** group, and alert on **Event ID 4662**.

---

## Repository Contents
* `Nexora_Pentest_Report.pdf` — Formal penetration test report with executive summary, walkthrough, screenshots, and remediation roadmap
* `Nexora_Lab_and_Attack_Manual.pdf` — Complete lab build guide, snapshot reset SOP, and attack execution runbook
* `scripts/setup_nexora_ad.ps1` — Automated PowerShell script used to provision the vulnerable `nexora.local` environment
* `evidence/` — 11 full-resolution proof-of-concept screenshots (`01` through `08`)
* `logs/nexora_attack_logs.evtx` — Exported Windows Security Event Logs for blue-team detection validation
