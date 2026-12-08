<#
.SYNOPSIS
    Provisions the vulnerable Nexora Systems (nexora.local) Active Directory Red Team Lab.
.DESCRIPTION
    Creates 5 departmental OUs, 20 standard users, custom security groups, and three intentional
    privilege escalation paths:
      - Path A (T1552.001): Cleartext credentials on an SMB share (DeploymentShare)
      - Path B (T1558.003): Kerberoastable SQL service account (svc_sql)
      - Path C (T1484.001): Excessive GenericAll ACL delegation over Domain Admin (it_admin)
.AUTHOR
    [Your Name] — Cybersecurity Intern (Internmo)
#>

Import-Module ActiveDirectory
$DomainDN = (Get-ADDomain).DistinguishedName

# 1. Create Organizational Units (OUs)
New-ADOrganizationalUnit -Name "NexoraUsers" -Path $DomainDN -ProtectedFromAccidentalDeletion $false -ErrorAction SilentlyContinue
$UsersOU = "OU=NexoraUsers,$DomainDN"

foreach ($dept in @("IT", "HR", "Finance", "Engineering", "Management")) {
    New-ADOrganizationalUnit -Name $dept -Path $UsersOU -ProtectedFromAccidentalDeletion $false -ErrorAction SilentlyContinue
}
New-ADOrganizationalUnit -Name "Service Accounts" -Path $DomainDN -ProtectedFromAccidentalDeletion $false -ErrorAction SilentlyContinue
New-ADOrganizationalUnit -Name "Administrative Accounts" -Path $DomainDN -ProtectedFromAccidentalDeletion $false -ErrorAction SilentlyContinue

# 2. Create Custom Security Groups
foreach ($grp in @("IT Support", "Finance Team", "Developers", "Helpdesk")) {
    New-ADGroup -Name $grp -GroupScope Global -GroupCategory Security -ErrorAction SilentlyContinue
}

# 3. Populate 20 Departmental Users (4 per department)
$DefaultPass = ConvertTo-SecureString "NexoraUser2026!" -AsPlainText -Force
foreach ($dept in @("IT", "HR", "Finance", "Engineering", "Management")) {
    for ($i = 1; $i -le 4; $i++) {
        $uname = "$($dept.ToLower())_user$i"
        New-ADUser -Name "$dept User $i" `
                   -SamAccountName $uname `
                   -UserPrincipalName "$uname@nexora.local" `
                   -Path "OU=$dept,$UsersOU" `
                   -AccountPassword $DefaultPass `
                   -Enabled $true `
                   -ErrorAction SilentlyContinue
    }
}

# 4. Create Initial Assumed-Breach Foothold User (j.doe)
New-ADUser -Name "John Doe" `
           -SamAccountName "j.doe" `
           -UserPrincipalName "j.doe@nexora.local" `
           -AccountPassword (ConvertTo-SecureString "Summer2024!" -AsPlainText -Force) `
           -Enabled $true `
           -ErrorAction SilentlyContinue

# 5. Path A: Cleartext Credential Exposure on SMB Share (MITRE T1552.001)
New-ADUser -Name "App Deploy Admin" `
           -SamAccountName "svc_deploy" `
           -UserPrincipalName "svc_deploy@nexora.local" `
           -Path "OU=Service Accounts,$DomainDN" `
           -AccountPassword (ConvertTo-SecureString "DeployMaster2026!" -AsPlainText -Force) `
           -Enabled $true `
           -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "Server Operators" -Members "svc_deploy" -ErrorAction SilentlyContinue

New-Item -Path "C:\DeploymentShare" -ItemType Directory -Force | Out-Null
@"
[DeploymentConfig]
Environment=Production
Domain=nexora.local
ServiceAccount=nexora\svc_deploy
Password=DeployMaster2026!
"@ | Out-File -FilePath "C:\DeploymentShare\deploy_config.ini" -Encoding ASCII

New-SmbShare -Name "DeploymentShare" -Path "C:\DeploymentShare" -ReadAccess "Domain Users" -ErrorAction SilentlyContinue

# 6. Path B: Kerberoastable SQL Service Account (MITRE T1558.003)
New-ADUser -Name "SQL Service" `
           -SamAccountName "svc_sql" `
           -UserPrincipalName "svc_sql@nexora.local" `
           -AccountPassword (ConvertTo-SecureString "Password123!" -AsPlainText -Force) `
           -Enabled $true `
           -ErrorAction SilentlyContinue
setspn -A MSSQLSvc/dc01.nexora.local:1433 nexora\svc_sql

# 7. Path C: Domain Admin Target + GenericAll ACL Misconfiguration (MITRE T1484.001)
New-ADUser -Name "IT Admin" `
           -SamAccountName "it_admin" `
           -UserPrincipalName "it_admin@nexora.local" `
           -AccountPassword (ConvertTo-SecureString "SuperSecretAdmin99!" -AsPlainText -Force) `
           -Enabled $true `
           -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "Domain Admins" -Members "it_admin" -ErrorAction SilentlyContinue

$acl = Get-Acl "AD:$((Get-ADUser it_admin).DistinguishedName)"
$sid = (Get-ADUser svc_sql).SID
$ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "GenericAll", "Allow")
$acl.AddAccessRule($ace)
Set-Acl "AD:$((Get-ADUser it_admin).DistinguishedName)" $acl

Write-Host "[+] Nexora Systems (nexora.local) AD Lab Provisioning Complete!" -ForegroundColor Green
