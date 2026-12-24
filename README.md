# Home Wazuh + Sysmon Threat Detection Lab

I built a 3-VM threat detection lab in VirtualBox so I could see what actual attacks look like in Windows and Linux logs instead of only reading about them. Everything runs on an isolated NAT network (`SOC-Lab-Net`, `10.0.2.0/24`), with **Wazuh v4.14.12** collecting logs from a **Windows 11** endpoint running **Sysmon** while I threw attacks at it from **Kali**.

---

## Lab Setup

```text
+-----------------------+          +----------------------------------+          +----------------------------------+
|   kali (Attacker)     |  Attack  |   Win11-Endpoint (10.0.2.5)      |  Logs    |   Wazuh-Siem (10.0.2.3)          |
|   Nmap / Hydra        | -------> |   Windows 11 Enterprise Eval     | -------> |   Ubuntu 26.04.1 LTS             |
|   (10.0.2.15)         |          |   Sysmon v15.31 + Wazuh Agent    |  :1514   |   Wazuh Manager / Indexer / UI   |
+-----------------------+          +----------------------------------+          +----------------------------------+
```

| VM | Role | OS / Tools | Specs | IP |
| :--- | :--- | :--- | :--- | :--- |
| `Wazuh-Siem` | SIEM / Manager | Ubuntu 26.04.1 LTS, Wazuh v4.14.12 | 8 GB RAM, 2 vCPU, 50 GB | `10.0.2.3` |
| `Win11-Endpoint` | Monitored Host | Windows 11 Enterprise Eval, Wazuh Agent v4.14.12, Sysmon v15.31 | 6 GB RAM, 2 vCPU, 50 GB | `10.0.2.5` |
| `kali` | Attacker | Kali Linux (Nmap, Hydra, Wireshark) | 4 GB RAM, 2 vCPU | `10.0.2.15` |

---

## How I Wired It Up

### 1. Network (`SOC-Lab-Net`)
Created a VirtualBox NAT Network (`10.0.2.0/24` with DHCP) and put all three VMs on it so they can talk to each other without exposing lab traffic to my home network. Forwarded port `8443` on `Wazuh-Siem` so I can open the Wazuh dashboard from my host browser at `https://127.0.0.1:8443`.

### 2. Wazuh Server (`Wazuh-Siem`)
Installed Ubuntu Server 26.04.1 LTS with OpenSSH, expanded the default LVM root partition to use the full 50 GB disk, and ran the Wazuh All-in-One installer:
```bash
wget https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

### 3. Sysmon + Wazuh Agent (`Win11-Endpoint`)
Installed Sysmon v15.31 using the [SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config):
```powershell
mkdir C:\Sysmon; cd C:\Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive -Path "Sysmon.zip" -DestinationPath "." -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```

Installed the Wazuh 4.14.12 Windows agent pointing at `10.0.2.3`:
```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi -OutFile ${env:tmp}\wazuh-agent.msi
msiexec.exe /i ${env:tmp}\wazuh-agent.msi /q WAZUH_MANAGER="10.0.2.3" WAZUH_AGENT_NAME="Win11-Endpoint"
NET START WazuhSvc
```

Default Windows logs don't give full process command-line visibility, so I added `Microsoft-Windows-Sysmon/Operational` to `C:\Program Files (x86)\ossec-agent\ossec.conf` and restarted the agent:
```powershell
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$sysmonBlock = "`n  <localfile>`n    <location>Microsoft-Windows-Sysmon/Operational</location>`n    <log_format>eventchannel</log_format>`n  </localfile>`n</ossec_config>"
(Get-Content $conf -Raw).Replace("</ossec_config>", $sysmonBlock) | Set-Content $conf
Restart-Service WazuhSvc
```

![Wazuh Active Agent](screenshots/01-wazuh-active-agent.png)

![Win11 Setup and Attack Execution](screenshots/02-win11-setup-and-attacks.png)

---

## What I Tested & Caught

### 1. Base64-Encoded PowerShell (`T1059.001`)
Ran a harmless encoded `whoami` command on `Win11-Endpoint` to see how Sysmon + Wazuh handle obfuscated PowerShell:
```powershell
powershell -EncodedCommand dwBoAG8AYQBtAGkA
```
* **Rule `92057` (Level 12):** `Powershell.exe spawned a powershell process which executed a base64 encoded command`
* **Rule `92031` (Level 3):** `Discovery activity executed`
* **What Sysmon Event ID 1 showed:** full `CommandLine`, `ParentImage`, user (`WIN11-ENDPOINT\fury`), and file hashes (`MD5`, `SHA256`, `IMPHASH`).

![Threat Hunting PowerShell](screenshots/03-threat-hunting-powershell.png)

![Sysmon Event ID 1 Details](screenshots/04-sysmon-event1-details.png)

---

### 2. Nmap Recon & Hydra SSH Brute-Force (`T1046` / `T1110`)
From Kali (`10.0.2.15`), I scanned both machines and ran Hydra against SSH on `10.0.2.3`:
```bash
sudo nmap -sS -sV -p 22,135,139,445,3389 10.0.2.3 10.0.2.5
hydra -l fakeuser -P /usr/share/wordlists/fasttrack.txt -t 4 ssh://10.0.2.3
```
* **Rule `2502` (Level 10):** `syslog: User missed the password more than one time` (captured `rhost=10.0.2.15` and mapped to `T1110` Brute Force)
* **Rule `5758` (Level 8):** `Maximum authentication attempts exceeded.`

![Kali Nmap Recon](screenshots/05-kali-nmap-recon.png)

![Kali Hydra SSH Brute Force](screenshots/06-kali-hydra-ssh-bruteforce.png)

![Wazuh SSH Brute Force MITRE Detail](screenshots/07-wazuh-ssh-bruteforce-mitre.png)

---

### 3. Windows Failed Logons & `net.exe` Probing (`4625` / `T1021.002`)
Triggered repeated failed SMB/IPC$ auth attempts from PowerShell:
```powershell
1..6 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeadmin wrongpass 2>$null }
```
* **Rule `60122` (Level 5):** `Logon Failure - Unknown user or bad password` (Windows Event ID `4625`)
* **Rule `92037` (Level 3):** `A net.exe connection to a remote resource was started by powershell.exe`

![Threat Hunting Brute Force and 4625](screenshots/08-threat-hunting-bruteforce-and-4625.png)

---

## How I'd Harden This
* **PowerShell:** Turn on Script Block Logging (`4104`) and Constrained Language Mode, and alert when `-EncodedCommand` is spawned by non-admin accounts.
* **SSH:** Disable password logins (`PasswordAuthentication no`), switch to SSH keys, and use `fail2ban` or Wazuh Active Response to drop brute-force IPs automatically.
* **Windows Auth & SMB:** Set an account lockout policy via GPO and restrict unnecessary `IPC$` / admin shares.
* **CIS Gaps:** Wazuh SCA flagged `Win11-Endpoint` below 30% on the CIS Windows 11 Benchmark (`Rule 19005`), so tightening password age (`Rule 19008`) and local firewall rules would be first.

---

## What Broke (and How I Fixed It)

* **VirtualBox `VERR_FILE_NOT_FOUND` & UUID conflict:** Moving `Wazuh-Siem.vdi` into `D:\VM\` left the old UUID stuck in VirtualBox Media Manager. Released/removed the stale entry (keeping the file) and re-attached the `.vdi` + ISO with `VBoxManage`.
* **`No space left on device` mid-install:** Ubuntu Server's installer only gave `/` ~23.5 GB out of my 50 GB disk, so `wazuh-dashboard` ran out of space unpacking. Fixed it with `sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` and `sudo resize2fs /dev/ubuntu-vg/ubuntu-lv`.
* **Repeated kernel `soft lockup` / `rcu_preempt` freezes:** Windows 11 Hyper-V forced VirtualBox into NEM fallback mode (`AMD-V not available`), which clashed with KVM paravirtualization and 4 vCPUs. Enabled HPET + PAE, dropped to 2 vCPUs, and set `--paravirtprovider none`.
* **`No API available to connect` on login:** After the earlier freezes, `wazuh-indexer` and `wazuh-dashboard` came up, but `wazuh-manager` hadn't started cleanly. A quick `sudo systemctl restart wazuh-manager` fixed it.
* **`Win11-Endpoint` not showing in Wazuh:** Left the VM on isolated `NAT` instead of `SOC-Lab-Net`. Switched it live to `SOC-Lab-Net`, ran `ipconfig /renew`, and restarted `WazuhSvc`.
* **`runas` didn't fail:** `runas /user:fury cmd` just opened `cmd` because the lab account accepted the password. Switched to a `net use \\127.0.0.1\IPC$` loop with fake creds to reliably generate Event ID `4625`.
