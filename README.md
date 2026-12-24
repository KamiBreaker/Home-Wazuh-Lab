# Home SOC Lab: Threat Detection & Incident Investigation (Wazuh + Sysmon + Kali)

A complete, end-to-end **Security Operations Center (SOC)** home lab built in Oracle VirtualBox. This project covers building an isolated 3-VM network, deploying **Wazuh v4.14.12** (SIEM/XDR) and **Sysmon v15.31**, simulating multi-stage attacks from **Kali Linux**, hunting the resulting telemetry, mapping detections to **MITRE ATT&CK**, and documenting real infrastructure troubleshooting.

---

## 1. Lab Architecture

All three virtual machines communicate over an isolated VirtualBox NAT Network (`SOC-Lab-Net`, `10.0.2.0/24`):

```text
+-----------------------+          +----------------------------------+          +----------------------------------+
|   kali (Attacker)     |  Attack  |   Win11-Endpoint (10.0.2.5)      |  Logs    |   Wazuh-Siem (10.0.2.3)          |
|   Nmap / Hydra        | -------> |   Windows 11 Enterprise Eval     | -------> |   Ubuntu 26.04.1 LTS             |
|   (10.0.2.15)         |          |   Sysmon v15.31 + Wazuh Agent    |  :1514   |   Wazuh Manager / Indexer / UI   |
+-----------------------+          +----------------------------------+          +----------------------------------+
```

| VM Name | Role | OS & Software Stack | Resources | IP Address |
| :--- | :--- | :--- | :--- | :--- |
| **Wazuh-Siem** | SIEM / XDR Server | Ubuntu 26.04.1 LTS, Wazuh v4.14.12 (All-in-One) | 8 GB RAM, 2 vCPU, 50 GB | `10.0.2.3` |
| **Win11-Endpoint** | Monitored Endpoint | Windows 11 Enterprise Eval (`26300.9457`), Wazuh Agent v4.14.12, Sysmon v15.31 | 6 GB RAM, 2 vCPU, 50 GB | `10.0.2.5` |
| **kali** | Adversary Simulation | Kali Linux (Nmap, Hydra, Wireshark) | 4 GB RAM, 2 vCPU | `10.0.2.15` |

---

## 2. Step-by-Step Lab Build

### Step 1: Isolated VirtualBox Network (`SOC-Lab-Net`)
1. Created a VirtualBox **NAT Network** named `SOC-Lab-Net` (`10.0.2.0/24`, DHCP enabled).
2. Attached **Adapter 1** of all three VMs (`Wazuh-Siem`, `Win11-Endpoint`, `kali`) to `NAT Network: SOC-Lab-Net` so they can communicate privately while retaining outbound internet access.
3. Configured port forwarding to access the Wazuh Dashboard from the host browser at `https://127.0.0.1:8443`.

### Step 2: Deploy Wazuh All-in-One (`Wazuh-Siem`)
1. Installed **Ubuntu Server 26.04.1 LTS** with OpenSSH Server enabled.
2. Expanded the default LVM root volume to use the full 50 GB virtual disk (see Section 5).
3. Installed Wazuh Indexer, Manager, Filebeat, and Dashboard using the official assistant:
   ```bash
   wget https://packages.wazuh.com/4.14/wazuh-install.sh
   sudo bash ./wazuh-install.sh -a
   ```

### Step 3: Deploy Sysmon & Wazuh Agent (`Win11-Endpoint`)
1. Installed **Sysmon v15.31** with the [SwiftOnSecurity Sysmon config](https://github.com/SwiftOnSecurity/sysmon-config) in an elevated PowerShell session:
   ```powershell
   mkdir C:\Sysmon; cd C:\Sysmon
   Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
   Expand-Archive -Path "Sysmon.zip" -DestinationPath "." -Force
   Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"
   .\Sysmon64.exe -accepteula -i sysmonconfig.xml
   ```
2. Installed and started **Wazuh Agent v4.14.12** pointing to `10.0.2.3`:
   ```powershell
   Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi -OutFile ${env:tmp}\wazuh-agent.msi
   msiexec.exe /i ${env:tmp}\wazuh-agent.msi /q WAZUH_MANAGER="10.0.2.3" WAZUH_AGENT_NAME="Win11-Endpoint"
   NET START WazuhSvc
   ```
3. Forwarded Sysmon logs into Wazuh by appending `Microsoft-Windows-Sysmon/Operational` to `C:\Program Files (x86)\ossec-agent\ossec.conf`:
   ```powershell
   $conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
   $sysmonBlock = "`n  <localfile>`n    <location>Microsoft-Windows-Sysmon/Operational</location>`n    <log_format>eventchannel</log_format>`n  </localfile>`n</ossec_config>"
   (Get-Content $conf -Raw).Replace("</ossec_config>", $sysmonBlock) | Set-Content $conf
   Restart-Service WazuhSvc
   ```

![Wazuh Active Agent](screenshots/01-wazuh-active-agent.png)

![Win11 Setup and Attack Execution](screenshots/02-win11-setup-and-attacks.png)

---

## 3. Simulated Attacks & SIEM Detections

### Scenario A: Obfuscated PowerShell Execution & Discovery
* **MITRE ATT&CK:** `T1059.001` (Command and Scripting Interpreter: PowerShell), `T1033` (System Owner/User Discovery)
* **Simulated Action:** Executed a Base64-encoded PowerShell command (`powershell -EncodedCommand dwBoAG8AYQBtAGkA`, decoding to `whoami`).
* **Wazuh Detections:**
  * **Rule `92057` (Level 12 — High):** *Powershell.exe spawned a powershell process which executed a base64 encoded command*
  * **Rule `92031` (Level 3):** *Discovery activity executed*
  * **Telemetry:** Sysmon Event ID `1` (Process Creation) captured full `CommandLine`, `ParentImage`, `User`, and file hashes (`MD5`, `SHA256`, `IMPHASH`).

![Threat Hunting PowerShell](screenshots/03-threat-hunting-powershell.png)

![Sysmon Event ID 1 Details](screenshots/04-sysmon-event1-details.png)

---

### Scenario B: Network Recon & Linux SSH Brute-Force
* **MITRE ATT&CK:** `T1046` (Network Service Discovery), `T1110.001` (Brute Force: Password Guessing)
* **Simulated Action (from Kali `10.0.2.15`):**
  1. Scanned both targets with Nmap:
     ```bash
     sudo nmap -sS -sV -p 22,135,139,445,3389 10.0.2.3 10.0.2.5
     ```
  2. Launched an SSH dictionary attack against `Wazuh-Siem` (`10.0.2.3`) with Hydra:
     ```bash
     hydra -l fakeuser -P /usr/share/wordlists/fasttrack.txt -t 4 ssh://10.0.2.3
     ```
* **Wazuh Detections:**
  * **Rule `2502` (Level 10 — High):** *syslog: User missed the password more than one time* (logged `rhost=10.0.2.15`, `sshd-session`, MITRE `T1110`)
  * **Rule `5758` (Level 8 — Medium):** *Maximum authentication attempts exceeded.*

![Kali Nmap Recon](screenshots/05-kali-nmap-recon.png)

![Kali Hydra SSH Brute Force](screenshots/06-kali-hydra-ssh-bruteforce.png)

![Wazuh SSH Brute Force MITRE Detail](screenshots/07-wazuh-ssh-bruteforce-mitre.png)

---

### Scenario C: Windows Failed Logons (`4625`) & Remote Share Probing
* **MITRE ATT&CK:** `T1110` (Brute Force), `T1021.002` (Remote Services: SMB/Windows Admin Shares)
* **Simulated Action:** Triggered repeated failed SMB/IPC$ authentication attempts via PowerShell:
  ```powershell
  1..6 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeadmin wrongpass 2>$null }
  ```
* **Wazuh Detections:**
  * **Rule `60122` (Level 5):** *Logon Failure - Unknown user or bad password* (Windows Security **Event ID `4625`**)
  * **Rule `92037` (Level 3):** *A net.exe connection to a remote resource was started by `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`*

![Threat Hunting Brute Force and 4625](screenshots/08-threat-hunting-bruteforce-and-4625.png)

---

## 4. Remediation & Hardening Recommendations
1. **PowerShell Hardening:** Enable PowerShell **Script Block Logging** (Event ID `4104`) and **Constrained Language Mode**; alert on `-EncodedCommand` / `-enc` flags from non-admin parent processes.
2. **SSH Protection:** Disable password authentication (`PasswordAuthentication no`) in `/etc/ssh/sshd_config`, enforce SSH key-based auth, and enable **Wazuh Active Response** (or `fail2ban`) to auto-block brute-force source IPs.
3. **Windows Account & SMB Hardening:** Enforce account lockout thresholds via Group Policy, disable SMBv1, and restrict `IPC$` / administrative share access.
4. **CIS Baseline Remediation:** Address baseline gaps flagged by Wazuh Security Configuration Assessment (e.g., Rule `19005` — CIS Windows 11 Benchmark score < 30%, Rule `19008` — Maximum password age policy).

---

## 5. Errors Faced & Troubleshooting Log

| Issue Encountered | Root Cause | Fix Applied |
| :--- | :--- | :--- |
| **`VERR_FILE_NOT_FOUND` / Duplicate UUID when moving `.vdi`** | Moving `Wazuh-Siem.vdi` into `D:\VM\` left the old UUID registered in VirtualBox Media Manager and an orphaned unattended `.viso` in IDE. | Removed the stale entry (keeping the file) in **Virtual Media Manager**, detached the `.viso`, and re-attached `D:\VM\Wazuh-Siem.vdi` + ISO via `VBoxManage`. |
| **`No space left on device` during `wazuh-dashboard` install** | Ubuntu Server's default LVM layout allocated only ~23.5 GB to `/` out of the 50 GB disk. | Expanded the logical volume with `sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` and `sudo resize2fs /dev/ubuntu-vg/ubuntu-lv`. |
| **Repeated Linux `watchdog: BUG: soft lockup` / `rcu_preempt` freezes** | Windows 11 Hyper-V / Core Isolation forced VirtualBox into **NEM fallback mode** (`AMD-V not available`), conflicting with default KVM paravirtualization and 4 vCPUs. | Enabled **HPET** (`--hpet on`), enabled **PAE** (`--pae on`), reduced to **2 vCPUs**, and set `--paravirtprovider none`. |
| **`[API connection] No API available to connect` on Dashboard** | `wazuh-indexer` and `wazuh-dashboard` booted, but `wazuh-manager` (port 55000 API) needed a clean restart after earlier freezes. | Ran `sudo systemctl restart wazuh-manager` and refreshed the dashboard. |
| **`Win11-Endpoint` not appearing in Wazuh Agents** | `Win11-Endpoint` NIC was still attached to isolated `NAT` instead of `SOC-Lab-Net`. | Switched `Win11-Endpoint` live to `NAT Network: SOC-Lab-Net`, ran `ipconfig /renew`, and restarted `WazuhSvc`. |
| **`runas /user:fury cmd` opened `cmd` instead of failing** | Local `fury` account accepted the password/blank password, resulting in a successful logon instead of Event ID `4625`. | Used `net use \\127.0.0.1\IPC$ /user:fakeadmin wrongpass` in a loop to reliably generate Event ID `4625` failures. |
