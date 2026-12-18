
---
## Objective
Generate common Windows activity in a test VM (logins, failed logins, new user, PowerShell, service change, scheduled task) and find the matching events in Windows Event Viewer by Event ID: 4624, 4625, 4688, 4698, 4720. The goal is to learn what each action looks like in the logs, so I can recognise suspicious activity as a SOC analyst.

## Environment
| Item           | Detail                                                        |
| -------------- | ------------------------------------------------------------- |
| Host machine   | Laptop (Dell Vostro, Ryzen 3, 24 GB RAM)                      |
| Virtualization | VirtualBox                                                    |
| Guest OS       | Windows 11 Home Version 26H2                                  |
| Accounts       | `bruce wayne` (administrator), `labuser` (standard test user) |
| Tool used      | Event Viewer (`eventvwr.msc`), PowerShell `Get-WinEvent`      |

## Setup: logging I turned on
Some events are not recorded by default, so I enabled them first:

| Event                                 | Setting enabled                                 | How                                                                 |
| ------------------------------------- | ----------------------------------------------- | ------------------------------------------------------------------- |
| 4688 (process created)                | Audit Process Creation + command line in events | `auditpol` + registry value `ProcessCreationIncludeCmdLine_Enabled` |
| 4698 (scheduled task created)         | Audit Other Object Access Events                | `auditpol`                                                          |
| 4720 / 4726 (user created / deleted)  | Audit User Account Management                   | `auditpol` (already on by default)                                  |
| 4624 / 4625 (logon success / failure) | Audit Logon                                     | `auditpol` (already on by default)                                  |
![[Pasted image 20261217224555.png]]

![[Pasted image 20261217230720.png]]

![[Pasted image 20261217230856.png]]

![[Pasted image 20261217231004.png]]

![[Pasted image 20261217231257.png]]

![[Pasted image 20261217231524.png]]
![[Pasted image 20261217231603.png]]
![[Pasted image 20261217231647.png]]
## Actions performed
| #   | Action                             | Command / steps                                         | Time (VM clock) |
| --- | ---------------------------------- | ------------------------------------------------------- | --------------- |
| 1   | Create user `labuser`              | `net user labuser <password> /add`                      | [hh:mm:ss]      |
| 2   | Successful login as `labuser`      | Signed in at the login screen                           | [hh:mm:ss]      |
| 3   | Failed logins (wrong password x 5) | Locked screen, typed wrong password                     | [hh:mm:ss]      |
| 4   | Run PowerShell                     | `powershell.exe -NoProfile -Command "whoami; hostname"` | [hh:mm:ss]      |
| 5   | Stop/start a service               | `Stop-Service Spooler` / `Start-Service Spooler`        | [hh:mm:ss]      |
| 6   | Create scheduled task              | `schtasks /create /tn "LabTask" ...`                    | [hh:mm:ss]      |
| 7   | Create and delete a user           | `net user deleteme ... /add` then `/delete`             | [hh:mm:ss]      |
| 8   | Open Event Viewer and search       | Windows Logs → Security → Filter Current Log            | [hh:mm:ss]      |

## Events found
| Event ID     | Log      | What it means                         | Key fields I read                                                   | Time |
| ------------ | -------- | ------------------------------------- | ------------------------------------------------------------------- | ---- |
| 4720         | Security | A user account was created            | New Account name: `labuser`; Subject (who created it): bruce wayne  | [ ]  |
| 4624         | Security | Successful logon                      | Account: `labuser`; Logon Type: [2]; Logon ID: [ ]                  | [ ]  |
| 4625         | Security | Failed logon                          | Account: `labuser`; Logon Type: [ ]; Status / Sub Status: [ ]       | [ ]  |
| 4688         | Security | A new process was created             | New Process Name: `powershell.exe`; Command Line: [ ]; Creator: [ ] | [ ]  |
| 4698         | Security | A scheduled task was created          | Task Name: `\LabTask`; Subject: [ ]                                 | [ ]  |
| 4726 (bonus) | Security | A user account was deleted            | Target account: `deleteme`                                          | [ ]  |
| 7036 (bonus) | System   | Service entered stopped/running state | Service: Print Spooler                                              | [ ]  |

## Screenshots

- **Figure 1:** Event 4720, user account created (`labuser`).
![[Pasted image 20261218072233.png]]

- **Figure 2:** Event 4624, successful logon (Logon Type visible).![[Pasted image 20261218053508.png]]

- **Figure 3:** Event 4625, failed logon (Status and Sub Status visible).
![[Pasted image 20261218070253.png]]

- **Figure 4:** Event 4688, PowerShell process creation with the command line.
![[Pasted image 20261218071614.png]]

- **Figure 5:** Event 4698, scheduled task created (task name visible).
![[Pasted image 20261218073306.png]]

- **Figure 6:** Events 4726 (bonus), or the filtered Event Viewer list.
![[Pasted image 20261218074040.png]]

## Observations
- **Failed then successful logon:** I saw 5 failed logons (4625) for `labuser` within 2 min, followed by a successful logon (4624). In a real environment, this pattern can mean someone guessed a password.
- **Same action, different logs:** user and logon events are in the Security log, but service start/stop events are in the System log.
- **Command-line logging:** 4688 shows the full command, including anything typed in it. I saw the exact `powershell.exe -NoProfile -Command "whoami; hostname"` string—which is gold for spotting malicious commands, but risky because any plaintext passwords typed into commands get logged too.
- **Noise vs. signal:** I was surprised by how fast the Security log fills up with background system events, making filters (`Event ID`) essential to find real activity.

## How this applies in a SOC
| Event | Suspicious when | Possible attack technique (MITRE ATT&CK) |
|---|---|---|
| 4625 many times, then 4624 | Many failures for one account in a short time, then a success | Brute force (T1110) |
| 4720 | A new account nobody requested, especially outside business hours | Create account (T1136) |
| 4698 | A new scheduled task running an unknown program | Scheduled task persistence (T1053.005) |
| 4688 | `powershell.exe` with encoded or hidden-window commands | PowerShell execution (T1059.001) |

**Example triage:** an alert shows 6 failed logons for `admin` in one minute, then a success. I would check the source address and logon type, then look for 4688 (what ran next), 4720 (new account), and 4698 (new task) around that time. If they exist, I would escalate.

## What I learned
- **Event ID to action mapping:** Windows turns every major action into a searchable fingerprint—`4624`/`4625` track logons, `4688` exposes executed processes, `4698` flags new scheduled tasks, and `4720`/`4726` audit account creation and deletion.
- **Logon Type:** It reveals _how_ a user authenticated rather than just _who_—for example, `Type 2` means a physical/console sign-in at the keyboard, helping separate local logins from remote attacks.
- **Status / Sub Status in 4625:** They pinpoint _why_ a login failed (e.g., wrong password vs. non existent user vs. locked account), letting you quickly tell a typo apart from a brute-force or account-enumeration attempt.
- **Why settings had to be enabled first:** Windows skips high-volume telemetry like process creation (`4688`) with command lines and scheduled tasks (`4698`) by default to save space, so proactive auditing is required before an incident happens—not after.
