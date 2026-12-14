
---
## Objective
Generate common Windows activity in a test VM (logins, failed logins, new user, PowerShell, service change, scheduled task) and find the matching events in Windows Event Viewer by Event ID: 4624, 4625, 4688, 4698, 4720. The goal is to learn what each action looks like in the logs, so I can recognise suspicious activity as a SOC analyst.
## Environment

| Item           | Details                                                       |
| -------------- | ------------------------------------------------------------- |
| Host Machine   | Laptop (Dell Vostro, Ryzen 3, 24GB RAM)                       |
| Vistualization | VirtualBox                                                    |
| Guest OS       | Windows 11 Home Version 26H2                                  |
| Accounts       | `bruce wayne` (administrator), `labuser` (standard test user) |
| Tool used      | Event Viewer (`eventvwr.msc`), PowerShell `Get-WinEvent`      |
## Setup : Logging I turned on
Some events are not recorded by default, so I enabled them first :

| Event                                 | Setting enabled                                 | How                                                                    |
| ------------------------------------- | ----------------------------------------------- | ---------------------------------------------------------------------- |
| 4688 (process created)                | Audit Process Creation + command line in events | `auditpol` + registry value<br>`ProcessCreationIncludeCmdLine_Enabled` |
| 4698 (scheduled task created)         | Audit Other Object Access Events                | `auditpol`                                                             |
| 4720 / 4726 (user created / deleted)  | Audit User Account Management                   | `auditpol`(already on by default)                                      |
| 4624 / 4625 (logon success / failure) | Audit Logon                                     | `auditpol`(already on by default)                                      |
 [Paste the commands you ran and a screenshot of the `auditpol /get` output.]
## Action Performed

| S. No. | Action                               | Command / Steps                                         |
| ------ | ------------------------------------ | ------------------------------------------------------- |
| 1.     | Create user `labuser`                | `net user labuser <password> /add`                      |
| 2.     | Successful login as `labuser`        | Signed in at the login screen                           |
| 3.     | Failed logins (wrong   password x 5) | Locked screen, typed wrong password                     |
| 4.     | Run Powershell                       | `powershell.exe -NoProfile -Command "whoami; hostname"` |
| 5.     | Stop/Start a service                 | `Stop-Service Spooler / Start-Service Spooler`          |
| 6.     | Create scheduled task                | `schtasks /create /tn "LabTask" ...`                    |
| 7.     | Create and delete a user             | `net user deleteme ... /add` then `/delete`             |
| 8.     | Open Event Viewer and search         | Windows Logs → Security → Filter Current Log            |
## Event Found

| Event ID | Log      | What it means              | Key fields I read                                                   | Time |
| -------- | -------- | -------------------------- | ------------------------------------------------------------------- | ---- |
| 4720     | Security | A user account was created | New Account name : `labuser`; Subject (who created it): bruce wayne |      |
| 4624     | Security | Successful logon           | Account : `labuser`; Logon Type : 2; Logon ID : [ID]                |      |
|          |          |                            |                                                                     |      |
