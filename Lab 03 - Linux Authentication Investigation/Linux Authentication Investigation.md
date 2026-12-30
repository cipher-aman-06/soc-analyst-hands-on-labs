
---
**Analyst:** Aman Tyagi
**Date performed:** 30 December 2026\
**Type:** Simulated attack in a personal lab

**Summary:** 9 failed SSH logins were followed by a successful login as labuser. The account was then given sudo rights, read /etc/shadow and created a new account, backupsvc. 
Verdict: true positive (simulated), severity High. All times are UTC (IST is UTC+5:30).

## Objective

To simulate password guessing and follow-on activity against a Linux account over SSH, then investigate the authentication logs to determine what happened, when, from where, and what response is needed.

## Environment

| Item | Value |
| --- | --- |
| Platform | Personal Ubuntu virtual machine |
| Operating system | Ubuntu 26.04.1 LTS |
| Hostname | Ubuntu |
| Time zone | Etc/UTC (+0000) |
| Admin account | bruce\_wayne |
| Test account | labuser |
| Attack source | 127.0.0.1 (same machine) |
| Main log | /var/log/auth.log |
| Other sources | systemd journal (journalctl -u ssh) |

**SSH service running**

![SSH service active and running](images/image-558c99402ab1d7db.png)

**System details**

![Username, hostname, Ubuntu version and time zone](images/image-65d3ec1319eb9559.png)

**Test account before the attack**

![labuser created without sudo rights](images/image-57460c29975948b9.png)

## Scenario simulated

| Step | Activity | MITRE ATT&CK |
| --- | --- | --- |
| A | Repeated wrong passwords for labuser | T1110.001 Password Guessing |
| B | Attempts on non-existent users admin and oracle | T1110.001 Password Guessing |
| C | Successful SSH login as labuser | T1078.003 Valid Local Accounts |
| D | Denied attempt to read /etc/shadow with sudo | T1548.003 Sudo |
| E | labuser added to the sudo group (done by admin to simulate escalation) | T1098 Account Manipulation |
| F | /etc/shadow read and account backupsvc created | T1003.008 /etc/shadow, T1136.001 Local Account |

**Failed login attempt**

![Three failed SSH password attempts](images/image-43ea1b4210327fd8.png)

**sudo refused**

![sudo refused for labuser](images/image-e836acf2315033c8.png)

**Admin actions after escalation** (user password hashes not shown)

![S6a: /etc/shadow read with sudo](images/image-09c60664aaa0deae.png)

![S6b: backupsvc account created](images/image-2b9948b98f0bcddb.png)

## Method

1. Copied auth.log to a working folder and recorded its SHA-256 hash.
2. Filtered the copy with grep for failures, successes, sudo use and account changes.
3. Counted failed attempts by source address.
4. Cross-checked against journalctl -u ssh.
5. Built a timeline and reached a verdict.

**Evidence hash (SHA-256):** 70127e8e33ab6bdaa13c7e717a6cd9374225a0b51ab5ad1fdb31476d4a7a9ae7

**Evidence copy and hash**

![Evidence copy and SHA-256 hash](images/image-cc1483f623f77493.png)

## Findings

### Q1. Who failed to log in?

**Accounts targeted:** labuser (real), admin and oracle (do not exist)\
**Source address:** 127.0.0.1\
**First and last failure:** 17:49:38 to 17:53:09, 9 failed passwords (3 per account)

![Failed and invalid SSH logins](images/image-f92579a72613d44c.png)

### Q2. Did anyone get in?

**Account:** labuser\
**Time:** 17:53:40, 31 seconds after the last failure\
**Method:** password (source port 48576)

![Accepted login for labuser](images/image-afe6c644565a95d4.png)

### Q3. What ran as admin?

**Commands:**

- 17:45:52, bruce\_wayne: `adduser labuser` (lab setup)
- 17:59:59, bruce\_wayne: `usermod -aG sudo labuser` (simulated escalation)
- 18:00:50, labuser: `cat /etc/shadow`
- 18:01:09, labuser: `useradd -m backupsvc`

![sudo commands involving labuser](images/image-504776c4fabe82ea.png)

### Q4. What accounts or groups changed?

**Changes:**

- 17:45:52: labuser created (UID 1001), password set at 17:46:04
- 17:59:59: labuser added to group sudo
- 18:01:09: group and user backupsvc created (UID 1002, shell /bin/sh)

![Account and group changes](images/image-4a0023b4d1cba87a.png)

### Failed attempts by source

| Source | Count shown | Extra from “message repeated” | Total |
| --- | --- | --- | --- |
| 127.0.0.1 | 9 | 0 | 9 |

![9 failed attempts from 127.0.0.1](images/image-3d40346bb5c7647f.png)

### Second-source check

**Does journalctl agree with auth.log?** Yes. The journal shows the same 9 failed passwords and the same accepted login at 17:53:40.

![journalctl output for the SSH service](images/image-11ad48eb375eb9be.png)

## Timeline

| Time (UTC) | Account | Source | Event | Log evidence (short) |
| --- | --- | --- | --- | --- |
| 17:45:52 | labuser | local | Test account created (setup) | useradd: new user |
| 17:49:38 to 17:50:09 | labuser | 127.0.0.1 | 3 failed passwords | Failed password for labuser |
| 17:51:49 to 17:52:31 | admin | 127.0.0.1 | Invalid user, 3 failures | Failed password for invalid user admin |
| 17:52:46 to 17:53:09 | oracle | 127.0.0.1 | Invalid user, 3 failures | Failed password for invalid user oracle |
| 17:53:40 | labuser | 127.0.0.1 | Successful login | Accepted password for labuser |
| 17:59:59 | labuser | local (by bruce\_wayne) | Added to sudo group | add ‘labuser’ to group ‘sudo’ |
| 18:00:50 | labuser | pts/1 | /etc/shadow read | COMMAND=/usr/bin/cat /etc/shadow |
| 18:01:09 | backupsvc | pts/1 (by labuser) | Account created | useradd -m backupsvc |

Only one accepted login appears, so the later sudo commands are consistent with the 17:53:40 session still being open. Unrelated admin activity by bruce\_wayne (package updates, log reading, evidence copy at 18:22:41) is excluded.

![Timeline command output from the evidence copy](images/image-16012e10989bd523.png)

## Indicators

| Indicator | Value |
| --- | --- |
| Source address | 127.0.0.1 |
| Compromised account | labuser |
| Suspicious account created | backupsvc |
| Sensitive file accessed | /etc/shadow |

## Verdict

**True positive (simulated).** After 9 failed SSH logins from 127.0.0.1, the account labuser was accessed successfully. It was later given sudo rights, used to read /etc/shadow, and used to create the account backupsvc.

**Severity:** High\
**Reason:** A guessed account gained admin rights, read password data and created a new account.

## Response actions recommended

1. Escalate to L2 with this timeline.
2. Isolate the affected host.
3. Lock the compromised account and end its sessions.
4. Disable the unknown account after preserving evidence.
5. Remove unauthorised sudo membership.
6. Reset passwords, since /etc/shadow was read.
7. Block the source address (for a real external attacker).

**Prevention:** use SSH keys, turn off password login and root login, add fail2ban (blocks repeated failures), and alert on success after many failures.

## Cleanup

Test accounts removed after evidence was collected.

![Test accounts removed and labuser no longer exists](images/image-6f0c090d516e70ad.png)

## What I learned

- A failed login shows `Failed password`, adding `invalid user` when the account does not exist. A success shows `Accepted password`.
- `grep -E` with several patterns built the timeline fastest. Spaces around `|` become part of the pattern, so my first attempt missed lines.
- A login success right after repeated failures matters more than the failures alone.
- Ubuntu 26.04 differed from older guides: the sudo refusal message was new, and SSH lines came from `sshd-session`.
- A second source (journalctl) is a quick way to confirm a finding.
- Admin activity creates noise, so I had to separate my own setup commands from the simulated attacker’s.
