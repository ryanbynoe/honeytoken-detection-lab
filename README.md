# Honeytoken Detection in Active Directory with Wazuh

I planted a fake admin account in my home lab domain, wrote two Wazuh rules that fire the moment anyone touches it, then attacked it from Kali to prove the alert works.

**Stack:** Active Directory · Windows Event Logs · Wazuh · Kali Linux · Proxmox\
**ATT&CK:** [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)\
**Built:** December 2026

## Demo

<!-- To embed the clip: edit this README on github.com, drag media/honeytoken_demo_clip.mp4 into the editor
     on the line below, and GitHub will paste a link that plays inline. Then delete this comment. -->

Full video (2:41):

[<img src="media/thumbnail.jpg" width="280" alt="Wazuh alert firing on the honeytoken account">](https://youtu.be/YOUR_VIDEO_ID)

## What a honeytoken is

Think of it like a hundred dollar bill left on your desk at work. Everybody knows it's not theirs, so they leave it alone. The one person who pockets it is the one you're looking for.

A honeytoken account works the same way. No user, service, or script has a reason to log into it. So any logon attempt, right password or wrong, is a high-confidence sign that someone is poking around who shouldn't be. A failed login on a real account is usually noise. On this account it's almost never wrong.

## Lab

| Machine | Role |
| --- | --- |
| DC01, Windows Server 2025 | Domain controller |
| WIN-CLIENT, Windows 11 | Domain-joined workstation running the Wazuh agent |
| Kali Linux | Attacker box |
| Wazuh 4.x | SIEM and rule engine |
| Proxmox VE | Hypervisor. All VMs sit on an isolated network with no internet access. |

IP addresses are redacted in this write-up and blurred in the video.

## Build

### 1. Create the decoy account

In Active Directory Users and Computers on DC01:

- New user `adminbackup`
- Long random password, set to never expire
- Description: `Backup service account, do not disable` (the bait)
- Member of Domain Users only. No admin groups, so a stolen password gets an attacker nothing.

### 2. Turn on logon auditing

Group Policy Management > Default Domain Controllers Policy > Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies:

- **Account Logon:** Audit Kerberos Authentication Service and Audit Kerberos Service Ticket Operations (Success and Failure)
- **Logon/Logoff:** Audit Logon (Success and Failure)

### 3. Add the Wazuh rules

The rules live in their own file, [`rules/honeytoken_rules.xml`](rules/honeytoken_rules.xml), not in `local_rules.xml` (see "What broke" for why).

```xml
<group name="windows,honeytoken,">

  <rule id="100120" level="12">
    <if_sid>60106</if_sid>
    <field name="win.eventdata.targetUserName">adminbackup</field>
    <description>Honeytoken: successful logon to decoy account adminbackup from $(win.eventdata.ipAddress)</description>
    <group>authentication_success,honeytoken,</group>
    <mitre><id>T1078</id></mitre>
  </rule>

  <rule id="100121" level="10">
    <if_sid>60104,60105,60122</if_sid>
    <field name="win.eventdata.targetUserName">adminbackup</field>
    <description>Honeytoken: failed logon attempt against decoy account adminbackup</description>
    <group>authentication_failed,honeytoken,</group>
    <mitre><id>T1078</id></mitre>
  </rule>

</group>
```

| Rule | Chains off | Fires on | Level |
| --- | --- | --- | --- |
| 100120 | 60106 (Windows logon success, covers 4624 and 4769) | Any successful logon as the decoy | 12 |
| 100121 | 60104, 60105, 60122 (Windows logon failures) | Any failed logon as the decoy | 10 |

`if_sid` means the rule only looks at events that already matched those built-in rules, then narrows them to the decoy's name. Custom rule IDs go in the 100000 to 120000 range so they never collide with Wazuh's own. Restart the manager after saving: rules only load at startup.

## Testing

**Console test.** At the WIN-CLIENT logon screen, one wrong password for `adminbackup`, then the right one.

**Network test.** From Kali, an SMB logon attempt against WIN-CLIENT:

```bash
smbclient -U AD/adminbackup //<WIN-CLIENT-IP>/C$
```

`C$` is an admin share, so even the right password gets "access denied" here. That doesn't matter. The logon attempt is what gets logged, and that's what the rule watches.

### Results

| Test | Event | How | Sub status | Rule | Level |
| --- | --- | --- | --- | --- | --- |
| Wrong password at the console | 4625 | Logon type 2 (interactive), source 127.0.0.1 | `0xC000006A` wrong password | 100121 | 10 |
| Right password at the console | 4624 | Console logon, source 127.0.0.1 | n/a | 100120 | 12 |
| smbclient from Kali | 4625 | Logon type 3 (network), workstation KALI, source = Kali's IP | `0xC0000064` no such user | 100121 | 10 |

The network test fired with the attacker's workstation name and IP, which is what a real intruder looks like. The console tests prove both rules work. The network test proves the rule catches someone coming in over the wire.

Sanitized alert from the network test:

```json
{
  "rule": { "id": "100121", "level": 10,
            "description": "Honeytoken: failed logon attempt against decoy account adminbackup" },
  "data": { "win": {
    "system":    { "eventID": "4625", "computer": "WIN-CLIENT" },
    "eventdata": { "targetUserName": "adminbackup", "targetDomainName": "WORKGROUP",
                   "logonType": "3", "workstationName": "KALI",
                   "status": "0xc000006d", "subStatus": "0xc0000064",
                   "ipAddress": "<redacted>" } } }
}
```

## What broke and how I fixed it

This part taught me more than the parts that worked.

1. **The rule never fired.** The account name in the rule didn't match the decoy's actual name. Wazuh's built-in rules logged the logons at levels 3 and 5, and my level 12 rule stayed silent. Fix: match the exact account name, and check field names against a real event before trusting a rule.
2. **Failed logons on the workstation skipped my rule.** On WIN-CLIENT, bad-password failures matched built-in rule 60122, not 60104, so a rule chained only to 60104 missed them. Fix: chain to 60104, 60105, and 60122.
3. **Every agent showed disconnected.** I left the outer `<group>` tag unclosed. The manager refused to start (`Opening and ending tag mismatch: group line 7 and file`), so every agent dropped. Fix: close the tag, and validate the XML before restarting.
4. **My Windows alerts were tagged `sshd`.** My rules were sitting inside the sample `<group name="local,syslog,sshd,">` wrapper that ships in `local_rules.xml`, and rules inherit the groups they're nested in. Fix: move them to their own file.
5. **Old events didn't pick up the fixed rule.** Wazuh scores each event once, when it arrives. Changing a rule doesn't re-score history. Fix: test with a fresh attempt after every change.
6. **Ruleset Test couldn't check Windows events.** The dashboard's Ruleset Test (`wazuh-logtest`) doesn't decode Windows EventChannel events out of the box. Working around it means editing base rule 60000, which breaks live Windows alerting if you forget to revert it. Fix: test Windows rules live.
7. **The network test logged a user that doesn't exist.** My first smbclient run went out without the domain prefix, so Windows saw `WORKGROUP\adminbackup` and logged sub status `0xC0000064`. The rule still fired because it keys on the account name, but the attempt didn't look like a real domain logon. Fix: use `AD/adminbackup`.
8. **Kali couldn't install packages.** The lab network has no internet on purpose. Instead of opening it up, I used `smbclient`, which already ships with Kali.

## Reading the alert

- **Logon type 2** is someone at the keyboard. **Logon type 3** is over the network, which is what an intruder usually produces.
- **Sub status `0xC000006A`** means the account exists and the password was wrong. On a decoy, an attacker who sees that has just confirmed the account is real, which is exactly the bait working.
- **Sub status `0xC0000064`** means the account name doesn't exist (or, as in my test, the wrong domain was used).
- **Priority.** One failed logon is normally low priority. On a decoy, confidence is near 100% because nothing legitimate touches it, so it gets triaged as high priority even though it's "just" an attempt.

## Next steps

- **Kerberoast canary.** Give a decoy a fake SPN. Kerberoasting requests a service ticket (event 4769), and in that event the requesting account sits in `TargetUserName` while the roasted account sits in `ServiceName`. So that rule has to match `win.eventdata.serviceName`, not the field used here.
- **AS-REP roast canary.** A decoy with Kerberos pre-authentication turned off, alerting on event 4768.
- **Recon tripwire.** A SACL on the decoy object so any LDAP read logs event 4662, catching BloodHound-style enumeration before any logon.
- **Decoy file.** A tempting file watched by Wazuh file integrity monitoring with who-data, recording which user and process opened it.

## Repo layout

```
honeytoken-detection-lab/
├── README.md
├── rules/
│   └── honeytoken_rules.xml
└── media/
    ├── thumbnail.jpg
    └── honeytoken_demo_clip.mp4
```

## References

- [Wazuh: Custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh: Rules syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh: Testing decoders and rules](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)
- [Microsoft: Event 4625, an account failed to log on](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Microsoft: Event 4769, a Kerberos service ticket was requested](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769)
- [ManageEngine: Event 4625 status and sub status codes](https://www.manageengine.com/products/active-directory-audit/kb/windows-security-log-event-id-4625.html)
- [MITRE ATT&CK: T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)
