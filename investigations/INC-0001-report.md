# INC-0001 — Simulated Phishing Intrusion on WRK-TARGET

*2026-12-06 · Analyst: (you)*

> **Authorized lab exercise.** This report documents a *simulated* phishing intrusion run against an isolated test host in a home SOC detection lab. No production systems or real users were involved, and all payloads were benign stand-ins. It is written in the format of a real incident report to demonstrate the SOC analyst workflow end to end.

## Executive summary

On 6 December 2026, a simulated phishing intrusion was detected on the Windows 11 host **wrk-target** (`192.168.56.20`). A binary masquerading as Microsoft Word, running from the user's temp directory, launched PowerShell and carried out a four-stage attack chain — execution, defense evasion, discovery, and persistence — in roughly 80 seconds.

All four stages were detected in near real time by custom Wazuh detection rules and mapped to MITRE ATT&CK. The activity was confirmed a **true positive** at **high severity** (peak alert level 12). As this was an authorized lab exercise with benign payloads on an isolated network, no live containment was required; the response actions that would be taken in a production environment are documented in full below.

## Incident details

| Field | Value |
| --- | --- |
| Incident ID | INC-0001 |
| First detection | 2026-12-06, 12:37:18 (America/Detroit) |
| Severity | High (peak rule level 12) |
| Status | Resolved — simulated, contained |
| Attack type | Phishing-delivered macro execution |
| Affected host | wrk-target (Wazuh agent ID 001) |
| Host IP | 192.168.56.20 |
| User account | WRK-TARGET\vboxuser (local account, SID ...-1000) |
| Privilege level | High integrity — elevated (`S-1-16-12288`) |
| Detection source | Wazuh SIEM 4.14.10 — Windows Security Event ID 4688 and PowerShell 4104 |
| Custom detections | Rules 100100, 100101, 100102, 100103 |

## Attack timeline

The full chain executed in **78 seconds**. Read top to bottom, the events tell the intrusion story: execution → defense evasion → discovery → persistence.

| Time | Stage | Observed action | Rule | ATT&CK |
| --- | --- | --- | --- | --- |
| 12:37:18 | Execution | A binary named `winword.exe` in the user's Temp folder spawned PowerShell | 100100 (lvl 12) | T1566.001, T1204.002, T1059.001 |
| 12:38:22 | Defense evasion | PowerShell launched with `-NoProfile` and a hidden window | 100101 (lvl 10) | T1059.001, T1027 |
| 12:38:31 | Discovery | `whoami` and `net user` executed to enumerate the host | 100103 (lvl 6) | T1082, T1033 |
| 12:38:36 | Persistence | A Run key was written under `HKCU\...\CurrentVersion\Run` | 100102 (lvl 10) | T1547.001 |

## Investigation walkthrough

I worked this incident the way a Tier 1 analyst works any alert: an alert is a *lead*, not a verdict, so the goal was to answer two questions — what actually happened, and is it malicious?

**1. Triaged the loudest alert first.** Four alerts had fired on wrk-target. I started with the highest severity — rule 100100 at level 12, "Office app spawned a command interpreter" — because its severity, and the fact that it represents the *initial execution*, made it the right entry point.

**2. Opened the alert and read the evidence.** Rather than trust the rule's one-line summary, I expanded the event's Document Details and read the fields that carry the story:

- `agent.name` = `wrk-target`, `agent.ip` = `192.168.56.20` — the affected host.
- `newProcessName` = `...\powershell.exe` — the process that was launched.
- `parentProcessName` = `C:\Users\vboxuser\AppData\Local\Temp\winword.exe` — the process that launched it.

**3. Spotted the masquerading.** Two things stood out in the parent. First, Word launching PowerShell is the classic signature of a malicious macro — a document editor has no legitimate reason to spawn a shell. Second, and more telling, the **path**: real Microsoft Word runs from `Program Files`, but this `winword.exe` was executing from the user's **Temp folder**. A binary named like a trusted application but living in Temp is **masquerading** (ATT&CK T1036) — this was not actually Word. Reading the field revealed something the alert headline never said.

**4. Confirmed the evasion and privilege.** The command line was `powershell -NoProfile -Command ...`; the `-NoProfile` flag is an evasion pattern typical of automated, non-interactive (malicious) execution. The `mandatoryLabel` field (`S-1-16-12288`) showed the process ran at **High integrity** — elevated — which raised the severity.

**5. Pivoted to scope the full chain.** With the host and time established, I searched the host for related activity (`agent.name:wrk-target and rule.groups:phishing`) and found three more alerts within the next ~80 seconds: hidden, no-profile PowerShell (100101), host reconnaissance via `whoami` and `net user` (100103), and a Run-key persistence write (100102). Ordering them by timestamp reconstructed the intrusion.

**6. Reached a verdict.** Execution by a masquerading binary → evasive elevated PowerShell → reconnaissance → persistence is textbook post-exploitation, and no legitimate user performs that sequence in 78 seconds. I classified the incident a **confirmed true positive, high severity**.

## Key evidence

All artifacts below were collected directly from the Wazuh alert data (Windows Event ID 4688 process creation and 4104 PowerShell script-block logging).

**Process chain (initial execution)**

| Role | Image path | PID |
| --- | --- | --- |
| Parent (masquerading) | `C:\Users\vboxuser\AppData\Local\Temp\winword.exe` | `0x29e4` |
| Child | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `0x2a0c` |

- **User context:** `WRK-TARGET\vboxuser` (local account)
- **Integrity level:** High / elevated (`S-1-16-12288`)

**Command lines observed across the chain**

- `powershell -NoProfile -Command Get-Date` — spawned by the fake Word (rule 100100)
- `powershell.exe -nop -w hidden -Command "Get-Date"` — hidden, no-profile run (rule 100101)
- `whoami` and `net user` — host and account enumeration (rule 100103)
- `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v LabTest6 /d calc.exe /f` — persistence (rule 100102)

**Persistence artifact left on disk**

- Registry value: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LabTest6` → `calc.exe`

> In this exercise the payloads are benign stand-ins (`Get-Date`, `calc.exe`). In a real intrusion the same fields would instead reveal an encoded download-and-execute command and a path to malware — but the detection logic and the investigative steps are identical.

## MITRE ATT&CK mapping

| ATT&CK ID | Technique | Tactic | Detecting rule |
| --- | --- | --- | --- |
| T1566.001 | Spearphishing attachment | Initial Access | 100100 |
| T1204.002 | User execution: malicious file | Execution | 100100 |
| T1036 | Masquerading | Defense Evasion | 100100 (observed in evidence) |
| T1059.001 | Command and scripting interpreter: PowerShell | Execution | 100100, 100101 |
| T1027 | Obfuscated / encoded command | Defense Evasion | 100101 |
| T1082 | System information discovery | Discovery | 100103 |
| T1033 | System owner / user discovery | Discovery | 100103 |
| T1547.001 | Registry run keys / startup folder | Persistence | 100102 |

## Impact and scope

**Scope (this exercise):** a single host, `wrk-target` (`192.168.56.20`), and a single local account, `vboxuser`, on an isolated lab network. No other hosts were involved and no data left the environment.

**What the simulated attacker achieved:**

- Code execution on the endpoint via a masquerading binary
- An elevated, high-integrity PowerShell process
- Reconnaissance of the host and its local accounts
- A persistence mechanism (Run key) that would survive a reboot

**What a real version would mean:** the same chain with live payloads represents a foothold on the endpoint. From here an attacker typically pulls down additional tooling, harvests credentials, and attempts lateral movement toward higher-value systems. Because this process already ran at high integrity, the attacker had the privileges needed to install services, tamper with the host, or disable defenses, and the Run key would restore access after a reboot. The window from initial execution (12:37:18) to persistence (12:38:36) was **78 seconds** — a useful benchmark for how quickly a SOC must detect and respond before a foothold becomes entrenched.

## Root cause

The root cause was **execution of a malicious document / macro by the end user**. In the simulated scenario a phishing email delivered a macro-enabled attachment; opening it and enabling content ran the macro, which executed the masquerading `winword.exe` and launched the chain.

Two conditions allowed it to succeed:

- **Human action.** The attack depends on a user opening the attachment and clicking "Enable content." This is why phishing remains the most common initial-access vector — it targets the person, not the software.
- **Macro execution was not restricted.** Office was permitted to run macros and spawn child processes. Blocking macros that originate from the internet, or an attack-surface-reduction rule that prevents Office applications from creating child processes, would have stopped the chain at its very first step.

## Containment, eradication and recovery

No live containment was required in the lab, but the following is the response playbook that would run in production, using this incident's own artifacts.

**Contain**

- Isolate `wrk-target` (`192.168.56.20`) from the network to cut off any outbound C2 or lateral movement.
- Terminate the malicious process tree: kill parent PID `0x29e4` (the fake `winword.exe`) and child PID `0x2a0c` (`powershell.exe`).

**Eradicate**

- Delete the masquerading binary at `C:\Users\vboxuser\AppData\Local\Temp\winword.exe`.
- Remove the persistence: delete the Run value `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LabTest6`.
- Hunt for and remove any secondary payload the PowerShell command would have downloaded.

**Recover**

- Reset the `vboxuser` account credentials (treat as compromised).
- Re-scan the host and confirm no remaining persistence or beaconing; restore from a known-good image if host integrity cannot be assured.

**Verify**

- Confirm no further alerts from the host, and that the Run key and the temp binary are gone.

## Lessons learned and detection improvements

**What worked.** Native Windows logging — Event ID 4688 (process creation with command line) plus PowerShell 4104 — was enough to detect every stage of the chain without Sysmon. All four custom rules fired within seconds and mapped cleanly to ATT&CK, giving the analyst a complete, scoped incident from a single starting alert.

**Improvements for the next iteration.**

- **Split rule 100101** into sub-rules (encoded command vs. download cradle vs. hidden window) so the alert names the exact technique instead of a generic "suspicious PowerShell."
- **Add a masquerading rule.** Flag any process running from a user `Temp`/`AppData` path under a trusted-application name (`winword.exe`, `excel.exe`, `svchost.exe`, ...). That would have independently caught the Temp-folder binary (T1036) on its own.
- **Correlate the chain.** A higher-level rule that fires once when execution, discovery, and persistence all occur on one host inside a short window would raise a single "likely intrusion" alert instead of four separate ones.
- **Tune for false positives.** Before production use, baseline normal admin activity so legitimate `reg add`, scheduled-task, and `net user` commands don't generate noise.

**Known gaps.**

- **No network / C2 detection.** Native Windows logs don't cheaply capture outbound connections, so the command-and-control / beacon stage isn't covered. Restoring it requires Sysmon (Event ID 3) or a network IDS such as Suricata or Zeek.
- **Single endpoint monitored.** The attacker host is not instrumented, so attacker-side activity isn't visible — acceptable for a victim-focused lab, but worth stating.

---

*Prepared as part of an authorized home SOC detection lab. Host, account, and payloads are lab artifacts; no production systems were involved.*
