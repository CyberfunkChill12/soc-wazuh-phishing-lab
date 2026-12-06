# SOC Detection Lab — Phishing Intrusion Detection with Wazuh

A purple-team home lab that runs a phishing attack from execution through persistence on a Windows endpoint, and detects every stage in near real time with a self-built Wazuh detection stack — then investigates it like a SOC analyst.

The whole intrusion is caught using **native Windows telemetry** (process-creation and PowerShell logging), custom detection rules written as code, and MITRE ATT&CK mapping. No commercial tooling.

---

## What this demonstrates

| SOC skill | How this lab shows it |
| --- | --- |
| SIEM deployment & administration | Wazuh manager + indexer + dashboard, agent onboarding, health/troubleshooting |
| Endpoint telemetry engineering | Enabled Event ID 4688 (with command line) + PowerShell 4104; forwarded to Wazuh |
| Detection engineering | Four custom rules, version-controlled, anchored to a base rule, tuned against real events |
| MITRE ATT&CK alignment | Every rule mapped to techniques (T1566, T1204, T1059, T1547, T1082, …) |
| Alert triage & investigation | End-to-end investigation of the lead alert, documented in an incident report |
| Threat understanding | Identified masquerading (T1036) from field evidence the alert summary didn't name |

---

## Architecture

Three VMs on an **isolated host-only network** (VirtualBox), no exposure to the internet or the home LAN during the attack.

| Host | Role | IP |
| --- | --- | --- |
| Ubuntu Server | Wazuh SIEM (manager + indexer + dashboard), v4.14.10 | 192.168.56.10 |
| Windows 11 (`wrk-target`) | Victim endpoint — Wazuh agent + native logging | 192.168.56.20 |
| Kali Linux | Attacker / simulation platform | 192.168.56.30 |

**Telemetry design:** Sysmon was intended but couldn't be installed on this Windows-on-ARM build, so the lab pivoted to **native Windows logging** — Event ID 4688 (process creation with full command line) and PowerShell 4104 (script-block logging). This turned out to be a strength: it proves the detections work on logging every Windows host already has, with nothing extra to deploy.

---

## The attack chain and the detections

A benign simulation (`simulation/attack-simulation.ps1`) reproduces a real phishing kill chain with harmless stand-ins, so the detections fire without any real malware:

| Stage | Simulated action | Rule | MITRE |
| --- | --- | --- | --- |
| Execution | "Word" (a masquerading binary) spawns PowerShell | **100100** (lvl 12) | T1566.001, T1204.002, T1059.001 |
| Defense evasion | PowerShell run hidden, `-NoProfile` | **100101** (lvl 10) | T1059.001, T1027 |
| Discovery | `whoami`, `net user` | **100103** (lvl 6) | T1082, T1033 |
| Persistence | Run-key written | **100102** (lvl 10) | T1547.001 |

All four fired from a single attack pass, in kill-chain order:

![Four custom detections firing in order](screenshots/01-four-detections-firing.png)

**The exact PowerShell commands I ran — and why each one fires its rule — are documented in [`simulation/ATTACK-COMMANDS.md`](simulation/ATTACK-COMMANDS.md).**

### The attack from the victim's side

What the end user actually sees — the lure email with its phishing red flags annotated, the "Enable Content" trap, and the exact moment it becomes the `winword.exe → powershell.exe` telemetry that fires rule 100100. It closes the loop from victim view to defender view:

![Phishing lure — annotated end-user view](screenshots/05-phishing-lure-victim-view.png)

- **Inline:** the image above renders directly on GitHub — nothing to click.
- **Interactive version:** [`simulation/phishing-lure.html`](simulation/phishing-lure.html) is the same walkthrough as a self-contained page. Open it in any browser, or serve it live with GitHub Pages (see below). All companies, people and domains are fictional and nothing is functional.

> **Serve the interactive page live:** repo **Settings → Pages → Build from branch → `main` / root → Save**. After a minute the page is at `https://<your-username>.github.io/soc-wazuh-phishing-lab/simulation/phishing-lure.html` — a link you can put on your resume.

---

## MITRE ATT&CK coverage

The rules map to ATT&CK, so the activity renders in Wazuh's ATT&CK module as recognizable tactics and techniques:

![MITRE ATT&CK dashboard](screenshots/02-mitre-attack-dashboard.png)

![MITRE technique and tactic mapping](screenshots/03-mitre-technique-mapping.png)

---

## Investigation

A full analyst investigation of the lead alert is written up in **[`investigations/INC-0001-report.md`](investigations/INC-0001-report.md)** — triage, evidence, timeline, root cause, containment playbook, and lessons learned.

The key finding came from reading the alert's raw fields: the "Word" process was running from the user's **Temp folder**, not Program Files — a masquerading binary (ATT&CK T1036) that the rule summary alone never revealed:

![Alert evidence — masquerading binary in Temp](screenshots/04-alert-evidence-masquerading.png)

---

## Detection rules

Full ruleset in **[`detections/local_rules.xml`](detections/local_rules.xml)**. Each rule is a child of Wazuh's base rule `67027` ("A process was created") and matches decoded Windows event fields. Example — the headline rule:

```xml
<rule id="100100" level="12">
  <if_sid>67027</if_sid>
  <field name="win.eventdata.parentProcessName" type="pcre2">(?i)(winword|excel|powerpnt|outlook|mspub)\.exe</field>
  <field name="win.eventdata.newProcessName" type="pcre2">(?i)(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe</field>
  <description>Office app spawned a command interpreter - possible phishing macro execution</description>
  <mitre><id>T1566.001</id><id>T1204.002</id><id>T1059.001</id></mitre>
</rule>
```

---

## Repository layout

```
soc-wazuh-phishing-lab/
├── README.md
├── detections/
│   └── local_rules.xml              # the four custom Wazuh rules
├── telemetry/
│   └── enable-windows-logging.ps1   # enables 4688 + 4104 on the endpoint
├── simulation/
│   ├── attack-simulation.ps1        # benign kill-chain simulation (isolated lab only)
│   ├── ATTACK-COMMANDS.md           # exact commands run, mapped to the rule each fires
│   └── phishing-lure.html           # end-user view of the lure (annotated, fictional)
├── investigations/
│   └── INC-0001-report.md           # full incident report + investigation
└── screenshots/
    ├── 01-four-detections-firing.png
    ├── 02-mitre-attack-dashboard.png
    ├── 03-mitre-technique-mapping.png
    ├── 04-alert-evidence-masquerading.png
    └── 05-phishing-lure-victim-view.png
```

---

## Reproduce it

1. Deploy a single-node Wazuh SIEM on the Ubuntu VM; enroll the Windows 11 agent.
2. On the endpoint, run `telemetry/enable-windows-logging.ps1` (elevated) and add the PowerShell channel to the agent config.
3. Append `detections/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml` on the manager and restart it.
4. Run `simulation/attack-simulation.ps1` on the endpoint.
5. In the dashboard, search `rule.groups:phishing` and watch all four detections fire.

> **Safety:** everything runs on an isolated network with benign payloads. The simulation script is for a controlled lab only.

---

*Built as a hands-on SOC analyst portfolio project: detect a phishing intrusion end to end on native telemetry, map it to MITRE ATT&CK, and investigate it like an analyst.*
