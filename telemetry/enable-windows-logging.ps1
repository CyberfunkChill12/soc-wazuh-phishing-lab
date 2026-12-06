# enable-windows-logging.ps1
# Run in an ELEVATED PowerShell on the Windows victim endpoint.
# Turns on the native telemetry the custom Wazuh rules depend on:
#   - Event ID 4688 (process creation) WITH full command line
#   - PowerShell 4104 (script-block logging)
# No Sysmon required.

# 1. Process-creation auditing with command line (Event ID 4688)
auditpol /set /subcategory:"Process Creation" /success:enable
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  -Name ProcessCreationIncludeCmdLine_Enabled -Value 1

# 2. PowerShell script-block logging (Event ID 4104)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
  -Name EnableScriptBlockLogging -Value 1

# 3. Verify
auditpol /get /subcategory:"Process Creation"
Write-Host "Done. Generate a test process and confirm 4688 events are being written:"
Write-Host '  Get-WinEvent -FilterHashtable @{LogName=''Security''; Id=4688} -MaxEvents 3'

# ---------------------------------------------------------------------------
# Wazuh agent config (C:\Program Files (x86)\ossec-agent\ossec.conf):
# Wazuh collects the Security channel (4688) by default. Add the PowerShell
# channel for 4104, then restart the agent (Restart-Service WazuhSvc):
#
#   <localfile>
#     <location>Microsoft-Windows-PowerShell/Operational</location>
#     <log_format>eventchannel</log_format>
#   </localfile>
# ---------------------------------------------------------------------------
