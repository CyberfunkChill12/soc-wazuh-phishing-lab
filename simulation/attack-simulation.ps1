# attack-simulation.ps1
# BENIGN phishing-chain simulation for an ISOLATED lab only.
# Each action is harmless (launches calc/Get-Date, reads account info) but
# produces the exact telemetry a real intrusion would, so the detection
# rules fire. Run on the victim endpoint. Do NOT run outside a lab.

Write-Host "[*] Stage 1 - Execution: 'Office' spawns a command interpreter (rule 100100)"
# Copies cmd.exe to a file named winword.exe in Temp (masquerading, T1036),
# then has that 'Word' spawn PowerShell -> parent=winword.exe, child=powershell.exe
Copy-Item C:\Windows\System32\cmd.exe "$env:TEMP\winword.exe" -Force
Start-Process "$env:TEMP\winword.exe" -ArgumentList '/c powershell -NoProfile -Command Get-Date'
Start-Sleep -Seconds 2

Write-Host "[*] Stage 2 - Defense evasion: hidden, no-profile PowerShell (rule 100101)"
powershell.exe -nop -w hidden -Command "Get-Date"
Start-Sleep -Seconds 2

Write-Host "[*] Stage 3 - Discovery: host and account enumeration (rule 100103)"
whoami
net user
Start-Sleep -Seconds 2

Write-Host "[*] Stage 4 - Persistence: Run-key (rule 100102)"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v LabTest /d "calc.exe" /f

Write-Host ""
Write-Host "[+] Done. In the Wazuh dashboard search:  agent.name:<host> and rule.groups:phishing"
Write-Host ""
Write-Host "[*] Cleanup:"
Write-Host '    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v LabTest /f'
Write-Host '    Remove-Item "$env:TEMP\winword.exe" -Force'
