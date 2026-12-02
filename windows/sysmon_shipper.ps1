# ============================================
# Endpoint Security Monitoring System
# Universal Sysmon Event Shipper
# ============================================

$Collector = "http://100.83.213.74:5000/ingest"

$LogName = "Microsoft-Windows-Sysmon/Operational"

$StateFile = "C:\EndpointMonitor\state.txt"

$PollInterval = 2


# ============================================
# Initialize state directory
# ============================================

$StateDirectory = Split-Path $StateFile -Parent

if (-not (Test-Path $StateDirectory)) {
    New-Item -ItemType Directory -Path $StateDirectory -Force | Out-Null
}


# ============================================
# Initialize bookmark
# ============================================

if (Test-Path $StateFile) {

    $Content = Get-Content $StateFile -ErrorAction SilentlyContinue

    if ($Content -and ($Content -as [long])) {
        $LastRecordId = [long]$Content
    }
    else {
        $LastRecordId = 0
    }

}
else {

    $LatestEvent = Get-WinEvent `
        -LogName $LogName `
        -MaxEvents 1 `
        -ErrorAction SilentlyContinue

    if ($LatestEvent) {
        $LastRecordId = [long]$LatestEvent.RecordId
    }
    else {
        $LastRecordId = 0
    }

    Set-Content `
        -Path $StateFile `
        -Value $LastRecordId
}


Write-Host "============================================"
Write-Host "Endpoint Monitoring - Sysmon Shipper"
Write-Host "============================================"
Write-Host "Computer : $env:COMPUTERNAME"
Write-Host "Collector: $Collector"
Write-Host "Last ID  : $LastRecordId"
Write-Host "Mode     : ALL SYSMON EVENTS"
Write-Host "============================================"


# ============================================
# Main collection loop
# ============================================

while ($true) {

    try {

        # IMPORTANT:
        # No Event ID filter here.
        # We collect ALL Sysmon events.

        $Events = Get-WinEvent -FilterHashtable @{
            LogName = $LogName
        } -MaxEvents 200 -ErrorAction Stop |
        Where-Object {
            $_.RecordId -gt $LastRecordId
        } |
        Sort-Object RecordId


        foreach ($Event in $Events) {

            try {

                # ========================================
                # Parse Sysmon XML
                # ========================================

                [xml]$Xml = $Event.ToXml()

                $EventData = @{}

                foreach ($Data in $Xml.Event.EventData.Data) {

                    $Name = [string]$Data.Name
                    $Value = [string]$Data.'#text'

                    if ($Name) {
                        $EventData[$Name] = $Value
                    }
                }


                # ========================================
                # Build normalized event
                # ========================================

                $NormalizedEvent = [ordered]@{

                    hostname = $env:COMPUTERNAME

                    source_type = "host"

                    event_type = "Sysmon"

                    event_id = [int]$Event.Id

                    record_id = [long]$Event.RecordId

                    timestamp = $Event.TimeCreated.ToUniversalTime().ToString("o")

                    detail = $EventData
                }


                # ========================================
                # Convert to JSON
                # ========================================

                $Json = $NormalizedEvent |
                    ConvertTo-Json -Depth 20 -Compress


                # ========================================
                # Send to Flask
                # ========================================

                try {

                    $Response = Invoke-RestMethod `
                        -Uri $Collector `
                        -Method POST `
                        -ContentType "application/json; charset=utf-8" `
                        -Body ([System.Text.Encoding]::UTF8.GetBytes($Json)) `
                        -ErrorAction Stop


                    # ====================================
                    # Success
                    # ====================================

                    Write-Host ""
                    Write-Host "[+] Sysmon Event sent" `
                        -ForegroundColor Green

                    Write-Host "    Record ID : $($Event.RecordId)"
                    Write-Host "    Event ID  : $($Event.Id)"
                    Write-Host "    Time      : $($Event.TimeCreated)"
                    Write-Host "    Host      : $env:COMPUTERNAME"


                    # ====================================
                    # Display useful event fields
                    # ====================================

                    if ($EventData.ContainsKey("Image")) {
                        Write-Host "    Image     : $($EventData["Image"])"
                    }

                    if ($EventData.ContainsKey("ParentImage")) {
                        Write-Host "    Parent    : $($EventData["ParentImage"])"
                    }

                    if ($EventData.ContainsKey("CommandLine")) {
                        Write-Host "    Command   : $($EventData["CommandLine"])"
                    }

                    if ($EventData.ContainsKey("SourceIp")) {
                        Write-Host "    Source IP : $($EventData["SourceIp"])"
                    }

                    if ($EventData.ContainsKey("DestinationIp")) {
                        Write-Host "    Dest IP   : $($EventData["DestinationIp"])"
                    }

                    if ($EventData.ContainsKey("DestinationPort")) {
                        Write-Host "    Dest Port : $($EventData["DestinationPort"])"
                    }


                    # ====================================
                    # Detection response
                    # ====================================

                    if ($Response.alerts_generated -gt 0) {

                        Write-Host ""
                        Write-Host "!!! ALERT GENERATED !!!" `
                            -ForegroundColor Red

                        Write-Host "    Alert ID: $($Response.alert_ids)" `
                            -ForegroundColor Red
                    }


                    # ====================================
                    # Advance bookmark ONLY after success
                    # ====================================

                    $LastRecordId = [long]$Event.RecordId

                    Set-Content `
                        -Path $StateFile `
                        -Value $LastRecordId

                }

                catch {

                    Write-Host ""
                    Write-Host "[-] FAILED TO SEND EVENT" `
                        -ForegroundColor Red

                    Write-Host "    Record ID : $($Event.RecordId)" `
                        -ForegroundColor Red

                    Write-Host "    Event ID  : $($Event.Id)" `
                        -ForegroundColor Red

                    Write-Host "    HTTP/Error : $($_.Exception.Message)" `
                        -ForegroundColor Red

                    Write-Host ""
                    Write-Host "    JSON SENT:" `
                        -ForegroundColor Yellow

                    Write-Host $Json `
                        -ForegroundColor Yellow

                    # DO NOT advance bookmark.
                    # Event will be retried.

                    break
                }

            }

            catch {

                Write-Host ""
                Write-Host "[-] Failed to process Sysmon Event $($Event.RecordId)" `
                    -ForegroundColor Red

                Write-Host $_.Exception.Message `
                    -ForegroundColor Red

                break
            }
        }

    }

    catch {

        Write-Host ""
        Write-Host "[-] Failed to read Sysmon" `
            -ForegroundColor Red

        Write-Host $_.Exception.Message `
            -ForegroundColor Red
    }


    Start-Sleep -Seconds $PollInterval
}
