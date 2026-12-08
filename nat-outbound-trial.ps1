param(
    [Parameter(Mandatory)][string]$GuestFolder,
    [Parameter(Mandatory)][string]$WanAdapter,
    [Parameter(Mandatory,ParameterSetName='Wireless')][string]$WifiAdapter,
    [Parameter(Mandatory,ParameterSetName='Wireless')][string]$Ssid,
    [Parameter(Mandatory,ParameterSetName='Wireless')][string]$Bssid,
    [Parameter(Mandatory,ParameterSetName='Wired')][string]$LanAdapter,
    [Parameter(Mandatory)][ipaddress]$LanGateway,
    [ipaddress]$ForwardTo,
    [switch]$DisconnectControl,
    [switch]$TestDns,
    [switch]$TestPerformance,
    [ValidateRange(4096,4194304)][int]$BytesPerDirection = 262144,
    [ValidateRange(65536,8388608)][int]$RateBps = 4194304
)
$ErrorActionPreference = 'Stop'
if ($TestPerformance -and $BytesPerDirection * 8 / $RateBps -gt 8) { throw 'Maximum transfer duration is 8 seconds per direction.' }
$dir = (Resolve-Path $GuestFolder).Path
$vmx = Join-Path $dir 'trial.vmx'
$serial = Join-Path $dir 'probe-serial.log'
$id = (Get-Content -LiteralPath (Join-Path $dir 'instance-id') -Raw).Trim()
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
$wired = $PSCmdlet.ParameterSetName -eq 'Wired'
$insideName = if ($wired) { $LanAdapter } else { $WifiAdapter }
$inside = Get-NetAdapter -Name $insideName
$wan = Get-NetAdapter -Name $WanAdapter
$operating = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
$existing = Find-NetRoute -RemoteIPAddress 198.18.0.1 | Where-Object DestinationPrefix
$requiredState = if ($wired -or $ForwardTo) { 'Up' } else { 'Disconnected' }
if ($inside.ifIndex -eq $wan.ifIndex -or ($wired -and (!$inside.HardwareInterface -or $inside.MediaType -ne '802.3')) -or
    !$operating -or $operating.InterfaceIndex -in $inside.ifIndex,$wan.ifIndex -or
    $inside.Status -ne $requiredState -or $wan.Status -ne 'Up' -or !$wan.HardwareInterface -or
    $existing.DestinationPrefix -ne '0.0.0.0/0' -or (Test-Path -LiteralPath $serial)) {
    throw 'Require a fresh VM, independent operating route, valid inside adapter and unused test network.'
}
$pnp = (Get-CimInstance Win32_NetworkAdapter | Where-Object InterfaceIndex -eq $wan.ifIndex).PNPDeviceID
if ($pnp -notmatch '^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\') { throw 'Test WAN must be USB.' }
$vid, $product = $Matches[1], $Matches[2]
if (@(Get-PnpDevice -PresentOnly | Where-Object InstanceId -like "USB\VID_$vid&PID_$product\*").Count -ne 1 -or
    !(Select-String -LiteralPath $vmx -SimpleMatch "vid:0x$vid pid:0x$product autoclean:1")) {
    throw 'VM must select exactly the test USB device.'
}
$metric = Get-NetIPInterface -InterfaceIndex $inside.ifIndex -AddressFamily IPv4
$journal = Join-Path $dir 'host-before.json'
$before = @{insideGuid=$inside.InterfaceGuid; automatic=[string]$metric.AutomaticMetric; metric=$metric.InterfaceMetric;
    gateway=$LanGateway.IPAddressToString; operatingIndex=$operating.InterfaceIndex}
if (!$wired) { $before.wifiGuid = $inside.InterfaceGuid }
$before | ConvertTo-Json | Set-Content $journal
$groups = pktmon comp list --json | Out-String | ConvertFrom-Json
$group = @($groups | Where-Object Group -eq $inside.InterfaceDescription)
$mini = @($group.Components | Where-Object Name -eq $inside.InterfaceDescription)
$tcpip = @($group.Components | Where-Object Name -eq 'TCPIP')
if ($group.Count -ne 1 -or $mini.Count -ne 1 -or $tcpip.Count -ne 1) { throw 'Cannot uniquely select inside capture components.' }
$components = @($mini[0].Id, $tcpip[0].Id)
$captureInfo = @{tcpip=$components[1]}
if ($wired) { $captureInfo.ethernet_miniport=$components[0] } else { $captureInfo.wifi_miniport=$components[0] }
$captureInfo | ConvertTo-Json | Set-Content "$dir\capture-components.json" -Encoding utf8
$capture = $false
$association = $false
$testRoute = $null
$started = $false
function Wait-GuestMarker([string]$Tag, [int]$Seconds) {
    $until = [Diagnostics.Stopwatch]::StartNew()
    while ($until.Elapsed.TotalSeconds -lt $Seconds) {
        if (Test-Path -LiteralPath $serial) {
            if (Select-String -LiteralPath $serial -SimpleMatch "$Tag `"$id`"" -Quiet) { return }
            if (Select-String -LiteralPath $serial -SimpleMatch 'RDT_WAN_RESULT {' -Quiet) { throw 'Guest ended before expected marker.' }
        }
        if ((& $vmrun list) -notcontains $vmx) { throw 'Guest stopped.' }
        Start-Sleep -Seconds 1
    }
    throw "Guest timeout: $Tag"
}
try {
    & $vmrun -T ws start $vmx nogui
    if ($LASTEXITCODE -ne 0) { throw 'Could not start WAN guest.' }
    $started = $true
    Wait-GuestMarker 'RDT_WAN_READY' 130
    if (Get-NetAdapter -InterfaceDescription $wan.InterfaceDescription -ErrorAction SilentlyContinue) { throw 'WAN NIC still on host.' }
    if (!$wired -and !$ForwardTo) {
        Set-NetIPInterface -InterfaceIndex $inside.ifIndex -AddressFamily IPv4 -InterfaceMetric 700 -PolicyStore ActiveStore
        $association = $true
        & $python (Join-Path $PSScriptRoot 'wifi_owe.py') $inside.InterfaceGuid $Ssid $Bssid --security open
        if ($LASTEXITCODE -ne 0) { throw 'Association rejected.' }
    }
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Seconds 1
        if (!$wired) {
            $info = netsh wlan show interfaces | Out-String
            $ap = [regex]::Match($info, '(?im)^\s*AP BSSID\s*:\s*([0-9a-f:]{17})\s*$').Groups[1].Value
            if ($ap -and $ap -ne $Bssid) { throw 'Wrong BSSID.' }
        }
        $ip = @(Get-NetIPAddress -InterfaceIndex $inside.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' -and $_.PrefixOrigin -eq 'Dhcp' })
        if (($wired -or $ap) -and $ip.Count -eq 1) { break }
    }
    if ((!$wired -and !$ap) -or $ip.Count -ne 1 -or !(Get-NetRoute -InterfaceIndex $inside.ifIndex -DestinationPrefix '0.0.0.0/0' |
        Where-Object NextHop -eq $LanGateway.IPAddressToString)) { throw 'Inside lease/gateway not confirmed.' }
    Wait-GuestMarker 'RDT_WAN_LEASE' 90
    if ($ForwardTo -and $ip[0].IPAddress -ne $ForwardTo.IPAddressToString) { throw 'Forward target address changed.' }
    $testRoute = New-NetRoute -DestinationPrefix '198.18.0.1/32' -InterfaceIndex $inside.ifIndex -NextHop $LanGateway.IPAddressToString -PolicyStore ActiveStore
    $selected = Find-NetRoute -RemoteIPAddress 198.18.0.1
    if (!($selected | Where-Object { $_.IPAddress -eq $ip[0].IPAddress -and $_.InterfaceIndex -eq $inside.ifIndex }) -or
        (Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix).InterfaceIndex -ne $operating.InterfaceIndex) {
        throw 'Route separation failed.'
    }
    pktmon start --capture --comp $components --pkt-size 320 --file-size 1024 --file-name "$dir\inside.etl"
    if ($LASTEXITCODE -ne 0) { throw 'Could not start inside capture.' }
    $capture = $true
    Start-Sleep -Seconds 1
    $options = @()
    if ($ForwardTo) { $options += '--forward' }
    if ($TestDns) { $options += @('--dns-gateway', $LanGateway.IPAddressToString) }
    if ($TestPerformance) { $options += @('--performance', $BytesPerDirection, $RateBps) }
    $client = & $python (Join-Path $PSScriptRoot 'nat_client.py') $inside.ifIndex $ip[0].IPAddress $id @options
    if ($LASTEXITCODE -ne 0) { throw 'Test client failed.' }
    $client | Set-Content "$dir\client.json" -Encoding utf8
    $ip[0].IPAddress | Set-Content "$dir\inside-ip.txt" -Encoding ascii
    if ($DisconnectControl) {
        $positive = $client | ConvertFrom-Json
        if ($positive.TCP -ne 'PASS' -or $positive.UDP -ne 'PASS') { throw 'Positive control missing.' }
        Wait-GuestMarker 'RDT_POSITIVE' 5
        'ready' | Set-Content "$dir\unplug-ready.txt"
        Wait-GuestMarker 'RDT_NO_CARRIER' 100
        $controlStart = [DateTimeOffset]::UtcNow.ToString('o')
        $negative = & $python (Join-Path $PSScriptRoot 'nat_client.py') $inside.ifIndex $ip[0].IPAddress $id
        if ($LASTEXITCODE) { throw 'Control client failed.' }
        @{run_id=$id; start=$controlStart; outcome=($negative | ConvertFrom-Json)} | ConvertTo-Json | Set-Content "$dir\after-unplug.json"
    }
    Start-Sleep -Seconds 2
    pktmon stop
    if ($LASTEXITCODE -ne 0) { throw 'Capture stop failed.' }
    $capture = $false
    foreach ($component in $components) {
        pktmon etl2pcap "$dir\inside.etl" --component-id $component --out "$dir\inside-$component.pcapng"
        if ($LASTEXITCODE -ne 0) { throw 'Inside capture conversion failed.' }
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 155 -and (& $vmrun list) -contains $vmx) { Start-Sleep -Seconds 2 }
} finally {
    try {
        if ($capture) { pktmon stop }
        if ($testRoute) { $testRoute | Remove-NetRoute -Confirm:$false }
        if ($association) {
            netsh wlan disconnect "interface=$WifiAdapter"
            if ($metric.AutomaticMetric -eq 'Enabled') {
                Set-NetIPInterface -InterfaceIndex $inside.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled -PolicyStore ActiveStore
            } else {
                Set-NetIPInterface -InterfaceIndex $inside.ifIndex -AddressFamily IPv4 -InterfaceMetric $metric.InterfaceMetric -PolicyStore ActiveStore
            }
        }
    } finally {
        if ($started -and (& $vmrun list) -contains $vmx) { & $vmrun -T ws stop $vmx soft }
    }
}
if ($wired) {
    $expectedLink = if ($DisconnectControl) { 'Disconnected' } else { 'Up' }
    $timer.Restart()
    do {
        $returned = Get-NetAdapter -InterfaceDescription $wan.InterfaceDescription -ErrorAction SilentlyContinue
        if ($returned.InterfaceGuid -eq $wan.InterfaceGuid -and $returned.Status -eq $expectedLink) { break }
        Start-Sleep -Milliseconds 500
    } until ($timer.Elapsed.TotalSeconds -ge 30)
    if ($returned.InterfaceGuid -ne $wan.InterfaceGuid -or $returned.Status -ne $expectedLink) {
        throw 'Test WAN adapter has not returned with the expected link state.'
    }
}
$client
Write-Output $dir
