param(
    [Parameter(Mandatory)][string]$AdapterName,
    [Parameter(Mandatory)][ipaddress]$ManagementIP,
    [Parameter(Mandatory)][string]$BaseDisk,
    [Parameter(Mandatory)][string]$BaseModules,
    [Parameter(Mandatory)][string]$ExtraModules,
    [string]$WifiAdapter,
    [string]$Bssid
)
$ErrorActionPreference = 'Stop'
$vm = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation'
$nic = Get-NetAdapter -Name $AdapterName
$path = Find-NetRoute -RemoteIPAddress $ManagementIP.IPAddressToString | Where-Object DestinationPrefix
$internet = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
if ($nic.Status -ne 'Up' -or !$nic.HardwareInterface -or $nic.MediaType -ne '802.3' -or
    $path.InterfaceIndex -ne $nic.ifIndex -or $path.NextHop -ne '0.0.0.0' -or
    !$internet -or $internet.InterfaceIndex -eq $nic.ifIndex) { throw 'Test adapter and internet routes must be separate.' }
$pnp = (Get-CimInstance Win32_NetworkAdapter | Where-Object InterfaceIndex -eq $nic.ifIndex).PNPDeviceID
if ($pnp -notmatch '^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\') { throw 'Expected a physical USB Ethernet adapter.' }
$vid, $pidValue = $Matches[1], $Matches[2]
$same = @(Get-PnpDevice -PresentOnly | Where-Object InstanceId -like "USB\VID_$vid&PID_$pidValue\*")
if ($same.Count -ne 1) { throw 'The USB selector is not unique.' }
$metric = Get-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4
$dir = Join-Path $PSScriptRoot ('results\private\guest-lan-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory $dir
$peerOptions = @()
if ($WifiAdapter) {
    $wifi = Get-NetAdapter -Name $WifiAdapter
    $ip = @(Get-NetIPAddress -InterfaceIndex $wifi.ifIndex -AddressFamily IPv4 |
            Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' })
    $ap = [regex]::Match((netsh wlan show interfaces | Out-String), '(?im)^\s*AP BSSID\s*:\s*([0-9a-f:]{17})\s*$').Groups[1].Value
    if (!$Bssid -or $ap -ne $Bssid -or $ip.Count -ne 1 -or $wifi.ifIndex -in $nic.ifIndex,$internet.InterfaceIndex) {
        throw 'Expected a separate Wi-Fi link and an address on the selected AP.'
    }
    $peerOptions = @('--wifi-peer', $ip[0].IPAddress)
}
& "$vm\vmware-vdiskmanager.exe" -r (Resolve-Path $BaseDisk).Path -t 0 "$dir\guest.vmdk" 2>&1 | Out-File "$dir\convert.log"
if ($LASTEXITCODE -ne 0) { throw 'Guest disk conversion failed.' }
& "$PSScriptRoot\.venv\Scripts\python.exe" "$PSScriptRoot\prepare_guest.py" $dir --mac $nic.MacAddress --usb-id "${vid}:$pidValue" --target $ManagementIP.IPAddressToString --modules $ExtraModules --base-modules $BaseModules @peerOptions
if ($LASTEXITCODE -ne 0) { throw 'Guest preparation failed.' }
$vmx = Join-Path $dir 'trial.vmx'
$serial = Join-Path $dir 'probe-serial.log'
$timer = [Diagnostics.Stopwatch]::StartNew()
$detached = $false
try {
    & "$vm\vmrun.exe" -T ws start $vmx nogui
    if ($LASTEXITCODE -ne 0) { throw 'Guest could not start.' }
    do {
        Start-Sleep -Seconds 1
        $hostNic = Get-NetAdapter -InterfaceDescription $nic.InterfaceDescription -ErrorAction SilentlyContinue
        if (!$hostNic) { $detached = $true }
        if ($WifiAdapter -and !$hostNic -and !$peerResult -and (Test-Path $serial)) {
            $marker = Select-String -LiteralPath $serial -Pattern '^RDT_LAN_READY (\{.*\})' | Select-Object -Last 1
            if ($marker) {
                $peer = $marker.Matches[0].Groups[1].Value | ConvertFrom-Json
                $peerRoute = Find-NetRoute -RemoteIPAddress $peer.ip | Where-Object DestinationPrefix
                if ($peer.run_id -ne (Get-Content "$dir\instance-id") -or $peerRoute.InterfaceIndex -ne $wifi.ifIndex -or $peerRoute.NextHop -ne '0.0.0.0') {
                    throw 'Guest LAN address and direct Wi-Fi path must match this run.'
                }
                $peerResult = & "$PSScriptRoot\.venv\Scripts\python.exe" "$PSScriptRoot\lan_peer.py" $ip[0].IPAddress $peer.ip $peer.run_id --index $wifi.ifIndex
                if ($LASTEXITCODE) { throw 'Wi-Fi peer measurement failed.' }
                $peerResult | Set-Content "$dir\wifi-peer.json" -Encoding utf8
            }
        }
        if ($detached -and $hostNic) { break }
        $route = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
        if ($route.InterfaceIndex -ne $internet.InterfaceIndex) { throw 'Internet interface changed.' }
    } until ($timer.Elapsed.TotalSeconds -ge 240)
} finally {
    if ((& "$vm\vmrun.exe" list) -contains $vmx) { & "$vm\vmrun.exe" -T ws stop $vmx soft }
    for ($i = 0; $i -lt 20; $i++) {
        $hostNic = Get-NetAdapter -InterfaceDescription $nic.InterfaceDescription -ErrorAction SilentlyContinue
        if ($hostNic -and $hostNic.InterfaceGuid -eq $nic.InterfaceGuid) { break }
        Start-Sleep -Milliseconds 500
    }
    if (!$hostNic -or $hostNic.InterfaceGuid -ne $nic.InterfaceGuid) { throw 'Test USB has not returned to Windows.' }
    if ($metric.AutomaticMetric -eq 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $hostNic.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled -PolicyStore ActiveStore
    } else {
        Set-NetIPInterface -InterfaceIndex $hostNic.ifIndex -AddressFamily IPv4 -InterfaceMetric $metric.InterfaceMetric -PolicyStore ActiveStore
    }
}
$line = Select-String -LiteralPath $serial -Pattern 'RDT_GUEST (\{[^\r\n]+\})' | Select-Object -Last 1
if (!$line) { throw 'Missing guest serial evidence.' }
$result = $line.Matches[0].Groups[1].Value | ConvertFrom-Json
$restored = (Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix).InterfaceIndex -eq $internet.InterfaceIndex
if (!$restored) { throw 'Operating route differs after trial.' }
if ($result.run_id -ne (Get-Content "$dir\instance-id") -or !$detached) { throw 'Guest identity or device handoff unconfirmed.' }
$result | Add-Member NoteProperty host_observed_detachment $detached
$result | Add-Member NoteProperty host_internet_route_restored $restored
if ($WifiAdapter) {
    if (!$peerResult -or !$result.lan_wifi) { throw 'Missing LAN or Wi-Fi endpoint result.' }
    $client = $peerResult | ConvertFrom-Json
    $server = $result.lan_wifi
    $match = $client.run_id -eq $server.run_id -and $client.sent.sha256 -eq $server.received.sha256 -and
        $client.received.sha256 -eq $server.sent.sha256 -and $client.sent.bytes -eq $server.received.bytes -and
        $client.received.bytes -eq $server.sent.bytes
    $result | Add-Member NoteProperty tcp_content_match $match
    if (!$match) { $result.status = 'INCONCLUSIVE' }
}
$result | ConvertTo-Json | Set-Content "$dir\evidence.json" -Encoding utf8
$result
if ($result.status -ne 'PASS') { exit 2 }
