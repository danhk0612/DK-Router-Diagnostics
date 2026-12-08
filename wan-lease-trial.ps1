param(
    [Parameter(Mandatory)][string]$AdapterName,
    [string]$DiscoveryCapture,
    [switch]$RestoreOnly
)
$ErrorActionPreference = 'Stop'
$nic = Get-NetAdapter -Name $AdapterName
if (@($nic).Count -ne 1 -or !$nic.HardwareInterface -or $nic.MediaType -ne '802.3') { throw 'Select a physical Ethernet adapter.' }
$idx = $nic.ifIndex
$private = Join-Path $PSScriptRoot 'results\private'
$null = [IO.Directory]::CreateDirectory($private)
$pending = Join-Path $private 'pending-wan-lease.json'
$server = '198.18.0.1'
$lease = '198.18.0.2'

function Restore-TestAdapter {
    $record = Get-Content -LiteralPath $pending -Raw | ConvertFrom-Json
    if ([guid]$record.guid -ne [guid]$nic.InterfaceGuid -or
        (Get-NetAdapter -InterfaceIndex $idx).InterfaceGuid -ne $nic.InterfaceGuid) { throw 'Recovery adapter identity mismatch.' }
    $neighbor = Get-NetNeighbor -InterfaceIndex $idx -IPAddress $lease -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if ($neighbor -and $neighbor.LinkLayerAddress -eq $record.peer -and $neighbor.State -eq 'Permanent') {
        $neighbor | Remove-NetNeighbor -Confirm:$false
    }
    $ip = Get-NetIPAddress -InterfaceIndex $idx -IPAddress $server -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if ($ip) { $ip | Remove-NetIPAddress -Confirm:$false }
    Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Enabled -PolicyStore ActiveStore
    if ((Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4).Dhcp -ne 'Enabled' -or
        (Get-NetIPAddress -InterfaceIndex $idx -IPAddress $server -ErrorAction SilentlyContinue) -or
        (Get-NetNeighbor -InterfaceIndex $idx -IPAddress $lease -State Permanent -ErrorAction SilentlyContinue)) {
        throw 'Recovery is incomplete. Keep the journal.'
    }
    Move-Item -LiteralPath $pending -Destination (Join-Path $record.directory 'restored.json')
}
if ($RestoreOnly) { Restore-TestAdapter; return }
if (!$DiscoveryCapture -or $nic.Status -ne 'Up') { throw 'Connect the isolated WAN and supply its discovery capture.' }
if (Test-Path -LiteralPath $pending) { throw 'A recovery journal already exists. Use -RestoreOnly first.' }
$route = Find-NetRoute -RemoteIPAddress '1.1.1.1' | Where-Object DestinationPrefix
if (!$route -or $route.InterfaceIndex -eq $idx -or (Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
    throw 'Test adapter must not carry an internet route.'
}
$iface = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4
$ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue)
if ($iface.Dhcp -ne 'Enabled' -or $iface.Forwarding -ne 'Disabled' -or @($ips | Where-Object IPAddress -notlike '169.254.*').Count) {
    throw 'Trial requires DHCP, no forwarding and only link-local addresses before starting.'
}
foreach ($address in $server,$lease) {
    $prior = Find-NetRoute -RemoteIPAddress $address | Where-Object DestinationPrefix
    if ($prior.DestinationPrefix -ne '0.0.0.0/0') { throw 'Trial network overlaps an existing route.' }
}
if (Get-NetNeighbor -InterfaceIndex $idx -IPAddress $lease -ErrorAction SilentlyContinue) { throw 'Trial neighbor already exists.' }
$exe = Join-Path $PSScriptRoot 'dist\RouterDiagnostics.exe'
$peer = & $exe wan-lease-worker $DiscoveryCapture --pc-mac $nic.MacAddress
if ($LASTEXITCODE -ne 0 -or $peer -notmatch '^([0-9a-f]{2}-){5}[0-9a-f]{2}$') { throw 'Cannot confirm one WAN peer.' }
$groups = pktmon comp list --json | Out-String | ConvertFrom-Json
$ids = @(foreach ($g in $groups) { foreach ($c in $g.Components) {
    $guid = $c.Properties | Where-Object Name -eq 'ifGuid'
    if ($c.Name -eq $nic.InterfaceDescription -and $guid -and [guid]$guid.Value -eq [guid]$nic.InterfaceGuid) { $c.Id }
}})
if ($ids.Count -ne 1) { throw 'Cannot identify test capture component.' }
$dir = Join-Path $private ('lease-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
& (Join-Path $PSScriptRoot 'recovery-check.ps1') Before -Baseline (Join-Path $dir 'before.json')
$record = @{guid=$nic.InterfaceGuid;directory=$dir;peer=$peer;originalDhcp='Enabled'}
$stream = [IO.File]::Open($pending,'CreateNew','Write','None')
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json))
    $stream.Write($bytes,0,$bytes.Length)
} finally { $stream.Dispose() }
$started = $false
$etl = Join-Path $dir 'lease.etl'
try {
    Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled -PolicyStore ActiveStore
    $null = New-NetIPAddress -InterfaceIndex $idx -IPAddress $server -PrefixLength 24 -PolicyStore ActiveStore
    $null = New-NetNeighbor -InterfaceIndex $idx -IPAddress $lease -LinkLayerAddress $peer -State Permanent -PolicyStore ActiveStore
    for ($attempt = 0; $attempt -lt 15; $attempt++) {
        $addr = Get-NetIPAddress -InterfaceIndex $idx -IPAddress $server -ErrorAction SilentlyContinue
        if ($addr.AddressState -eq 'Preferred') { break }
        Start-Sleep -Seconds 1
    }
    $path = Find-NetRoute -RemoteIPAddress $lease
    if (!( $path | Where-Object { $_.IPAddress -eq $server -and $_.InterfaceIndex -eq $idx }) -or
        !( $path | Where-Object { $_.DestinationPrefix -eq '198.18.0.0/24' -and $_.InterfaceIndex -eq $idx })) {
        $path | Select-Object InterfaceIndex,IPAddress,DestinationPrefix,NextHop | Format-Table | Out-Host
        throw 'Lease unicast is not on the trial NIC.'
    }
    pktmon start --capture --comp $ids[0] --pkt-size 640 --file-size 1024 --file-name $etl
    if ($LASTEXITCODE -ne 0) { throw 'Capture unavailable.' }
    $started = $true
    $result = & $exe wan-lease-worker $DiscoveryCapture --pc-mac $nic.MacAddress --serve-index $idx
    if ($LASTEXITCODE -ne 0) { throw 'Trial worker failed.' }
    $result | Set-Content -LiteralPath (Join-Path $dir 'result.json') -Encoding utf8
    Write-Output $result
    Start-Sleep -Seconds 3
} finally {
    try {
        if ($started) { pktmon stop; if ($LASTEXITCODE -ne 0) { throw 'Failed to stop capture.' } }
    } finally { Restore-TestAdapter }
}
pktmon etl2pcap $etl --component-id $ids[0] --out (Join-Path $dir 'lease.pcapng')
if ($LASTEXITCODE -ne 0) { throw 'Capture conversion failed.' }
Write-Output $dir
