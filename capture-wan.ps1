param([Parameter(Mandatory)][string]$AdapterName, [switch]$AlreadyConnected)
$ErrorActionPreference = 'Stop'
$nic = Get-NetAdapter -Name $AdapterName
$expected = if ($AlreadyConnected) { 'Up' } else { 'Disconnected' }
$internet = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
if (@($nic).Count -ne 1 -or !$nic.HardwareInterface -or $nic.MediaType -ne '802.3' -or
    $nic.Status -ne $expected -or !$internet -or $internet.InterfaceIndex -eq $nic.ifIndex) {
    throw 'Select the isolated test Ethernet adapter in the expected link state.'
}
$groups = pktmon comp list --json | Out-String | ConvertFrom-Json
$ids = @(foreach ($group in $groups) {
    foreach ($component in $group.Components) {
        $guid = $component.Properties | Where-Object Name -eq 'ifGuid'
        if ($component.Name -eq $nic.InterfaceDescription -and $guid -and
            [guid]$guid.Value -eq [guid]$nic.InterfaceGuid) { $component.Id }
    }
})
if ($ids.Count -ne 1) { throw 'Cannot identify test Ethernet capture component.' }
$dir = Join-Path $PSScriptRoot ('results\private\wan-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
$etl = Join-Path $dir 'wan.etl'
$started = $false
try {
    pktmon start --capture --comp $ids[0] --pkt-size 640 --file-size 1024 --file-name $etl
    if ($LASTEXITCODE -ne 0) { throw 'Cannot start capture.' }
    $started = $true
    Write-Output 'Capture ready. Connect test cable to isolated WAN.'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 500
        $current = Get-NetAdapter -InterfaceIndex $nic.ifIndex
        if ($current.InterfaceGuid -ne $nic.InterfaceGuid) { throw 'Test adapter changed.' }
    } until ($current.Status -eq 'Up' -or $timer.Elapsed.TotalSeconds -ge 150)
    if ($current.Status -eq 'Up') { Start-Sleep -Seconds 30 }
} finally {
    if ($started) {
        pktmon stop
        if ($LASTEXITCODE -ne 0) { throw 'Check pktmon status. Capture stop failed.' }
    }
}
pktmon etl2pcap $etl --component-id $ids[0] --out (Join-Path $dir 'wan.pcapng')
if ($LASTEXITCODE -ne 0) { throw 'pcapng conversion failed.' }
Write-Output $dir
