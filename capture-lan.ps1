param(
    [Parameter(Mandatory)][string]$AdapterName,
    [Parameter(Mandatory)][ipaddress]$Target
)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'dist\RouterDiagnostics.exe'
$nic = Get-NetAdapter -Name $AdapterName
if (@($nic).Count -ne 1 -or !$nic.HardwareInterface -or $nic.Status -ne 'Up') {
    throw 'Select exactly one connected physical test adapter.'
}
$path = @(Find-NetRoute -RemoteIPAddress $Target.IPAddressToString)
$route = @($path | Where-Object DestinationPrefix)
$source = @($path | Where-Object IPAddress)
if ($route.Count -ne 1 -or $source.Count -ne 1 -or $route[0].InterfaceIndex -ne $nic.ifIndex -or $route[0].NextHop -ne '0.0.0.0') {
    throw 'Target must be directly connected through the chosen test adapter.'
}
$groups = pktmon comp list --json | Out-String | ConvertFrom-Json
$ids = @(foreach ($group in $groups) {
    foreach ($component in $group.Components) {
        $guid = $component.Properties | Where-Object Name -eq 'ifGuid'
        if ($component.Name -eq $nic.InterfaceDescription -and $guid -and
            [guid]$guid.Value -eq [guid]$nic.InterfaceGuid) { $component.Id }
    }
})
if ($ids.Count -ne 1) { throw 'Cannot identify a unique packet monitor component.' }
$tcpIds = @($groups | Where-Object { $_.Components.Id -contains $ids[0] } |
    ForEach-Object { $_.Components } | Where-Object Name -eq 'TCPIP' | Select-Object -ExpandProperty Id -Unique)
$components = @($ids) + @($tcpIds)
$dir = Join-Path $PSScriptRoot ('results\private\lan-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
$etl = Join-Path $dir 'lan.etl'
$pcap = Join-Path $dir 'lan.pcapng'
$started = $false
try {
    pktmon start --capture --comp $components --pkt-size 320 --file-size 1024 --file-name $etl
    if ($LASTEXITCODE -ne 0) { throw 'Could not start a dedicated pktmon session.' }
    $started = $true
    Start-Sleep -Seconds 1
    & $exe observe --mode lan --role "lan=$($nic.InterfaceGuid)" --isolated-http-ip $Target.IPAddressToString --output $dir
    if ($LASTEXITCODE -ne 0) { throw 'LAN observation failed.' }
    Start-Sleep -Seconds 2
} finally {
    if ($started) {
        pktmon stop
        if ($LASTEXITCODE -ne 0) { throw 'Check pktmon status. Capture stop failed.' }
    }
}
pktmon etl2pcap $etl --component-id $ids[0] --out $pcap
if ($LASTEXITCODE -ne 0) { throw 'pcapng conversion failed.' }
if ($tcpIds.Count -eq 1) {
    pktmon etl2pcap $etl --component-id $tcpIds[0] --out (Join-Path $dir 'lan-stack.pcapng')
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 stack capture conversion failed.' }
}
$report = Get-ChildItem -LiteralPath $dir -Filter '*.json'
$originalEncoding = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
    $evidence = & $exe verify-lan-capture $pcap $report.FullName --source $source[0].IPAddress --target $Target.IPAddressToString
    $code = $LASTEXITCODE
} finally {
    [Console]::OutputEncoding = $originalEncoding
}
if ($code -notin 0,2) { throw 'Could not read capture.' }
$evidence | Set-Content -LiteralPath (Join-Path $dir 'evidence.json') -Encoding utf8
Write-Output $evidence
exit $code

