$ErrorActionPreference = 'Stop'
$private = Join-Path $PSScriptRoot 'results\private'
$journal = Join-Path $private 'pending-test-metric.json'
if (!(Test-Path -LiteralPath $journal)) { Write-Output 'No pending metric change.'; return }
$record = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
$nic = @(Get-NetAdapter -Physical | Where-Object { [guid]$_.InterfaceGuid -eq [guid]$record.guid })
if ($nic.Count -ne 1) { throw 'Wait for the original test USB adapter to return to Windows.' }
$idx = $nic[0].ifIndex
$route = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
if (!$route -or $route.InterfaceIndex -eq $idx) { throw 'Operating route is not independent.' }
if ($nic[0].Status -eq 'Up' -and (Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
    throw 'Disconnect the test LAN cable or move it to the isolated WAN before restoring its metric.'
}
if ($record.automatic -eq 'Enabled') {
    Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -AutomaticMetric Enabled -PolicyStore ActiveStore
} elseif ($record.automatic -eq 'Disabled') {
    Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -InterfaceMetric $record.metric -PolicyStore ActiveStore
} else { throw 'Invalid metric journal.' }
$after = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4
$currentRoute = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix
if ($after.AutomaticMetric -ne $record.automatic -or
    ($record.automatic -eq 'Disabled' -and $after.InterfaceMetric -ne $record.metric) -or
    $currentRoute.InterfaceIndex -ne $route.InterfaceIndex) { throw 'Verify the metric and operating route.' }
Move-Item -LiteralPath $journal -Destination (Join-Path $private ('restored-test-metric-' + [guid]::NewGuid().ToString('N') + '.json'))
Write-Output 'Original test metric policy and operating route verified.'
