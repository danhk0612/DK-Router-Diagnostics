param(
    [Parameter(Mandatory)]
    [ValidateSet('Before','After')]
    [string]$Stage,
    [string]$Baseline
)
$ErrorActionPreference = 'Stop'
if (!$Baseline) { $Baseline = Join-Path $PSScriptRoot 'results\private\baseline.json' }
$rows = & (Join-Path $PSScriptRoot 'inventory.ps1') | ConvertFrom-Json
$state = foreach ($row in ($rows | Sort-Object guid)) {
    [ordered]@{
        guid = $row.guid
        name = $row.name
        state = $row.state
        dhcp = $row.dhcp
        addresses = @($row.addresses | Sort-Object)
        dns = @($row.dns)
        metric = $row.metric
        routes = @($row.routes | Sort-Object DestinationPrefix,NextHop,RouteMetric)
    }
}
$current = ConvertTo-Json -InputObject @($state) -Depth 6
if ($Stage -eq 'Before') {
    if (Test-Path -LiteralPath $Baseline) { throw 'Baseline already exists. Select a new -Baseline path for a new session.' }
    $dir = Split-Path -Parent ([IO.Path]::GetFullPath($Baseline))
    [IO.Directory]::CreateDirectory($dir) | Out-Null
    [IO.File]::WriteAllText($Baseline, $current)
    Write-Output "Saved private baseline: $Baseline"
} else {
    $original = [IO.File]::ReadAllText($Baseline)
    if ($original -ne $current) {
        Write-Output 'IPv4 configuration differs. Inspect locally before resuming.'
        Compare-Object ($original -split '\r?\n') ($current -split '\r?\n')
        exit 2
    }
    Write-Output 'IPv4 configuration matches baseline.'
}

