$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$adapters = Get-NetAdapter
$ips = Get-NetIPAddress -AddressFamily IPv4
$interfaces = Get-NetIPInterface -AddressFamily IPv4
$routes = Get-NetRoute -AddressFamily IPv4
$neighbors = Get-NetNeighbor -AddressFamily IPv4
$configs = Get-CimInstance Win32_NetworkAdapterConfiguration
$wireless = @{}
$radio = $null
foreach ($line in (netsh wlan show interfaces 2>$null)) {
    if ($line -match '^\s*GUID\s*:\s*([a-f0-9-]{36})\s*$') {
        $radio = @{}
        $wireless[$Matches[1]] = $radio
    } elseif ($null -ne $radio -and $line -match '^\s*(SSID|Channel|채널|Signal|신호|Band|대역)\s*:\s*(.+?)\s*$') {
        $label, $value = $Matches[1], $Matches[2]
        switch -Regex ($label) {
            '^SSID$' { $radio.ssid = $value }
            '^(Channel|채널)$' { if ($value -match '^\d+$') { $radio.channel = [int]$value } }
            '^(Signal|신호)$' { if ($value -match '^(\d{1,3})%$') { $radio.signal_percent = [int]$Matches[1] } }
            '^(Band|대역)$' { $radio.band = $value }
        }
    }
}
$rows = foreach ($a in $adapters) {
    $idx = $a.ifIndex
    $conf = $configs | Where-Object InterfaceIndex -eq $idx | Select-Object -First 1
    $iface = $interfaces | Where-Object InterfaceIndex -eq $idx | Select-Object -First 1
    $kind = if (!$a.HardwareInterface) { 'virtual' } elseif ($a.NdisPhysicalMedium -in 1,9) { 'wifi' } elseif ($a.MediaType -eq '802.3') { 'ethernet' } else { 'other' }
    [ordered]@{
        index = $idx
        guid = [string]$a.InterfaceGuid
        name = $a.Name
        description = $a.InterfaceDescription
        kind = $kind
        state = [string]$a.Status
        speed = [string]$a.LinkSpeed
        radio = $wireless[([string]$a.InterfaceGuid).Trim('{}')]
        addresses = @($ips | Where-Object InterfaceIndex -eq $idx | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        routes = @($routes | Where-Object InterfaceIndex -eq $idx | Select-Object DestinationPrefix,NextHop,RouteMetric)
        neighbors = @($neighbors | Where-Object { $_.InterfaceIndex -eq $idx -and $_.State -in "Reachable","Stale","Delay","Probe" } | Select-Object IPAddress,State)
        metric = $iface.InterfaceMetric
        dhcp = [string]$iface.Dhcp
        lease = [bool]$conf.DHCPLeaseObtained
        dns = @($conf.DNSServerSearchOrder | Where-Object { $_ })
    }
}
ConvertTo-Json -InputObject @($rows) -Depth 5 -Compress


