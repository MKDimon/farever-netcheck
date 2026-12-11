<#
.SYNOPSIS
    Farever NetCheck - one-click network & configuration diagnostics for Farever (Shiro Games).
.DESCRIPTION
    Zero-dependency Windows PowerShell 5.1 + WPF dark-theme utility.
    Checks Steam/Farever installation, parses game.log and options.ini,
    tests DNS (system vs 1.1.1.1 / 8.8.8.8), direct TCP + TLS 1.3 handshakes
    to master.farever.net:60442 and the latest game shard, ping/loss/jitter,
    Path MTU (for TCP MSS clamping on tunnels), first route hops, and local
    firewall/proxy state. Includes safe one-click helpers (DisplayPing toggle,
    DNS cache flush, optional Winsock reset, clipboard & dark HTML report).
#>
param(
    [switch]$Cli,
    [switch]$Quick,
    [switch]$SaveHtml,
    [switch]$SelfTestXaml
)

$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.1.0'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ============================================================================
# DIAGNOSTIC ENGINE (pure PowerShell 5.1 / .NET, locale-independent)
# ============================================================================
$EngineCode = @'
function Find-FareverInstall {
    $candidates = New-Object System.Collections.Generic.List[string]
    $steamPaths = New-Object System.Collections.Generic.List[string]

    foreach ($regPath in @(
        'HKCU:\Software\Valve\Steam',
        'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam',
        'HKLM:\SOFTWARE\Valve\Steam'
    )) {
        try {
            $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
            if ($props) {
                foreach ($propName in @('SteamPath', 'InstallPath')) {
                    $val = $props.$propName
                    if ($val -and (Test-Path $val)) {
                        $norm = $val -replace '/', '\'
                        if (-not $steamPaths.Contains($norm)) { $steamPaths.Add($norm) }
                    }
                }
            }
        } catch {}
    }

    foreach ($sp in $steamPaths) {
        $pMain = [System.IO.Path]::Combine($sp, 'steamapps\common\Farever')
        if (-not $candidates.Contains($pMain)) { $candidates.Add($pMain) }
        $vdf = [System.IO.Path]::Combine($sp, 'steamapps\libraryfolders.vdf')
        if (Test-Path $vdf) {
            try {
                $content = Get-Content -Path $vdf -Raw -ErrorAction SilentlyContinue
                $matches = [regex]::Matches($content, '"path"\s+"([^"]+)"')
                foreach ($m in $matches) {
                    $lib = $m.Groups[1].Value -replace '\\\\', '\'
                    if ($lib) {
                        $p = [System.IO.Path]::Combine($lib, 'steamapps\common\Farever')
                        if ($p -and -not $candidates.Contains($p)) { $candidates.Add($p) }
                    }
                }
            } catch {}
        }
    }

    foreach ($drive in @('C', 'D', 'E', 'F', 'G')) {
        foreach ($sub in @(
            "${drive}:\SteamLibrary\steamapps\common\Farever",
            "${drive}:\Program Files (x86)\Steam\steamapps\common\Farever",
            "${drive}:\Games\Steam\steamapps\common\Farever"
        )) {
            if (-not $candidates.Contains($sub)) { $candidates.Add($sub) }
        }
    }

    $foundDir = $null
    foreach ($c in $candidates) {
        if (-not $c) { continue }
        try {
            $exeCandidate = [System.IO.Path]::Combine($c, 'Farever.exe')
            if (Test-Path -LiteralPath $exeCandidate -ErrorAction SilentlyContinue) {
                $foundDir = $c
                break
            }
        } catch {}
    }

    return [PSCustomObject]@{
        Found      = ($null -ne $foundDir)
        GameDir    = $foundDir
        ExePath    = if ($foundDir) { [System.IO.Path]::Combine($foundDir, 'Farever.exe') } else { $null }
        LogPath    = if ($foundDir) { [System.IO.Path]::Combine($foundDir, 'game.log') } else { $null }
        ConfigPath = if ($foundDir) { [System.IO.Path]::Combine($foundDir, 'options.ini') } else { $null }
        SteamFound = ($steamPaths.Count -gt 0)
    }
}

function Read-FareverConfig {
    param([string]$ConfigPath)
    $region = $null
    $displayPing = $null
    if ($ConfigPath -and (Test-Path $ConfigPath)) {
        try {
            $lines = Get-Content -Path $ConfigPath -ErrorAction SilentlyContinue
            foreach ($line in $lines) {
                if ($line -match '^\s*ServerRegion\s*=\s*"?([^"\s#]+)"?') {
                    $region = $Matches[1]
                }
                if ($line -match '^\s*DisplayPing\s*=\s*(true|false)') {
                    $displayPing = ($Matches[1].ToLower() -eq 'true')
                }
            }
        } catch {}
    }
    return [PSCustomObject]@{
        Exists      = ($ConfigPath -and (Test-Path $ConfigPath))
        Region      = $region
        DisplayPing = $displayPing
    }
}

function Parse-FareverLog {
    param([string]$LogPath)
    $res = [PSCustomObject]@{
        Exists          = $false
        LastModified    = $null
        RealmId         = $null
        MasterHost      = 'master.farever.net'
        MasterConnected = $false
        MenuServerHost  = $null
        MenuServerPort  = $null
        WorldServerHost = $null
        WorldServerPort = $null
        WorldConnected  = $false
        ServerName      = $null
        SslErrors       = New-Object System.Collections.Generic.List[string]
        NetworkErrors   = New-Object System.Collections.Generic.List[string]
    }
    if (-not $LogPath -or -not (Test-Path $LogPath)) { return $res }

    $res.Exists = $true
    try {
        $fi = Get-Item -Path $LogPath -ErrorAction SilentlyContinue
        $res.LastModified = $fi.LastWriteTime
        $lines = Get-Content -Path $LogPath -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            if ($line -match 'Connecting to\s+([A-Za-z0-9\.\-]+)') {
                $res.MasterHost = $Matches[1]
            }
            if ($line -match 'Connected to\s+master\.farever\.net') {
                $res.MasterConnected = $true
            }
            if ($line -match 'Change realmId to:\s*([A-Za-z0-9\.\-_]+)') {
                $res.RealmId = $Matches[1]
            }
            if ($line -match '\[MenuApp\]\s+Connect to:\s*W?([A-Za-z0-9\.\-]+):(\d+)S?') {
                $res.MenuServerHost = $Matches[1]
                $res.MenuServerPort = [int]$Matches[2]
            }
            if ($line -match '\[GameApp\]\s+Connect to:\s*W?([A-Za-z0-9\.\-]+):(\d+)S?') {
                $res.WorldServerHost = $Matches[1]
                $res.WorldServerPort = [int]$Matches[2]
            }
            if ($line -match '\[GameApp\]\s+Client connected') {
                $res.WorldConnected = $true
            }
            if ($line -match '\[GameLayer\]\s+serverName:\s*([A-Za-z0-9\.\-_]+)') {
                $res.ServerName = $Matches[1]
            }
            if ($line -match 'sys\.ssl\.Socket|SSL|TLS|certificate|handshake') {
                if ($res.SslErrors.Count -lt 5) { $res.SslErrors.Add($line.Trim()) }
            }
            if ($line -match '(?i)(couldn''t connect|connection failed|timed out|timeout|disconnected|generic error|error.*connect|socket error)') {
                if ($line -notmatch 'connected = false') {
                    if ($res.NetworkErrors.Count -lt 5) { $res.NetworkErrors.Add($line.Trim()) }
                }
            }
        }
    } catch {}

    return $res
}

function Test-DnsHost {
    param(
        [string]$HostName,
        [switch]$CheckDualStack
    )
    $sysIp = $null; $sysMs = -1; $sysErr = $null
    $dualMs = -1; $dualWarn = $false
    $cfIp = $null; $cfMs = -1
    $ggIp = $null; $ggMs = -1

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $r = Resolve-DnsName -Name $HostName -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
        $sysMs = [int]$sw.ElapsedMilliseconds
        if ($r) { $sysIp = $r.IPAddress }
    } catch {
        $sysMs = [int]$sw.ElapsedMilliseconds
        $sysErr = $_.Exception.Message
    }

    # Check .NET dual-stack lookup once (catches broken IPv6 DNS stalling the game client!)
    if ($CheckDualStack -or -not $sysIp) {
        $sw.Restart()
        try {
            $addrs = [System.Net.Dns]::GetHostAddresses($HostName)
            $dualMs = [int]$sw.ElapsedMilliseconds
            if (-not $sysIp -and $addrs) {
                $v4 = $addrs | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
                if ($v4) { $sysIp = $v4.IPAddressToString }
            }
            if ($dualMs -ge 1500 -and $sysMs -ge 0 -and $sysMs -lt 800) {
                $dualWarn = $true
            }
        } catch {
            $dualMs = [int]$sw.ElapsedMilliseconds
        }
    }

    $sw.Restart()
    try {
        $rCf = Resolve-DnsName -Name $HostName -Type A -Server '1.1.1.1' -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
        $cfMs = [int]$sw.ElapsedMilliseconds
        if ($rCf) { $cfIp = $rCf.IPAddress }
    } catch {}

    $sw.Restart()
    try {
        $rGg = Resolve-DnsName -Name $HostName -Type A -Server '8.8.8.8' -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
        $ggMs = [int]$sw.ElapsedMilliseconds
        if ($rGg) { $ggIp = $rGg.IPAddress }
    } catch {}

    $bestIp = $sysIp
    if (-not $bestIp) { $bestIp = $cfIp }
    if (-not $bestIp) { $bestIp = $ggIp }

    return [PSCustomObject]@{
        HostName    = $HostName
        SystemIp    = $sysIp
        SystemMs    = $sysMs
        SystemError = $sysErr
        DualStackMs = $dualMs
        DualStackSlow = $dualWarn
        CloudflareIp = $cfIp
        CloudflareMs = $cfMs
        GoogleIp    = $ggIp
        GoogleMs    = $ggMs
        BestIp      = $bestIp
    }
}

function Test-TcpTlsEndpoint {
    param(
        [string]$Label,
        [string]$HostName,
        [string]$IpAddress,
        [int]$Port,
        [int]$TimeoutMs = 4000
    )
    $result = [PSCustomObject]@{
        Label       = $Label
        HostName    = $HostName
        IpAddress   = $IpAddress
        Port        = $Port
        TcpOk       = $false
        TcpMs       = -1
        TlsOk       = $false
        TlsMs       = -1
        TlsProtocol = $null
        CertSubject = $null
        ErrorStage  = $null
        ErrorText   = $null
    }

    if (-not $IpAddress) {
        $result.ErrorStage = 'DNS'
        $result.ErrorText = 'Не удалось определить IP-адрес сервера'
        return $result
    }

    $tcp = New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetwork)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $parsedIp = [System.Net.IPAddress]::Parse($IpAddress)
        $iar = $tcp.BeginConnect($parsedIp, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $result.ErrorStage = 'TCP_TIMEOUT'
            $result.ErrorText = "Таймаут TCP (${TimeoutMs} мс) — порт $Port недоступен или фильтруется"
            return $result
        }
        $tcp.EndConnect($iar)
        $result.TcpOk = $true
        $result.TcpMs = [int]$sw.ElapsedMilliseconds

        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { param($s,$c,$ch,$e) return $true })
        $ssl.ReadTimeout = $TimeoutMs
        $ssl.WriteTimeout = $TimeoutMs
        try {
            $swTls = [System.Diagnostics.Stopwatch]::StartNew()
            $ssl.AuthenticateAsClient($HostName)
            $result.TlsOk = $true
            $result.TlsMs = [int]$swTls.ElapsedMilliseconds
            $result.TlsProtocol = $ssl.SslProtocol.ToString()
            if ($ssl.RemoteCertificate) {
                $result.CertSubject = $ssl.RemoteCertificate.Subject
            }
        } catch {
            $result.ErrorStage = 'TLS'
            $msg = $_.Exception.Message
            if ($_.Exception.InnerException) { $msg = "$msg ($($_.Exception.InnerException.Message))" }
            $result.ErrorText = $msg
        } finally {
            $ssl.Dispose()
        }
    } catch {
        $sockEx = $_.Exception.InnerException
        if (-not $sockEx -and ($_.Exception -is [System.Net.Sockets.SocketException])) { $sockEx = $_.Exception }
        if ($sockEx -is [System.Net.Sockets.SocketException] -and $sockEx.ErrorCode -eq 10061) {
            $result.ErrorStage = 'PORT_CLOSED'
            $result.TcpMs = [int]$sw.ElapsedMilliseconds
            $result.ErrorText = "Сервер OVH ответил (TCP RST за $($result.TcpMs) мс), порт $Port уже закрыт — старый инстанс/данж выключен, сам маршрут до OVH работает"
        } else {
            $result.ErrorStage = 'TCP'
            $msg = $_.Exception.Message
            if ($_.Exception.InnerException) { $msg = "$msg ($($_.Exception.InnerException.Message))" }
            $result.ErrorText = $msg
        }
    } finally {
        $tcp.Dispose()
    }

    return $result
}

function Test-PingAndMtu {
    param([string]$IpAddress)
    $out = [PSCustomObject]@{
        IpAddress    = $IpAddress
        Sent         = 6
        Received     = 0
        LossPct      = 100
        MinMs        = -1
        AvgMs        = -1
        MaxMs        = -1
        JitterMs     = -1
        MaxPayloadDf = 0
        PathMtu      = 0
        TunnelMtu    = $false
        FirstHops    = New-Object System.Collections.Generic.List[object]
    }
    if (-not $IpAddress) { return $out }

    $ping = New-Object System.Net.NetworkInformation.Ping
    $rtts = New-Object System.Collections.Generic.List[int]
    $buf32 = New-Object byte[] 32
    try {
        for ($i = 0; $i -lt 6; $i++) {
            try {
                $rep = $ping.Send($IpAddress, 2000, $buf32)
                if ($rep.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $rtts.Add([int]$rep.RoundtripTime)
                }
            } catch {}
            Start-Sleep -Milliseconds 120
        }

        $out.Received = $rtts.Count
        $out.LossPct = [math]::Round((($out.Sent - $out.Received) / $out.Sent) * 100, 0)
        if ($rtts.Count -gt 0) {
            $sorted = $rtts | Sort-Object
            $out.MinMs = $sorted[0]
            $out.MaxMs = $sorted[$sorted.Count - 1]
            $sum = 0; foreach ($v in $rtts) { $sum += $v }
            $out.AvgMs = [int][math]::Round($sum / $rtts.Count)
            if ($rtts.Count -gt 1) {
                $diffSum = 0
                for ($j = 1; $j -lt $rtts.Count; $j++) {
                    $diffSum += [math]::Abs($rtts[$j] - $rtts[$j - 1])
                }
                $out.JitterMs = [int][math]::Round($diffSum / ($rtts.Count - 1))
            } else {
                $out.JitterMs = 0
            }
        }

        # Path MTU check via DontFragment (only if ICMP responds)
        if ($rtts.Count -gt 0) {
            foreach ($sz in @(1472, 1452, 1420, 1380, 1340, 1300, 1200)) {
                $buf = New-Object byte[] $sz
                $opt = New-Object System.Net.NetworkInformation.PingOptions(128, $true)
                try {
                    $rMtu = $ping.Send($IpAddress, 1500, $buf, $opt)
                    if ($rMtu.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                        $out.MaxPayloadDf = $sz
                        $out.PathMtu = $sz + 28
                        break
                    }
                } catch {}
            }
            if ($out.PathMtu -gt 0 -and $out.PathMtu -lt 1460) {
                $out.TunnelMtu = $true
            }
        }

        # First 4 hops quick trace (locale-independent)
        for ($ttl = 1; $ttl -le 4; $ttl++) {
            $optHop = New-Object System.Net.NetworkInformation.PingOptions($ttl, $false)
            $swH = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $rh = $ping.Send($IpAddress, 1000, $buf32, $optHop)
                $hMs = [int]$swH.ElapsedMilliseconds
                if ($rh.Status -eq [System.Net.NetworkInformation.IPStatus]::TtlExpired -or $rh.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $hopIp = $rh.Address.ToString()
                    $out.FirstHops.Add([PSCustomObject]@{ Hop = $ttl; Ip = $hopIp; Ms = $hMs })
                    if ($rh.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { break }
                } else {
                    $out.FirstHops.Add([PSCustomObject]@{ Hop = $ttl; Ip = '*'; Ms = -1 })
                }
            } catch {
                $out.FirstHops.Add([PSCustomObject]@{ Hop = $ttl; Ip = '*'; Ms = -1 })
            }
        }
    } finally {
        $ping.Dispose()
    }
    return $out
}

function Get-LocalEnvironment {
    param([string]$ExePath)
    $steamRunning = $null -ne (Get-Process -Name 'steam' -ErrorAction SilentlyContinue)
    $gameProcs = Get-Process -Name 'Farever' -ErrorAction SilentlyContinue
    $gameRunning = ($null -ne $gameProcs)
    $liveConns = New-Object System.Collections.Generic.List[string]
    if ($gameProcs) {
        $pids = @($gameProcs | ForEach-Object { $_.Id })
        try {
            $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess }
            foreach ($c in $conns) {
                $liveConns.Add("$($c.RemoteAddress):$($c.RemotePort)")
            }
        } catch {}
    }

    # Check Windows Firewall outbound block rules for Farever
    $fwBlocks = New-Object System.Collections.Generic.List[string]
    try {
        $rules = Get-NetFirewallRule -Enabled True -Action Block -Direction Outbound -ErrorAction SilentlyContinue
        foreach ($r in $rules) {
            if ($r.DisplayName -match 'farever') {
                $fwBlocks.Add($r.DisplayName)
            }
        }
        if ($ExePath -and $fwBlocks.Count -eq 0) {
            $appFilters = Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -and $_.Program -match 'Farever\.exe' }
            foreach ($af in $appFilters) {
                $r2 = Get-NetFirewallRule -AssociatedNetFirewallApplicationFilter $af -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }
                foreach ($rb in $r2) {
                    if (-not $fwBlocks.Contains($rb.DisplayName)) { $fwBlocks.Add($rb.DisplayName) }
                }
            }
        }
    } catch {}

    # Check WinINET proxy
    $proxyEnabled = $false
    $proxyServer = $null
    try {
        $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($inet -and $inet.ProxyEnable -eq 1) {
            $proxyEnabled = $true
            $proxyServer = $inet.ProxyServer
        }
    } catch {}

    # Active adapters & DNS
    $vpnAdapters = New-Object System.Collections.Generic.List[string]
    $defaultDns = New-Object System.Collections.Generic.List[string]
    $defaultAdapter = $null
    try {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
        if ($route) {
            $defaultAdapter = $route.InterfaceAlias
            $dnsInfo = Get-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($dnsInfo -and $dnsInfo.ServerAddresses) {
                foreach ($d in $dnsInfo.ServerAddresses) { $defaultDns.Add($d) }
            }
        }
        $upAdapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
        foreach ($a in $upAdapters) {
            if ($a.InterfaceDescription -match 'WireGuard|OpenVPN|TAP|TUN|Wintun|Amnezia|Proton|Nord|Mullvad|Cloudflare|WARP|Tailscale|ZeroTier|Radmin|Outline|Sing-box|Clash' -or $a.Name -match 'wg|vpn|tun|tap|warp') {
                $vpnAdapters.Add("$($a.Name) ($($a.InterfaceDescription))")
            }
        }
    } catch {}

    return [PSCustomObject]@{
        SteamRunning   = $steamRunning
        GameRunning    = $gameRunning
        LiveConns      = $liveConns
        FirewallBlocks = $fwBlocks
        ProxyEnabled   = $proxyEnabled
        ProxyServer    = $proxyServer
        DefaultAdapter = $defaultAdapter
        DefaultDns     = $defaultDns
        VpnAdapters    = $vpnAdapters
    }
}

function Read-ZapretState {
    param([string]$ZapretDir)
    $running = $null -ne (Get-Process -Name 'winws' -ErrorAction SilentlyContinue)
    $res = [PSCustomObject]@{
        Found          = $false
        ZapretDir      = $null
        Running        = $running
        HasServiceBat  = $false
        HasFarever     = $false
        GameFilterMode = 'unknown'
        IpsetMode      = 'unknown'
    }
    if (-not $ZapretDir -or -not (Test-Path -LiteralPath $ZapretDir -ErrorAction SilentlyContinue)) {
        return $res
    }

    $res.Found = $true
    $res.ZapretDir = $ZapretDir
    $res.HasServiceBat = Test-Path -LiteralPath ([System.IO.Path]::Combine($ZapretDir, 'service.bat')) -ErrorAction SilentlyContinue

    # Check farever.net in lists\list-general-user.txt or list-general.txt
    foreach ($lf in @('lists\list-general-user.txt', 'lists\list-general.txt')) {
        $fp = [System.IO.Path]::Combine($ZapretDir, $lf)
        if (Test-Path -LiteralPath $fp -ErrorAction SilentlyContinue) {
            try {
                $lines = Get-Content -LiteralPath $fp -ErrorAction SilentlyContinue
                foreach ($l in $lines) {
                    if ($l.Trim().ToLower() -eq 'farever.net') { $res.HasFarever = $true; break }
                }
            } catch {}
        }
        if ($res.HasFarever) { break }
    }

    # Check Flowseal utils\game_filter.enabled
    $gfPath = [System.IO.Path]::Combine($ZapretDir, 'utils\game_filter.enabled')
    if (Test-Path -LiteralPath $gfPath -ErrorAction SilentlyContinue) {
        try {
            $gfVal = ([System.IO.File]::ReadAllText($gfPath)).Trim().ToLower()
            if ($gfVal -eq 'udp') { $res.GameFilterMode = 'udp' }
            elseif ($gfVal -eq 'tcp') { $res.GameFilterMode = 'tcp' }
            elseif ($gfVal -eq 'all') { $res.GameFilterMode = 'all' }
            elseif ($gfVal -eq 'disabled' -or $gfVal -eq 'none') { $res.GameFilterMode = 'disabled' }
            else { $res.GameFilterMode = 'enabled' }
        } catch {
            $res.GameFilterMode = 'enabled'
        }
    } else {
        $res.GameFilterMode = 'disabled'
    }

    # Check lists\ipset-all.txt
    $ipPath = [System.IO.Path]::Combine($ZapretDir, 'lists\ipset-all.txt')
    if (Test-Path -LiteralPath $ipPath -ErrorAction SilentlyContinue) {
        try {
            $nonEmpty = @(Get-Content -LiteralPath $ipPath -ErrorAction SilentlyContinue | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
            if ($nonEmpty.Count -eq 0) {
                $res.IpsetMode = 'any'
            } elseif ($nonEmpty.Count -eq 1 -and $nonEmpty[0] -match '^203\.0\.113\.113') {
                $res.IpsetMode = 'none'
            } else {
                $res.IpsetMode = "loaded ($($nonEmpty.Count))"
            }
        } catch {
            $res.IpsetMode = 'unknown'
        }
    } else {
        $res.IpsetMode = 'missing'
    }

    return $res
}

function Find-ZapretInstall {
    $candidates = New-Object System.Collections.Generic.List[string]

    # 1. Running winws.exe process
    try {
        $proc = Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($proc -and $proc.Path) {
            $binDir = Split-Path -Parent $proc.Path
            $rootDir = Split-Path -Parent $binDir
            if ($rootDir -and -not $candidates.Contains($rootDir)) { $candidates.Add($rootDir) }
        }
    } catch {}

    # 2. Installed Windows service 'zapret'
    try {
        $svc = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\zapret' -ErrorAction SilentlyContinue
        if ($svc -and $svc.ImagePath) {
            if ($svc.ImagePath -match '"([^"]+winws\.exe)"' -or $svc.ImagePath -match '([^\s]+winws\.exe)') {
                $exeP = $Matches[1]
                $rootDir = Split-Path -Parent (Split-Path -Parent $exeP)
                if ($rootDir -and -not $candidates.Contains($rootDir)) { $candidates.Add($rootDir) }
            }
        }
    } catch {}

    # 3. Common user folders (shallow scan, fast)
    $roots = @(
        [Environment]::GetFolderPath('Desktop'),
        [System.IO.Path]::Combine($env:USERPROFILE, 'Downloads'),
        [Environment]::GetFolderPath('MyDocuments'),
        'C:\', 'D:\', 'E:\'
    )
    foreach ($r in $roots) {
        if (-not $r) { continue }
        try {
            if (Test-Path -LiteralPath $r -ErrorAction SilentlyContinue) {
                $dirs = Get-ChildItem -LiteralPath $r -Directory -Filter '*zapret*' -ErrorAction SilentlyContinue
                foreach ($d in $dirs) {
                    if (-not $candidates.Contains($d.FullName)) { $candidates.Add($d.FullName) }
                }
            }
        } catch {}
    }

    $foundDir = $null
    foreach ($c in $candidates) {
        if (-not $c) { continue }
        try {
            $hasSvc = Test-Path -LiteralPath ([System.IO.Path]::Combine($c, 'service.bat')) -ErrorAction SilentlyContinue
            $hasLists = Test-Path -LiteralPath ([System.IO.Path]::Combine($c, 'lists')) -ErrorAction SilentlyContinue
            if ($hasSvc -or $hasLists) {
                $foundDir = $c
                break
            }
        } catch {}
    }

    return (Read-ZapretState -ZapretDir $foundDir)
}

function Invoke-QuickFareverTest {
    param([scriptblock]$OnProgress)
    if ($OnProgress) { & $OnProgress 20 'Быстрый тест: чтение game.log и DNS (IPv4)...' }
    $inst = Find-FareverInstall
    $log  = Parse-FareverLog -LogPath $inst.LogPath
    $zap  = Find-ZapretInstall

    $masterHost = if ($log.MasterHost) { $log.MasterHost } else { 'master.farever.net' }
    $masterIp = $null
    try {
        $r = Resolve-DnsName -Name $masterHost -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
        if ($r) { $masterIp = $r.IPAddress }
    } catch {
        try {
            $r2 = Resolve-DnsName -Name $masterHost -Type A -Server '1.1.1.1' -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
            if ($r2) { $masterIp = $r2.IPAddress }
        } catch {}
    }

    $eps = New-Object System.Collections.Generic.List[object]
    if ($OnProgress) { & $OnProgress 55 "Быстрый тест TCP + TLS 1.3 (${masterHost}:60442)..." }
    $epMaster = Test-TcpTlsEndpoint -Label 'Мастер-сервер (авторизация)' -HostName $masterHost -IpAddress $masterIp -Port 60442 -TimeoutMs 3500
    $eps.Add($epMaster)

    $shardHost = $log.WorldServerHost
    $shardPort = $log.WorldServerPort
    if (-not $shardHost -and $log.MenuServerHost) {
        $shardHost = $log.MenuServerHost
        $shardPort = $log.MenuServerPort
    }
    $epShard = $null
    if ($shardHost -and $shardPort) {
        $shardIp = $null
        try {
            $rs = Resolve-DnsName -Name $shardHost -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' } | Select-Object -First 1
            if ($rs) { $shardIp = $rs.IPAddress }
        } catch {}
        if ($OnProgress) { & $OnProgress 82 "Быстрый тест шарда (${shardHost}:${shardPort})..." }
        $epShard = Test-TcpTlsEndpoint -Label 'Последний шард из game.log' -HostName $shardHost -IpAddress $shardIp -Port $shardPort -TimeoutMs 3500
        $eps.Add($epShard)
    }

    $shardOkOrClosed = (-not $epShard) -or ($epShard.TcpOk -and $epShard.TlsOk) -or ($epShard.ErrorStage -eq 'PORT_CLOSED')
    $okAll = $epMaster.TcpOk -and $epMaster.TlsOk -and $shardOkOrClosed
    if ($OnProgress) { & $OnProgress 100 'Быстрый тест завершён' }

    return [PSCustomObject]@{
        Timestamp = (Get-Date).ToString('HH:mm:ss')
        OkAll     = $okAll
        Endpoints = $eps
        Zapret    = $zap
    }
}

function Invoke-FareverDiagnostics {
    param([scriptblock]$OnProgress)

    $report = [ordered]@{
        Timestamp  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Install    = $null
        Config     = $null
        Log        = $null
        Zapret     = $null
        DnsMaster  = $null
        DnsShard   = $null
        Endpoints  = New-Object System.Collections.Generic.List[object]
        PingMaster = $null
        PingShard  = $null
        Env        = $null
        Verdict    = $null
    }

    if ($OnProgress) { & $OnProgress 10 'Поиск установки Farever, Zapret и чтение game.log...' }
    $report.Install = Find-FareverInstall
    $report.Config  = Read-FareverConfig -ConfigPath $report.Install.ConfigPath
    $report.Log     = Parse-FareverLog -LogPath $report.Install.LogPath
    $report.Zapret  = Find-ZapretInstall

    if ($OnProgress) { & $OnProgress 25 'Проверка локальной среды (Steam, Firewall, адаптеры)...' }
    $report.Env = Get-LocalEnvironment -ExePath $report.Install.ExePath

    $masterHost = if ($report.Log.MasterHost) { $report.Log.MasterHost } else { 'master.farever.net' }
    if ($OnProgress) { & $OnProgress 40 "Проверка DNS для $masterHost..." }
    $report.DnsMaster = Test-DnsHost -HostName $masterHost -CheckDualStack

    $shardHost = $report.Log.WorldServerHost
    $shardPort = $report.Log.WorldServerPort
    if (-not $shardHost -and $report.Log.MenuServerHost) {
        $shardHost = $report.Log.MenuServerHost
        $shardPort = $report.Log.MenuServerPort
    }
    if ($shardHost) {
        if ($OnProgress) { & $OnProgress 52 "Проверка DNS для шарда $shardHost..." }
        $report.DnsShard = Test-DnsHost -HostName $shardHost
    }

    if ($OnProgress) { & $OnProgress 65 'Проверка TCP + TLS 1.3 до master.farever.net:60442...' }
    $epMaster = Test-TcpTlsEndpoint -Label 'Мастер-сервер (авторизация)' -HostName $masterHost -IpAddress $report.DnsMaster.BestIp -Port 60442
    $report.Endpoints.Add($epMaster)

    if ($shardHost -and $shardPort) {
        if ($OnProgress) { & $OnProgress 75 "Проверка TCP + TLS 1.3 до шарда ${shardHost}:${shardPort}..." }
        $epShard = Test-TcpTlsEndpoint -Label 'Последний шард из game.log' -HostName $shardHost -IpAddress $report.DnsShard.BestIp -Port $shardPort
        $report.Endpoints.Add($epShard)
    }

    $pingTarget = $report.DnsMaster.BestIp
    if ($OnProgress) { & $OnProgress 86 "Замер пинга, потерь и Path MTU ($pingTarget)..." }
    $report.PingMaster = Test-PingAndMtu -IpAddress $pingTarget

    if ($report.DnsShard -and $report.DnsShard.BestIp -and $report.DnsShard.BestIp -ne $pingTarget) {
        if ($OnProgress) { & $OnProgress 94 "Замер пинга до игрового шарда ($($report.DnsShard.BestIp))..." }
        $report.PingShard = Test-PingAndMtu -IpAddress $report.DnsShard.BestIp
    }

    # Build clear human-readable verdict
    $level = 'OK'
    $title = 'Соединение до серверов Farever работает штатно'
    $details = New-Object System.Collections.Generic.List[string]
    $actions = New-Object System.Collections.Generic.List[string]

    $dnsFailed = (-not $report.DnsMaster.SystemIp)
    $dnsAltOk  = ($null -ne $report.DnsMaster.CloudflareIp -or $null -ne $report.DnsMaster.GoogleIp)
    $epShardObj = if ($report.Endpoints.Count -gt 1) { $report.Endpoints[1] } else { $null }

    if ($report.Env.FirewallBlocks.Count -gt 0) {
        $level = 'ERROR'
        $title = 'Брандмауэр Windows блокирует Farever.exe'
        $details.Add("Найдено активное запрещающее правило брандмауэра: $($report.Env.FirewallBlocks -join ', ').")
        $actions.Add('Удалите или отключите блокирующее правило в «Брандмауэре Защитника Windows».')
    }
    elseif ($dnsFailed -and $dnsAltOk) {
        $level = 'ERROR'
        $title = 'Системный DNS не резолвит master.farever.net (но 1.1.1.1 / 8.8.8.8 работают)'
        $details.Add('Ваш текущий DNS-сервер не вернул IP для master.farever.net, хотя публичные DNS отвечают.')
        $actions.Add('Нажмите «Сбросить DNS» ниже и пропишите DNS 1.1.1.1 / 8.8.8.8 в настройках сетевого адаптера (ncpa.cpl).')
    }
    elseif ($dnsFailed) {
        $level = 'ERROR'
        $title = 'Не удалось определить IP серверов Farever (проблема с DNS или интернетом)'
        $details.Add('Ни системный DNS, ни 1.1.1.1 / 8.8.8.8 не смогли разрезолвить master.farever.net.')
        $actions.Add('Проверьте подключение к интернету, антивирус/брандмауэр и попробуйте «Сброс Winsock».')
    }
    elseif (-not $epMaster.TcpOk) {
        $level = 'ERROR'
        $title = 'TCP-соединение до master.farever.net:60442 (OVH) не проходит'
        $details.Add("DNS определил IP $($report.DnsMaster.BestIp), но порт 60442 не ответил ($($epMaster.ErrorText)).")
        $details.Add('Серверы Farever хостятся на OVH и работают по чистому TCP+TLS на портах 60442 и 6000-6xxx (UDP не используется).')
        if ($report.Zapret -and $report.Zapret.Found) {
            $zHints = New-Object System.Collections.Generic.List[string]
            if (-not $report.Zapret.HasFarever) { $zHints.Add('нет farever.net в list-general-user.txt') }
            if ($report.Zapret.GameFilterMode -eq 'disabled' -or $report.Zapret.GameFilterMode -eq 'udp') { $zHints.Add("Game Filter = $($report.Zapret.GameFilterMode) (нужен TCP/all)") }
            if ($report.Zapret.IpsetMode -eq 'none') { $zHints.Add('IPSet = none (нужен any или loaded)') }
            if ($zHints.Count -gt 0) {
                $details.Add("В найденном Zapret замечены недонастройки: $($zHints -join '; ').")
            }
            $actions.Add('Нажмите «Настроить для Zapret» ниже (добавит farever.net и откроет service.bat для включения Game Filter TCP / смены стратегии), затем нажмите «Быстрый тест (2 сек)».')
        } else {
            $actions.Add('Если пользуетесь Zapret (Flowseal) — нажмите «Настроить для Zapret» ниже, включите Game Filter (TCP/all), IPSet = any и проверьте стратегии через «Быстрый тест (2 сек)».')
        }
        $actions.Add('Если провайдер режет OVH жёстко по IP — используйте альтернативный маршрут (ускоритель или прокси/туннель по процессу Farever.exe / *.farever.net).')
    }
    elseif (-not $epMaster.TlsOk) {
        $level = 'ERROR'
        $title = 'TCP до мастера проходит, но рвётся TLS-рукопожатие'
        $details.Add("Порт 60442 открылся за $($epMaster.TcpMs) мс, но TLS 1.3 завершился ошибкой: $($epMaster.ErrorText).")
        $actions.Add('Проверьте антивирус (отключите HTTPS/SSL-сканирование для Farever.exe) и точность системного времени Windows.')
        $actions.Add('Если пользуетесь Zapret — нажмите «Настроить для Zapret», включите Game Filter (TCP/all) и подберите стратегию кнопкой «Быстрый тест (2 сек)».')
    }
    elseif ($epShardObj -and (-not $epShardObj.TcpOk -or -not $epShardObj.TlsOk) -and ($epShardObj.ErrorStage -ne 'PORT_CLOSED')) {
        $level = 'ERROR'
        $title = 'Мастер-сервер доступен, но последний игровой шард не отвечает'
        $details.Add("master.farever.net:60442 прошёл (TLS $($epMaster.TlsProtocol)), а $($epShardObj.HostName):$($epShardObj.Port) ($($epShardObj.IpAddress)) упал на этапе $($epShardObj.ErrorStage): $($epShardObj.ErrorText).")
        $details.Add('Частая причина: прописаны единичные IP вместо домена/IPSet, а шард мира сидит на другой подсети OVH (либо конкретный шард сейчас выключен/перегружен).')
        $actions.Add('В Zapret нажмите «Настроить для Zapret» и проверьте, что включён Game Filter (TCP) и IPSet = any; для прокси/туннелей используйте *.farever.net или процесс Farever.exe.')
    }
    else {
        # Both Master and Shard (if known) passed TCP+TLS! Check warnings.
        $warnings = New-Object System.Collections.Generic.List[string]
        if ($report.DnsMaster.DualStackSlow) {
            $warnings.Add("Задержка системного DNS при IPv4/IPv6-запросе: $($report.DnsMaster.DualStackMs) мс (IPv4-ответ: $($report.DnsMaster.SystemMs) мс). Вероятно, подвисает IPv6 DNS на адаптере/роутере — это добавляет 3-7 сек к каждому подключению.")
        }
        $mainPing = if ($report.PingShard -and $report.PingShard.Received -gt 0) { $report.PingShard } else { $report.PingMaster }
        if ($mainPing.LossPct -gt 0 -and $mainPing.LossPct -lt 100) {
            $warnings.Add("Обнаружены потери пакетов: $($mainPing.LossPct)% (средний пинг $($mainPing.AvgMs) мс).")
        } elseif ($mainPing.AvgMs -ge 140) {
            $warnings.Add("Повышенный пинг до сервера OVH EU: $($mainPing.AvgMs) мс (джиттер $($mainPing.JitterMs) мс).")
        }
        if ($report.PingMaster.TunnelMtu) {
            $warnings.Add("Обнаружен туннельный Path MTU=$($report.PingMaster.PathMtu) байт (VPN/WireGuard). Поскольку Farever использует чистый TCP+TLS, убедитесь, что на роутере/туннеле включён TCP MSS Clamping (MSS <= 1360).")
        }
        if ($report.Log.SslErrors.Count -gt 0) {
            $warnings.Add("В game.log есть прошлые SSL-ошибки ($($report.Log.SslErrors.Count) шт.) — если проблема повторяется, проверьте целостность файлов в Steam.")
        }
        if (-not $report.Env.SteamRunning) {
            $warnings.Add('Клиент Steam сейчас не запущен — всегда запускайте Farever из библиотеки Steam (прямой запуск Farever.exe ломает авторизацию).')
        }

        if ($warnings.Count -gt 0) {
            $level = 'WARN'
            $title = 'Серверы Farever доступны, но есть сетевые нюансы'
            foreach ($w in $warnings) { $details.Add($w) }
        } else {
            $details.Add("TCP + TLS 1.3 до master.farever.net:60442 прошёл чисто (TCP $($epMaster.TcpMs) мс, TLS $($epMaster.TlsMs) мс), потерь пакетов нет.")
            if ($mainPing.AvgMs -gt 0) {
                $details.Add("Сетевой пинг до OVH EU: $($mainPing.AvgMs) мс (мин $($mainPing.MinMs), макс $($mainPing.MaxMs), джиттер $($mainPing.JitterMs) мс).")
            }
        }

        if ($report.Config.Exists -and $report.Config.DisplayPing -eq $false) {
            $actions.Add('Включите DisplayPing (кнопка ниже), чтобы видеть реальный пинг внутри игры и отличать лаги сети от перегрузки самого EU-шарда.')
        }
        if ($mainPing.AvgMs -ge 80 -and $mainPing.AvgMs -lt 140 -and $mainPing.LossPct -eq 0) {
            $actions.Add("Пинг ~$($mainPing.AvgMs) мс без потерь до Франции (OVH) для удалённых от Западной Европы регионов — близок к физическому пределу оптики.")
        }
    }

    $report.Verdict = [PSCustomObject]@{
        Level   = $level
        Title   = $title
        Details = $details
        Actions = $actions
    }

    if ($OnProgress) { & $OnProgress 100 'Диагностика завершена' }
    return $report
}

function Format-TextReport {
    param($Report)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("=== Farever NetCheck Report ($($Report.Timestamp)) ===")
    [void]$sb.AppendLine("Verdict: [$($Report.Verdict.Level)] $($Report.Verdict.Title)")
    foreach ($d in $Report.Verdict.Details) { [void]$sb.AppendLine("  - $d") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[Install & Config]")
    [void]$sb.AppendLine("  Farever found : $($Report.Install.Found)")
    [void]$sb.AppendLine("  Region        : $(if ($Report.Config.Region) { $Report.Config.Region } else { 'unknown' })")
    [void]$sb.AppendLine("  DisplayPing   : $(if ($null -ne $Report.Config.DisplayPing) { $Report.Config.DisplayPing } else { 'unknown' })")
    [void]$sb.AppendLine("  Steam running : $($Report.Env.SteamRunning) | Game running: $($Report.Env.GameRunning)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[game.log]")
    [void]$sb.AppendLine("  Realm         : $(if ($Report.Log.RealmId) { $Report.Log.RealmId } else { 'n/a' })")
    [void]$sb.AppendLine("  Master OK     : $($Report.Log.MasterConnected)")
    [void]$sb.AppendLine("  World Server  : $(if ($Report.Log.WorldServerHost) { "$($Report.Log.WorldServerHost):$($Report.Log.WorldServerPort) (connected=$($Report.Log.WorldConnected))" } else { 'n/a' })")
    [void]$sb.AppendLine("  SSL Errors    : $($Report.Log.SslErrors.Count) | Net Errors: $($Report.Log.NetworkErrors.Count)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[DNS]")
    [void]$sb.AppendLine("  master.farever.net -> Sys: $($Report.DnsMaster.SystemIp) ($($Report.DnsMaster.SystemMs)ms, dual-stack $($Report.DnsMaster.DualStackMs)ms) | 1.1.1.1: $($Report.DnsMaster.CloudflareIp) ($($Report.DnsMaster.CloudflareMs)ms) | 8.8.8.8: $($Report.DnsMaster.GoogleIp) ($($Report.DnsMaster.GoogleMs)ms)")
    if ($Report.DnsShard) {
        [void]$sb.AppendLine("  $($Report.DnsShard.HostName) -> Sys: $($Report.DnsShard.SystemIp) ($($Report.DnsShard.SystemMs)ms) | 1.1.1.1: $($Report.DnsShard.CloudflareIp)")
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[TCP + TLS 1.3]")
    foreach ($ep in $Report.Endpoints) {
        $status = if ($ep.TcpOk -and $ep.TlsOk) { "OK (TCP=$($ep.TcpMs)ms, TLS=$($ep.TlsMs)ms, $($ep.TlsProtocol))" } else { "FAIL [$($ep.ErrorStage)] $($ep.ErrorText)" }
        [void]$sb.AppendLine("  $($ep.HostName):$($ep.Port) [$($ep.IpAddress)] -> $status")
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[Ping, Path MTU & First Hops]")
    $pm = $Report.PingMaster
    [void]$sb.AppendLine("  Master ($($pm.IpAddress)): avg=$($pm.AvgMs)ms min=$($pm.MinMs)ms max=$($pm.MaxMs)ms jitter=$($pm.JitterMs)ms loss=$($pm.LossPct)% | PathMTU=$($pm.PathMtu)")
    if ($Report.PingShard) {
        $ps = $Report.PingShard
        [void]$sb.AppendLine("  Shard  ($($ps.IpAddress)): avg=$($ps.AvgMs)ms min=$($ps.MinMs)ms max=$($ps.MaxMs)ms jitter=$($ps.JitterMs)ms loss=$($ps.LossPct)%")
    }
    if ($pm.FirstHops.Count -gt 0) {
        $hopStr = ($pm.FirstHops | ForEach-Object { "#$($_.Hop)=$($_.Ip)($($_.Ms)ms)" }) -join ' -> '
        [void]$sb.AppendLine("  Hops 1-4: $hopStr")
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[Local Environment]")
    [void]$sb.AppendLine("  Adapter DNS   : $($Report.Env.DefaultDns -join ', ')")
    [void]$sb.AppendLine("  Proxy Enabled : $($Report.Env.ProxyEnabled)")
    [void]$sb.AppendLine("  FW Blocks     : $(if ($Report.Env.FirewallBlocks.Count -gt 0) { $Report.Env.FirewallBlocks -join ', ' } else { 'none' })")
    [void]$sb.AppendLine("  VPN Adapters  : $(if ($Report.Env.VpnAdapters.Count -gt 0) { $Report.Env.VpnAdapters -join '; ' } else { 'none' })")
    if ($Report.Zapret) {
        [void]$sb.AppendLine("  Zapret        : found=$($Report.Zapret.Found) | winws=$($Report.Zapret.Running) | farever.net=$($Report.Zapret.HasFarever) | GameFilter=$($Report.Zapret.GameFilterMode) | IPSet=$($Report.Zapret.IpsetMode)")
    }
    return $sb.ToString()
}

function Export-HtmlReport {
    param($Report, [string]$OutPath)
    function Esc([string]$s) {
        if ($null -eq $s) { return '' }
        return [System.Security.SecurityElement]::Escape($s)
    }
    $badgeColor = switch ($Report.Verdict.Level) {
        'OK'    { '#22C55E' }
        'WARN'  { '#F59E0B' }
        default { '#EF4444' }
    }
    $badgeBg = switch ($Report.Verdict.Level) {
        'OK'    { 'rgba(34,197,94,0.14)' }
        'WARN'  { 'rgba(245,158,11,0.14)' }
        default { 'rgba(239,68,68,0.14)' }
    }

    $detailsHtml = ($Report.Verdict.Details | ForEach-Object { "<li>$(Esc $_)</li>" }) -join "`n"
    $actionsHtml = ($Report.Verdict.Actions | ForEach-Object { "<li>$(Esc $_)</li>" }) -join "`n"
    $epRows = ($Report.Endpoints | ForEach-Object {
        $st = if ($_.TcpOk -and $_.TlsOk) {
            "<span class='pill ok'>OK</span> TCP $($_.TcpMs) ms &middot; TLS $($_.TlsMs) ms ($(Esc $_.TlsProtocol))"
        } else {
            "<span class='pill err'>FAIL ($(Esc $_.ErrorStage))</span> $(Esc $_.ErrorText)"
        }
        "<tr><td>$(Esc $_.Label)</td><td><code>$(Esc $_.HostName):$($_.Port)</code><br><small>$(Esc $_.IpAddress)</small></td><td>$st</td></tr>"
    }) -join "`n"

    $hopsHtml = ($Report.PingMaster.FirstHops | ForEach-Object {
        "<span class='hop'>#$($_.Hop) <code>$(Esc $_.Ip)</code> ($(if ($_.Ms -ge 0) { "$($_.Ms) ms" } else { 'timeout' }))</span>"
    }) -join ' &rarr; '

    $html = @"
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>Farever NetCheck — Отчёт диагностики</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; padding:28px; background:var(--bg); color:var(--text); font-family:"Segoe UI",system-ui,sans-serif; line-height:1.5; }
  .wrap { max-width:960px; margin:0 auto; }
  h1 { margin:0 0 4px; font-size:24px; }
  .sub { color:var(--muted); font-size:13px; margin-bottom:20px; }
  .banner { background:$badgeBg; border:1px solid $badgeColor; border-radius:12px; padding:18px 20px; margin-bottom:20px; }
  .banner h2 { margin:0 0 8px; color:$badgeColor; font-size:18px; }
  .banner ul { margin:6px 0 0 18px; padding:0; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:14px; }
  @media (max-width:720px){ .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card h3 { margin:0 0 10px; font-size:15px; color:var(--accent); }
  .kv { display:flex; justify-content:space-between; gap:10px; padding:4px 0; border-bottom:1px solid rgba(255,255,255,0.05); font-size:13px; }
  .kv:last-child { border-bottom:none; }
  .k { color:var(--muted); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  code { background:rgba(110,118,129,0.2); padding:1px 6px; border-radius:5px; font-family:Consolas,monospace; font-size:12px; }
  .pill { display:inline-block; padding:1px 8px; border-radius:999px; font-size:11px; font-weight:700; margin-right:6px; }
  .pill.ok { background:rgba(34,197,94,0.2); color:#4ade80; }
  .pill.err { background:rgba(239,68,68,0.2); color:#f87171; }
  .hop { display:inline-block; margin:2px 0; font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Farever NetCheck — Отчёт сетевой диагностики</h1>
  <div class="sub">Сформировано: $(Esc $Report.Timestamp)</div>

  <div class="banner">
    <h2>[$(Esc $Report.Verdict.Level)] $(Esc $Report.Verdict.Title)</h2>
    <ul>$detailsHtml</ul>
    $(if ($actionsHtml) { "<div style='margin-top:10px;font-weight:600;'>Рекомендуемые шаги:</div><ul>$actionsHtml</ul>" } else { '' })
  </div>

  <div class="card" style="margin-bottom:14px;">
    <h3>TCP + TLS 1.3 до серверов Farever</h3>
    <table>
      <thead><tr><th>Узел</th><th>Адрес</th><th>Результат</th></tr></thead>
      <tbody>$epRows</tbody>
    </table>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Игра и game.log</h3>
      <div class="kv"><span class="k">Установка найдена</span><span>$($Report.Install.Found)</span></div>
      <div class="kv"><span class="k">Регион (options.ini)</span><span><code>$(Esc $Report.Config.Region)</code></span></div>
      <div class="kv"><span class="k">DisplayPing</span><span>$($Report.Config.DisplayPing)</span></div>
      <div class="kv"><span class="k">Последний realmId</span><span><code>$(Esc $Report.Log.RealmId)</code></span></div>
      <div class="kv"><span class="k">Последний мир</span><span><code>$(Esc $Report.Log.WorldServerHost):$($Report.Log.WorldServerPort)</code></span></div>
      <div class="kv"><span class="k">Ошибки в логе</span><span>SSL: $($Report.Log.SslErrors.Count) &middot; Net: $($Report.Log.NetworkErrors.Count)</span></div>
    </div>

    <div class="card">
      <h3>DNS и Пинг / MTU</h3>
      <div class="kv"><span class="k">Системный DNS</span><span><code>$(Esc $Report.DnsMaster.SystemIp)</code> ($($Report.DnsMaster.SystemMs) ms / dual $($Report.DnsMaster.DualStackMs) ms)</span></div>
      <div class="kv"><span class="k">1.1.1.1 / 8.8.8.8</span><span><code>$(Esc $Report.DnsMaster.CloudflareIp)</code> ($($Report.DnsMaster.CloudflareMs) ms) / <code>$(Esc $Report.DnsMaster.GoogleIp)</code> ($($Report.DnsMaster.GoogleMs) ms)</span></div>
      <div class="kv"><span class="k">Пинг (Master)</span><span>avg $($Report.PingMaster.AvgMs) ms &middot; jitter $($Report.PingMaster.JitterMs) ms &middot; loss $($Report.PingMaster.LossPct)%</span></div>
      $(if ($Report.PingShard) { "<div class='kv'><span class='k'>Пинг (Шард)</span><span>avg $($Report.PingShard.AvgMs) ms &middot; jitter $($Report.PingShard.JitterMs) ms &middot; loss $($Report.PingShard.LossPct)%</span></div>" } else { '' })
      <div class="kv"><span class="k">Path MTU</span><span>$($Report.PingMaster.PathMtu) байт $(if ($Report.PingMaster.TunnelMtu) { '(туннель — проверьте MSS Clamping)' } else { '' })</span></div>
    </div>
  </div>

  <div class="card" style="margin-bottom:14px;">
    <h3>Первые хопы маршрута и локальная среда</h3>
    <div style="margin-bottom:10px;">$hopsHtml</div>
    <div class="kv"><span class="k">DNS адаптера</span><span><code>$(Esc ($Report.Env.DefaultDns -join ', '))</code></span></div>
    <div class="kv"><span class="k">Steam / Farever запущены</span><span>Steam: $($Report.Env.SteamRunning) &middot; Farever: $($Report.Env.GameRunning)</span></div>
    <div class="kv"><span class="k">Блокировки Firewall</span><span>$(if ($Report.Env.FirewallBlocks.Count -gt 0) { Esc ($Report.Env.FirewallBlocks -join ', ') } else { 'Не найдено' })</span></div>
    <div class="kv"><span class="k">VPN / туннельные адаптеры</span><span>$(if ($Report.Env.VpnAdapters.Count -gt 0) { Esc ($Report.Env.VpnAdapters -join '; ') } else { 'Не найдено' })</span></div>
  </div>
</div>
</body>
</html>
"@
    [System.IO.File]::WriteAllText($OutPath, $html, (New-Object System.Text.UTF8Encoding($true)))
    return $OutPath
}
'@

# Load engine into current scope
Invoke-Expression $EngineCode

# ============================================================================
# CLI MODE (also used for automated verification)
# ============================================================================
if ($Quick) {
    $swQ = [System.Diagnostics.Stopwatch]::StartNew()
    $q = Invoke-QuickFareverTest -OnProgress { param($pct, $msg) Write-Host ("[{0,3}%] {1}" -f $pct, $msg) }
    Write-Host "QUICK_OK=$($q.OkAll) ELAPSED=$($swQ.ElapsedMilliseconds)ms"
    foreach ($ep in $q.Endpoints) {
        Write-Host "  $($ep.HostName):$($ep.Port) [$($ep.IpAddress)] TCP=$($ep.TcpOk)($($ep.TcpMs)ms) TLS=$($ep.TlsOk)($($ep.TlsMs)ms, $($ep.TlsProtocol))"
    }
    exit 0
}

if ($Cli) {
    $rep = Invoke-FareverDiagnostics -OnProgress {
        param($pct, $msg)
        Write-Host ("[{0,3}%] {1}" -f $pct, $msg)
    }
    Write-Host ""
    Write-Host (Format-TextReport -Report $rep)
    if ($SaveHtml) {
        $htmlPath = Join-Path $ScriptDir 'FareverNetCheck_Report.html'
        Export-HtmlReport -Report $rep -OutPath $htmlPath | Out-Null
        Write-Host "HTML report saved to: $htmlPath"
    }
    exit 0
}

# ============================================================================
# WPF DARK-THEME GUI
# ============================================================================
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

[xml]$Xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Farever NetCheck v$ScriptVersion"
        Width="940" Height="760" MinWidth="800" MinHeight="640"
        WindowStartupLocation="CenterScreen"
        Background="#0D1117" Foreground="#E6EDF3"
        FontFamily="Segoe UI">
    <Window.Resources>
        <Style x:Key="ActionBtn" TargetType="Button">
            <Setter Property="Background" Value="#21262D"/>
            <Setter Property="Foreground" Value="#E6EDF3"/>
            <Setter Property="BorderBrush" Value="#363D47"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="12,7"/>
            <Setter Property="Margin" Value="0,0,8,0"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#30363D"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#58A6FF"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="PrimaryBtn" TargetType="Button" BasedOn="{StaticResource ActionBtn}">
            <Setter Property="Background" Value="#1F6FEB"/>
            <Setter Property="BorderBrush" Value="#388BFD"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#388BFD"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="SuccessBtn" TargetType="Button" BasedOn="{StaticResource ActionBtn}">
            <Setter Property="Background" Value="#238636"/>
            <Setter Property="BorderBrush" Value="#2EA043"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#2EA043"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="ZapretBtn" TargetType="Button" BasedOn="{StaticResource ActionBtn}">
            <Setter Property="Background" Value="#6E40C9"/>
            <Setter Property="BorderBrush" Value="#8957E5"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#8957E5"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="CardBorder" TargetType="Border">
            <Setter Property="Background" Value="#161B22"/>
            <Setter Property="BorderBrush" Value="#30363D"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="10"/>
            <Setter Property="Padding" Value="14"/>
            <Setter Property="Margin" Value="0,0,0,12"/>
        </Style>
    </Window.Resources>

    <Grid Margin="18">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Header -->
        <Grid Grid.Row="0" Margin="0,0,0,12">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0">
                <TextBlock Text="Farever NetCheck" FontSize="22" FontWeight="Bold" Foreground="#F0F6FC"/>
                <TextBlock Text="Проверка DNS, TCP+TLS 1.3 до серверов OVH, пинга, MTU и game.log в один клик"
                           FontSize="12.5" Foreground="#8B949E" Margin="0,2,0,0"/>
            </StackPanel>
            <Border x:Name="StatusBadge" Grid.Column="1" VerticalAlignment="Center"
                    Background="#1F2937" BorderBrush="#388BFD" BorderThickness="1"
                    CornerRadius="14" Padding="12,5">
                <TextBlock x:Name="StatusBadgeText" Text="Запуск проверки..." FontSize="12" FontWeight="SemiBold" Foreground="#79C0FF"/>
            </Border>
        </Grid>

        <!-- Progress Bar -->
        <Grid Grid.Row="1" Margin="0,0,0,12">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>
            <ProgressBar x:Name="DiagProgress" Grid.Row="0" Height="6" Minimum="0" Maximum="100" Value="0"
                         Background="#21262D" Foreground="#388BFD" BorderThickness="0"/>
            <TextBlock x:Name="ProgressText" Grid.Row="1" Text="Инициализация..." FontSize="11.5"
                       Foreground="#8B949E" Margin="0,4,0,0"/>
        </Grid>

        <!-- Verdict Banner -->
        <Border x:Name="VerdictBorder" Grid.Row="2" Background="#161B22" BorderBrush="#30363D"
                BorderThickness="1.5" CornerRadius="10" Padding="15" Margin="0,0,0,12">
            <StackPanel>
                <TextBlock x:Name="VerdictTitle" Text="Выполняется проверка подключения..."
                           FontSize="16" FontWeight="Bold" Foreground="#E6EDF3" TextWrapping="Wrap"/>
                <TextBlock x:Name="VerdictBody" Text="Секунду — проверяем DNS, TCP+TLS рукопожатие, пинг и Path MTU."
                           FontSize="13" Foreground="#C9D1D9" Margin="0,6,0,0" TextWrapping="Wrap"/>
                <TextBlock x:Name="VerdictActions" Text="" FontSize="12.5" Foreground="#79C0FF"
                           Margin="0,8,0,0" TextWrapping="Wrap" Visibility="Collapsed"/>
            </StackPanel>
        </Border>

        <!-- Diagnostic Cards -->
        <ScrollViewer Grid.Row="3" VerticalScrollBarVisibility="Auto" Padding="0,0,4,0">
            <StackPanel>
                <!-- Card 1: TCP + TLS -->
                <Border Style="{StaticResource CardBorder}">
                    <StackPanel>
                        <TextBlock Text="1. TCP + TLS 1.3 до серверов Farever (OVH)" FontSize="14" FontWeight="Bold" Foreground="#58A6FF" Margin="0,0,0,8"/>
                        <TextBox x:Name="TxtEndpoints" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                 Foreground="#E6EDF3" FontFamily="Consolas" FontSize="12.5" TextWrapping="Wrap" Text="Ожидание..."/>
                    </StackPanel>
                </Border>

                <!-- Two-column row: DNS + Ping/MTU -->
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="12"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>

                    <Border Grid.Column="0" Style="{StaticResource CardBorder}">
                        <StackPanel>
                            <TextBlock Text="2. DNS-резолв" FontSize="14" FontWeight="Bold" Foreground="#58A6FF" Margin="0,0,0,8"/>
                            <TextBox x:Name="TxtDns" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                     Foreground="#E6EDF3" FontFamily="Consolas" FontSize="12" TextWrapping="Wrap" Text="Ожидание..."/>
                        </StackPanel>
                    </Border>

                    <Border Grid.Column="2" Style="{StaticResource CardBorder}">
                        <StackPanel>
                            <TextBlock Text="3. Пинг, потери, MTU и хопы" FontSize="14" FontWeight="Bold" Foreground="#58A6FF" Margin="0,0,0,8"/>
                            <TextBox x:Name="TxtPing" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                     Foreground="#E6EDF3" FontFamily="Consolas" FontSize="12" TextWrapping="Wrap" Text="Ожидание..."/>
                        </StackPanel>
                    </Border>
                </Grid>

                <!-- Two-column row: Game/Log + Local Env -->
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="12"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>

                    <Border Grid.Column="0" Style="{StaticResource CardBorder}">
                        <StackPanel>
                            <TextBlock Text="4. Установка игры и game.log" FontSize="14" FontWeight="Bold" Foreground="#58A6FF" Margin="0,0,0,8"/>
                            <TextBox x:Name="TxtGameLog" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                     Foreground="#E6EDF3" FontFamily="Consolas" FontSize="12" TextWrapping="Wrap" Text="Ожидание..."/>
                        </StackPanel>
                    </Border>

                    <Border Grid.Column="2" Style="{StaticResource CardBorder}">
                        <StackPanel>
                            <TextBlock Text="5. Локальная среда и Zapret" FontSize="14" FontWeight="Bold" Foreground="#58A6FF" Margin="0,0,0,8"/>
                            <TextBox x:Name="TxtEnv" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                     Foreground="#E6EDF3" FontFamily="Consolas" FontSize="12" TextWrapping="Wrap" Text="Ожидание..."/>
                        </StackPanel>
                    </Border>
                </Grid>
            </StackPanel>
        </ScrollViewer>

        <!-- Bottom Action Toolbar -->
        <Border Grid.Row="4" Background="#161B22" BorderBrush="#30363D" BorderThickness="1"
                CornerRadius="10" Padding="10" Margin="0,10,0,0">
            <WrapPanel VerticalAlignment="Center">
                <Button x:Name="BtnQuickTest" Style="{StaticResource SuccessBtn}" Content="Быстрый тест (2 сек)" Margin="0,2,8,2"/>
                <Button x:Name="BtnZapret" Style="{StaticResource ZapretBtn}" Content="Настроить для Zapret" Margin="0,2,8,2"/>
                <Button x:Name="BtnRerun" Style="{StaticResource PrimaryBtn}" Content="Полная проверка" Margin="0,2,8,2"/>
                <Button x:Name="BtnTogglePing" Style="{StaticResource ActionBtn}" Content="Включить DisplayPing" Margin="0,2,8,2"/>
                <Button x:Name="BtnFlushDns" Style="{StaticResource ActionBtn}" Content="Сбросить DNS" Margin="0,2,8,2"/>
                <Button x:Name="BtnResetNet" Style="{StaticResource ActionBtn}" Content="Сброс Winsock (Админ)" Margin="0,2,8,2"/>
                <Button x:Name="BtnCopy" Style="{StaticResource ActionBtn}" Content="Копировать отчёт" Margin="0,2,8,2"/>
                <Button x:Name="BtnHtml" Style="{StaticResource ActionBtn}" Content="HTML-отчёт" Margin="0,2,8,2"/>
                <Button x:Name="BtnOpenDir" Style="{StaticResource ActionBtn}" Content="Папка игры" Margin="0,2,0,2"/>
            </WrapPanel>
        </Border>
    </Grid>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $Xaml
$Window = [Windows.Markup.XamlReader]::Load($reader)

if ($SelfTestXaml) {
    Write-Host "XAML_LOAD_OK: $($Window.Title)"
    exit 0
}

# Bind controls
$StatusBadge     = $Window.FindName('StatusBadge')
$StatusBadgeText = $Window.FindName('StatusBadgeText')
$DiagProgress    = $Window.FindName('DiagProgress')
$ProgressText    = $Window.FindName('ProgressText')
$VerdictBorder   = $Window.FindName('VerdictBorder')
$VerdictTitle    = $Window.FindName('VerdictTitle')
$VerdictBody     = $Window.FindName('VerdictBody')
$VerdictActions  = $Window.FindName('VerdictActions')
$TxtEndpoints    = $Window.FindName('TxtEndpoints')
$TxtDns          = $Window.FindName('TxtDns')
$TxtPing         = $Window.FindName('TxtPing')
$TxtGameLog      = $Window.FindName('TxtGameLog')
$TxtEnv          = $Window.FindName('TxtEnv')
$BtnQuickTest    = $Window.FindName('BtnQuickTest')
$BtnZapret       = $Window.FindName('BtnZapret')
$BtnRerun        = $Window.FindName('BtnRerun')
$BtnTogglePing   = $Window.FindName('BtnTogglePing')
$BtnFlushDns     = $Window.FindName('BtnFlushDns')
$BtnResetNet     = $Window.FindName('BtnResetNet')
$BtnCopy         = $Window.FindName('BtnCopy')
$BtnHtml         = $Window.FindName('BtnHtml')
$BtnOpenDir      = $Window.FindName('BtnOpenDir')

$script:LastReport = $null
$script:BgState = [hashtable]::Synchronized(@{
    Running  = $false
    Mode     = 'full'
    Progress = 0
    Message  = ''
    Done     = $false
    Report   = $null
    QuickRes = $null
    Error    = $null
})
$script:PsInstance = $null
$script:AsyncHandle = $null

function Set-Brush([string]$hex) {
    return (New-Object System.Windows.Media.BrushConverter).ConvertFromString($hex)
}

function Update-UiFromReport($rep) {
    $script:LastReport = $rep

    # Verdict styling
    switch ($rep.Verdict.Level) {
        'OK' {
            $VerdictBorder.BorderBrush = Set-Brush '#22C55E'
            $VerdictBorder.Background  = Set-Brush '#11221A'
            $VerdictTitle.Foreground   = Set-Brush '#4ADE80'
            $StatusBadge.BorderBrush   = Set-Brush '#22C55E'
            $StatusBadgeText.Foreground = Set-Brush '#4ADE80'
            $StatusBadgeText.Text      = 'ВСЁ ОК'
        }
        'WARN' {
            $VerdictBorder.BorderBrush = Set-Brush '#F59E0B'
            $VerdictBorder.Background  = Set-Brush '#261D10'
            $VerdictTitle.Foreground   = Set-Brush '#FBBF24'
            $StatusBadge.BorderBrush   = Set-Brush '#F59E0B'
            $StatusBadgeText.Foreground = Set-Brush '#FBBF24'
            $StatusBadgeText.Text      = 'ЕСТЬ НЮАНСЫ'
        }
        default {
            $VerdictBorder.BorderBrush = Set-Brush '#EF4444'
            $VerdictBorder.Background  = Set-Brush '#291418'
            $VerdictTitle.Foreground   = Set-Brush '#F87171'
            $StatusBadge.BorderBrush   = Set-Brush '#EF4444'
            $StatusBadgeText.Foreground = Set-Brush '#F87171'
            $StatusBadgeText.Text      = 'ПРОБЛЕМА'
        }
    }

    $VerdictTitle.Text = $rep.Verdict.Title
    $VerdictBody.Text = ($rep.Verdict.Details | ForEach-Object { "• $_" }) -join "`n"
    if ($rep.Verdict.Actions.Count -gt 0) {
        $VerdictActions.Text = "Что делать:`n" + (($rep.Verdict.Actions | ForEach-Object { "→ $_" }) -join "`n")
        $VerdictActions.Visibility = 'Visible'
    } else {
        $VerdictActions.Visibility = 'Collapsed'
    }

    # Endpoints card
    $epLines = New-Object System.Collections.Generic.List[string]
    foreach ($ep in $rep.Endpoints) {
        if ($ep.TcpOk -and $ep.TlsOk) {
            $epLines.Add("[OK]   $($ep.Label)")
            $epLines.Add("       $($ep.HostName):$($ep.Port) -> $($ep.IpAddress)")
            $epLines.Add("       TCP: $($ep.TcpMs) ms | TLS: $($ep.TlsMs) ms ($($ep.TlsProtocol)) | $($ep.CertSubject)")
        } elseif ($ep.ErrorStage -eq 'PORT_CLOSED') {
            $epLines.Add("[INFO] $($ep.Label)")
            $epLines.Add("       $($ep.HostName):$($ep.Port) -> $($ep.IpAddress)")
            $epLines.Add("       $($ep.ErrorText)")
        } else {
            $epLines.Add("[FAIL] $($ep.Label)")
            $epLines.Add("       $($ep.HostName):$($ep.Port) -> $($ep.IpAddress)")
            $epLines.Add("       Этап: $($ep.ErrorStage) | $($ep.ErrorText)")
        }
        $epLines.Add("")
    }
    $TxtEndpoints.Text = ($epLines -join "`n").TrimEnd()

    # DNS card
    $dnsLines = New-Object System.Collections.Generic.List[string]
    $dm = $rep.DnsMaster
    $dnsLines.Add("master.farever.net:")
    $dnsLines.Add("  Системный (A) : $(if ($dm.SystemIp) { "$($dm.SystemIp) ($($dm.SystemMs) ms)" } else { "ОШИБКА" })")
    $dnsLines.Add("  Dual-stack    : $($dm.DualStackMs) ms$(if ($dm.DualStackSlow) { ' [МЕДЛЕННО!]' } else { '' })")
    $dnsLines.Add("  1.1.1.1       : $(if ($dm.CloudflareIp) { "$($dm.CloudflareIp) ($($dm.CloudflareMs) ms)" } else { 'нет ответа' })")
    $dnsLines.Add("  8.8.8.8       : $(if ($dm.GoogleIp) { "$($dm.GoogleIp) ($($dm.GoogleMs) ms)" } else { 'нет ответа' })")
    if ($rep.DnsShard) {
        $ds = $rep.DnsShard
        $dnsLines.Add("")
        $dnsLines.Add("$($ds.HostName):")
        $dnsLines.Add("  Системный (A) : $(if ($ds.SystemIp) { "$($ds.SystemIp) ($($ds.SystemMs) ms)" } else { 'ОШИБКА' })")
        $dnsLines.Add("  1.1.1.1       : $(if ($ds.CloudflareIp) { "$($ds.CloudflareIp) ($($ds.CloudflareMs) ms)" } else { 'нет ответа' })")
    }
    $TxtDns.Text = $dnsLines -join "`n"

    # Ping/MTU card
    $pLines = New-Object System.Collections.Generic.List[string]
    $pm = $rep.PingMaster
    $pLines.Add("Master ($($pm.IpAddress)):")
    if ($pm.Received -gt 0) {
        $pLines.Add("  Пинг: avg $($pm.AvgMs) ms (min $($pm.MinMs) / max $($pm.MaxMs))")
        $pLines.Add("  Джиттер: $($pm.JitterMs) ms | Потери: $($pm.LossPct)%")
    } else {
        $pLines.Add("  ICMP не отвечает (100% потерь)")
    }
    if ($rep.PingShard) {
        $ps = $rep.PingShard
        $pLines.Add("Шард ($($ps.IpAddress)):")
        if ($ps.Received -gt 0) {
            $pLines.Add("  Пинг: avg $($ps.AvgMs) ms | Джиттер: $($ps.JitterMs) ms | Потери: $($ps.LossPct)%")
        } else {
            $pLines.Add("  ICMP не отвечает")
        }
    }
    $mtuText = if ($pm.PathMtu -gt 0) { "$($pm.PathMtu) байт" + $(if ($pm.TunnelMtu) { ' (туннель)' } else { ' (норма)' }) } else { 'н/д' }
    $pLines.Add("Path MTU: $mtuText")
    if ($pm.FirstHops.Count -gt 0) {
        $pLines.Add("Первые хопы:")
        foreach ($h in $pm.FirstHops) {
            $tStr = if ($h.Ms -ge 0) { "$($h.Ms) ms" } else { 'timeout' }
            $pLines.Add("  #$($h.Hop)  $($h.Ip)  ($tStr)")
        }
    }
    $TxtPing.Text = $pLines -join "`n"

    # Game & Log card
    $gLines = New-Object System.Collections.Generic.List[string]
    if ($rep.Install.Found) {
        $gLines.Add("Папка   : $($rep.Install.GameDir)")
        $gLines.Add("Регион  : $(if ($rep.Config.Region) { $rep.Config.Region } else { 'не указан' })")
        $dpText = if ($null -eq $rep.Config.DisplayPing) { 'не найден' } elseif ($rep.Config.DisplayPing) { 'ВКЛ (true)' } else { 'ВЫКЛ (false)' }
        $gLines.Add("Пинг HUD: $dpText")
    } else {
        $gLines.Add("Папка Farever не найдена автоматически")
    }
    if ($rep.Log.Exists) {
        $gLines.Add("Лог от  : $($rep.Log.LastModified.ToString('dd.MM.yyyy HH:mm'))")
        $gLines.Add("Realm   : $(if ($rep.Log.RealmId) { $rep.Log.RealmId } else { 'н/д' }) | Master OK: $($rep.Log.MasterConnected)")
        if ($rep.Log.WorldServerHost) {
            $gLines.Add("Шард    : $($rep.Log.WorldServerHost):$($rep.Log.WorldServerPort) (OK=$($rep.Log.WorldConnected))")
        }
        $gLines.Add("Ошибки  : SSL=$($rep.Log.SslErrors.Count) | Net=$($rep.Log.NetworkErrors.Count)")
    } else {
        $gLines.Add("game.log пока отсутствует (запустите игру хотя бы раз)")
    }
    $TxtGameLog.Text = $gLines -join "`n"

    # Local Env card
    $eLines = New-Object System.Collections.Generic.List[string]
    $eLines.Add("Steam   : $(if ($rep.Env.SteamRunning) { 'Запущен' } else { 'Не запущен' })")
    $eLines.Add("Farever : $(if ($rep.Env.GameRunning) { 'Запущен' } else { 'Не запущен' })")
    if ($rep.Env.LiveConns.Count -gt 0) {
        $eLines.Add("Сокеты  : $($rep.Env.LiveConns -join ', ')")
    }
    $eLines.Add("Адаптер : $($rep.Env.DefaultAdapter)")
    $eLines.Add("DNS IPv4: $($rep.Env.DefaultDns -join ', ')")
    $eLines.Add("Прокси  : $(if ($rep.Env.ProxyEnabled) { "ВКЛ ($($rep.Env.ProxyServer))" } else { 'Выкл' })")
    $eLines.Add("Firewall: $(if ($rep.Env.FirewallBlocks.Count -gt 0) { "БЛОК: $($rep.Env.FirewallBlocks -join ', ')" } else { 'Блокировок нет' })")
    if ($rep.Env.VpnAdapters.Count -gt 0) {
        $eLines.Add("VPN/TUN : $($rep.Env.VpnAdapters -join '; ')")
    }
    if ($rep.Zapret) {
        if ($rep.Zapret.Found) {
            $eLines.Add("Zapret  : найден (winws=$(if ($rep.Zapret.Running) { 'ВКЛ' } else { 'выкл' }))")
            $eLines.Add("  list  : farever.net=$(if ($rep.Zapret.HasFarever) { 'есть' } else { 'НЕТ' }) | GF=$($rep.Zapret.GameFilterMode) | IPSet=$($rep.Zapret.IpsetMode)")
        } else {
            $eLines.Add("Zapret  : не найден (winws=$(if ($rep.Zapret.Running) { 'ВКЛ' } else { 'выкл' }))")
        }
    }
    $TxtEnv.Text = $eLines -join "`n"

    # Update button states
    $BtnTogglePing.IsEnabled = $rep.Config.Exists
    if ($rep.Config.Exists -and $rep.Config.DisplayPing -eq $true) {
        $BtnTogglePing.Content = 'Выключить DisplayPing'
    } else {
        $BtnTogglePing.Content = 'Включить DisplayPing'
    }
    $BtnOpenDir.IsEnabled = $rep.Install.Found
    $BtnCopy.IsEnabled    = $true
    $BtnHtml.IsEnabled    = $true
}

function Start-DiagnosticsAsync {
    param([string]$Mode = 'full')
    if ($script:BgState.Running) { return }
    $script:BgState.Running  = $true
    $script:BgState.Mode     = $Mode
    $script:BgState.Progress = 5
    $script:BgState.Message  = if ($Mode -eq 'quick') { 'Быстрый тест TCP + TLS 1.3...' } else { 'Запуск полной проверки...' }
    $script:BgState.Done     = $false
    $script:BgState.Report   = $null
    $script:BgState.QuickRes = $null
    $script:BgState.Error    = $null

    $BtnQuickTest.IsEnabled = $false
    $BtnRerun.IsEnabled     = $false
    if ($Mode -eq 'full') {
        $BtnCopy.IsEnabled = $false
        $BtnHtml.IsEnabled = $false
    }
    $DiagProgress.Value = 5
    $ProgressText.Text  = $script:BgState.Message
    $StatusBadge.BorderBrush    = Set-Brush '#388BFD'
    $StatusBadgeText.Foreground = Set-Brush '#79C0FF'
    $StatusBadgeText.Text       = if ($Mode -eq 'quick') { 'ТЕСТ...' } else { 'ПРОВЕРКА...' }

    $ps = [powershell]::Create()
    $null = $ps.AddScript($EngineCode)
    $null = $ps.AddScript({
        param($state)
        try {
            if ($state.Mode -eq 'quick') {
                $q = Invoke-QuickFareverTest -OnProgress {
                    param($pct, $msg)
                    $state.Progress = $pct
                    $state.Message  = $msg
                }
                $state.QuickRes = $q
            } else {
                $rep = Invoke-FareverDiagnostics -OnProgress {
                    param($pct, $msg)
                    $state.Progress = $pct
                    $state.Message  = $msg
                }
                $state.Report = $rep
            }
        } catch {
            $state.Error = $_.Exception.Message
        } finally {
            $state.Done = $true
        }
    }).AddArgument($script:BgState)

    $script:PsInstance  = $ps
    $script:AsyncHandle = $ps.BeginInvoke()
    $script:PollTimer.Start()
}

# DispatcherTimer to poll async diagnostic runspace cleanly on UI thread
$script:PollTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(120)
$script:PollTimer.Add_Tick({
    $DiagProgress.Value = $script:BgState.Progress
    $ProgressText.Text  = $script:BgState.Message

    if ($script:BgState.Done) {
        $script:PollTimer.Stop()
        try {
            if ($script:PsInstance) {
                $null = $script:PsInstance.EndInvoke($script:AsyncHandle)
                $script:PsInstance.Dispose()
                $script:PsInstance = $null
            }
        } catch {}

        $script:BgState.Running = $false
        $BtnQuickTest.IsEnabled = $true
        $BtnRerun.IsEnabled     = $true

        if ($script:BgState.Error) {
            $VerdictTitle.Text = 'Ошибка во время диагностики'
            $VerdictBody.Text  = $script:BgState.Error
            $StatusBadgeText.Text = 'ОШИБКА'
        } elseif ($script:BgState.Mode -eq 'quick' -and $script:BgState.QuickRes) {
            $q = $script:BgState.QuickRes
            $epLines = New-Object System.Collections.Generic.List[string]
            foreach ($ep in $q.Endpoints) {
                if ($ep.TcpOk -and $ep.TlsOk) {
                    $epLines.Add("[OK]   $($ep.Label)")
                    $epLines.Add("       $($ep.HostName):$($ep.Port) -> $($ep.IpAddress)")
                    $epLines.Add("       TCP: $($ep.TcpMs) ms | TLS: $($ep.TlsMs) ms ($($ep.TlsProtocol)) | $($ep.CertSubject)")
                } else {
                    $epLines.Add("[FAIL] $($ep.Label)")
                    $epLines.Add("       $($ep.HostName):$($ep.Port) -> $($ep.IpAddress)")
                    $epLines.Add("       Этап: $($ep.ErrorStage) | $($ep.ErrorText)")
                }
                $epLines.Add("")
            }
            $TxtEndpoints.Text = ($epLines -join "`n").TrimEnd()

            if ($q.OkAll) {
                $VerdictBorder.BorderBrush  = Set-Brush '#22C55E'
                $VerdictBorder.Background   = Set-Brush '#11221A'
                $VerdictTitle.Foreground    = Set-Brush '#4ADE80'
                $StatusBadge.BorderBrush    = Set-Brush '#22C55E'
                $StatusBadgeText.Foreground = Set-Brush '#4ADE80'
                $StatusBadgeText.Text       = 'ДОСТУПНО'
                $VerdictTitle.Text          = "Быстрый тест ($($q.Timestamp)): серверы Farever доступны!"
                $VerdictBody.Text           = 'TCP + TLS 1.3 до master.farever.net:60442 и шарда прошли успешно — можно заходить в игру.'
                $VerdictActions.Visibility  = 'Collapsed'
            } else {
                $VerdictBorder.BorderBrush  = Set-Brush '#EF4444'
                $VerdictBorder.Background   = Set-Brush '#291418'
                $VerdictTitle.Foreground    = Set-Brush '#F87171'
                $StatusBadge.BorderBrush    = Set-Brush '#EF4444'
                $StatusBadgeText.Foreground = Set-Brush '#F87171'
                $StatusBadgeText.Text       = 'НЕ ПРОШЛО'
                $VerdictTitle.Text          = "Быстрый тест ($($q.Timestamp)): соединение всё ещё не проходит"
                $VerdictBody.Text           = 'Переключите стратегию (например, general ALT11 / другие ALT) или проверьте Game Filter TCP и IPSet = any, затем нажмите «Быстрый тест (2 сек)» снова.'
                $VerdictActions.Visibility  = 'Collapsed'
            }
        } elseif ($script:BgState.Report) {
            Update-UiFromReport $script:BgState.Report
        }
    }
})

# Button handlers
$BtnQuickTest.Add_Click({ Start-DiagnosticsAsync -Mode 'quick' })
$BtnRerun.Add_Click({ Start-DiagnosticsAsync -Mode 'full' })

$BtnZapret.Add_Click({
    $zDir = $null
    if ($script:LastReport -and $script:LastReport.Zapret -and $script:LastReport.Zapret.Found) {
        $zDir = $script:LastReport.Zapret.ZapretDir
    } else {
        $zCheck = Find-ZapretInstall
        if ($zCheck.Found) { $zDir = $zCheck.ZapretDir }
    }

    if (-not $zDir) {
        $choice = [System.Windows.MessageBox]::Show(
            "Папка Zapret (Flowseal) не найдена автоматически.`n`nНажмите «Да», чтобы указать папку вручную.`nНажмите «Нет», чтобы открыть официальную страницу Flowseal на GitHub для скачивания.",
            'Настройка для Zapret',
            'YesNoCancel',
            'Question'
        )
        if ($choice -eq 'Yes') {
            $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
            $dlg.Description = 'Выберите папку с zapret-discord-youtube (где лежат service.bat и папка lists)'
            if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $zDir = $dlg.SelectedPath
            } else { return }
        } elseif ($choice -eq 'No') {
            Start-Process 'https://github.com/Flowseal/zapret-discord-youtube/releases/latest'
            $ProgressText.Text = 'Открыта официальная страница релизов Flowseal/zapret-discord-youtube.'
            return
        } else {
            return
        }
    }

    try {
        $listsDir = [System.IO.Path]::Combine($zDir, 'lists')
        if (-not (Test-Path -LiteralPath $listsDir)) {
            [System.IO.Directory]::CreateDirectory($listsDir) | Out-Null
        }
        $userList = [System.IO.Path]::Combine($listsDir, 'list-general-user.txt')
        $added = $false
        if (Test-Path -LiteralPath $userList) {
            Copy-Item -LiteralPath $userList -Destination "$userList.bak" -Force -ErrorAction SilentlyContinue
            $existing = @(Get-Content -LiteralPath $userList -ErrorAction SilentlyContinue)
            $hasIt = $false
            foreach ($line in $existing) {
                if ($line.Trim().ToLower() -eq 'farever.net') { $hasIt = $true; break }
            }
            if (-not $hasIt) {
                $raw = [System.IO.File]::ReadAllText($userList)
                $sep = if ($raw.Length -gt 0 -and -not $raw.EndsWith("`n")) { "`r`n" } else { '' }
                [System.IO.File]::WriteAllText($userList, ($raw + $sep + "farever.net`r`n"), (New-Object System.Text.UTF8Encoding($false)))
                $added = $true
            }
        } else {
            [System.IO.File]::WriteAllText($userList, "farever.net`r`n", (New-Object System.Text.UTF8Encoding($false)))
            $added = $true
        }

        $zNow = Read-ZapretState -ZapretDir $zDir
        if ($script:LastReport) {
            $script:LastReport.Zapret = $zNow
            Update-UiFromReport $script:LastReport
        }

        $statusMsg = if ($added) {
            "Готово: домен farever.net добавлен в lists\list-general-user.txt (бэкап создан)."
        } else {
            "Домен farever.net уже есть в lists\list-general-user.txt."
        }

        $gfStatus = switch ($zNow.GameFilterMode) {
            'disabled' { 'ВЫКЛ (НУЖНО ВКЛЮЧИТЬ TCP или all!)' }
            'udp'      { 'только UDP (НУЖЕН TCP или all!)' }
            default    { "$($zNow.GameFilterMode) (ОК)" }
        }
        $ipStatus = switch ($zNow.IpsetMode) {
            'none' { 'none (НУЖНО переключить на any или loaded!)' }
            default { "$($zNow.IpsetMode)" }
        }

        $svcPath = [System.IO.Path]::Combine($zDir, 'service.bat')
        $summary = "$statusMsg`n`nПапка Zapret: $zDir`n• Game Filter: $gfStatus`n• IPSet Filter: $ipStatus`n`nПосле проверки настроек и перезапуска стратегии нажмите «Быстрый тест (2 сек)»."
        if (Test-Path -LiteralPath $svcPath) {
            $openSvc = [System.Windows.MessageBox]::Show(
                "$summary`n`nОткрыть service.bat от имени администратора прямо сейчас?",
                'Настройка для Zapret',
                'YesNo',
                'Information'
            )
            if ($openSvc -eq 'Yes') {
                Start-Process -FilePath $svcPath -WorkingDirectory $zDir -Verb RunAs
            }
        } else {
            [System.Windows.MessageBox]::Show($summary, 'Настройка для Zapret', 'OK', 'Information') | Out-Null
        }
        $ProgressText.Text = $statusMsg
    } catch {
        [System.Windows.MessageBox]::Show("Ошибка настройки Zapret:`n$($_.Exception.Message)", 'Farever NetCheck', 'OK', 'Error') | Out-Null
    }
})

$BtnTogglePing.Add_Click({
    if (-not $script:LastReport -or -not $script:LastReport.Config.Exists) { return }
    $cfgPath = $script:LastReport.Install.ConfigPath
    try {
        Copy-Item -Path $cfgPath -Destination "$cfgPath.bak" -Force -ErrorAction SilentlyContinue
        $raw = [System.IO.File]::ReadAllText($cfgPath)
        $newVal = if ($script:LastReport.Config.DisplayPing -eq $true) { 'false' } else { 'true' }
        if ($raw -match '(?m)^(\s*DisplayPing\s*=\s*)(true|false)') {
            $updated = [regex]::Replace($raw, '(?m)^(\s*DisplayPing\s*=\s*)(true|false)', "`${1}$newVal")
        } else {
            $updated = $raw.TrimEnd() + "`r`nDisplayPing = $newVal`r`n"
        }
        [System.IO.File]::WriteAllText($cfgPath, $updated, (New-Object System.Text.UTF8Encoding($false)))
        $script:LastReport.Config.DisplayPing = ($newVal -eq 'true')
        Update-UiFromReport $script:LastReport
        $ProgressText.Text = "Готово: DisplayPing = $newVal сохранён в options.ini (бэкап: options.ini.bak). Перезапустите игру."
    } catch {
        [System.Windows.MessageBox]::Show("Не удалось изменить options.ini:`n$($_.Exception.Message)", 'Farever NetCheck', 'OK', 'Error') | Out-Null
    }
})

$BtnFlushDns.Add_Click({
    try {
        $p = Start-Process -FilePath 'ipconfig.exe' -ArgumentList '/flushdns' -NoNewWindow -Wait -PassThru
        if ($p.ExitCode -eq 0) {
            $ProgressText.Text = 'Кэш DNS успешно очищен (ipconfig /flushdns). Нажмите «Повторить проверку».'
        } else {
            $ProgressText.Text = "ipconfig /flushdns завершился с кодом $($p.ExitCode)."
        }
    } catch {
        $ProgressText.Text = "Ошибка очистки DNS: $($_.Exception.Message)"
    }
})

$BtnResetNet.Add_Click({
    $ans = [System.Windows.MessageBox]::Show(
        "Выполнить сброс сетевого стека Windows (ipconfig /flushdns + netsh winsock reset + netsh int ip reset)?`n`nПотребуются права администратора и перезагрузка ПК после выполнения.",
        'Сброс сетевых настроек',
        'YesNo',
        'Question'
    )
    if ($ans -eq 'Yes') {
        try {
            $cmd = '/c ipconfig /flushdns & netsh winsock reset & netsh int ip reset & echo. & echo Готово! Перезагрузите компьютер. & pause'
            Start-Process -FilePath 'cmd.exe' -ArgumentList $cmd -Verb RunAs
            $ProgressText.Text = 'Запущен сброс сетевого стека (окно администратора).'
        } catch {
            $ProgressText.Text = 'Сброс сети отменён пользователем.'
        }
    }
})

$BtnCopy.Add_Click({
    if (-not $script:LastReport) { return }
    try {
        $txt = Format-TextReport -Report $script:LastReport
        [System.Windows.Clipboard]::SetText($txt)
        $ProgressText.Text = 'Отчёт скопирован в буфер обмена — можно вставить в Steam / Discord.'
    } catch {
        $ProgressText.Text = "Не удалось скопировать: $($_.Exception.Message)"
    }
})

$BtnHtml.Add_Click({
    if (-not $script:LastReport) { return }
    try {
        $htmlPath = Join-Path $ScriptDir 'FareverNetCheck_Report.html'
        Export-HtmlReport -Report $script:LastReport -OutPath $htmlPath | Out-Null
        Start-Process -FilePath $htmlPath
        $ProgressText.Text = "HTML-отчёт сохранён и открыт: $htmlPath"
    } catch {
        [System.Windows.MessageBox]::Show("Ошибка сохранения HTML:`n$($_.Exception.Message)", 'Farever NetCheck', 'OK', 'Error') | Out-Null
    }
})

$BtnOpenDir.Add_Click({
    if ($script:LastReport -and $script:LastReport.Install.Found) {
        Start-Process -FilePath 'explorer.exe' -ArgumentList $script:LastReport.Install.GameDir
    }
})

# Auto-run diagnostics immediately upon window open (true one-click UX!)
$Window.Add_ContentRendered({ Start-DiagnosticsAsync })
$Window.Add_Closed({
    if ($script:PollTimer) { $script:PollTimer.Stop() }
    if ($script:PsInstance) {
        try { $script:PsInstance.Dispose() } catch {}
    }
})

$null = $Window.ShowDialog()
