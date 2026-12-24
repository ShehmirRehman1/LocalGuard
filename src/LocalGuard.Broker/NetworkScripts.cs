using LocalGuard.Core.Network;

namespace LocalGuard.Broker;

/// <summary>
/// The fixed scripts behind <see cref="NetworkActions"/>. Nothing is ever put into them. What differs from call to call is handed
/// over in the variables named here, after it was checked.
/// </summary>
internal static class NetworkScripts
{
    public const string Networks = "LOCALGUARD_NETWORKS", Part = "LOCALGUARD_PART", Note = "LOCALGUARD_NOTE", Rule = "LOCALGUARD_RULE", Program = "LOCALGUARD_PROGRAM";

    /// <summary>The exit code of a script that found nothing to do and changed nothing.</summary>
    public const int NothingToDo = 3;

    private const string Start = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; ";
    private const string LookupStart = Start + $"$key = 'HKLM:\\{SafeLookups.UndoKeyPath}'; $v4 = '9.9.9.9', '149.112.112.112'; $v6 = '2620:fe::fe', '2620:fe::9'; $keep = 'KeepEncryption'; ";
    private const string CanEncrypt = "(Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue)";

    public const string BlockNetworks = Start +
        $"$list = $env:{Networks} -split ','; " +
        "foreach ($way in 'In', 'Out') { " +
        $"$name = \"LocalGuard.BadNetworks.$way.$env:{Part}\"; " +
        "Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue; " +
        $"[void](New-NetFirewallRule -Name $name -DisplayName \"LocalGuard: known attackers $env:{Part}\" -Group 'LocalGuard' -Description $env:{Note} -Direction \"$($way)bound\" -Action Block -Profile Any -RemoteAddress $list) }}";

    /// <summary>Removes rules of LocalGuard by the start of their name. The caller only ever hands over names that LocalGuard made.</summary>
    public const string RemoveRules = Start + $"if (-not $env:{Rule}.StartsWith('LocalGuard.')) {{ exit 1 }}; Remove-NetFirewallRule -Name \"$env:{Rule}*\"";

    public const string CutOff = Start +
        "foreach ($way in 'In', 'Out') { " +
        $"$name = \"$env:{Rule}.$way\"; " +
        "Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue; " +
        $"[void](New-NetFirewallRule -Name $name -DisplayName 'LocalGuard: cut off' -Group 'LocalGuard' -Description $env:{Program} -Direction \"$($way)bound\" -Action Block -Profile Any -Program $env:{Program}) }}";

    /// <summary>Nobody gets in, whatever the rules say. This is the switch "Blocks all incoming connections" of Windows.</summary>
    public const string LockPublic = Start + "Set-NetFirewallProfile -Name Public -Enabled True -DefaultInboundAction Block -AllowInboundRules False";
    public const string UnlockPublic = Start + "Set-NetFirewallProfile -Name Public -AllowInboundRules True";

    /// <summary>First writes down the old servers of each real network card, once, and then sets the new ones.</summary>
    public const string UseSafeLookups = LookupStart +
        "$cards = @(Get-NetAdapter -Physical | Where-Object { $_.MediaType -in '802.3', 'Native 802.11' -and $_.Status -ne 'Not Present' }); " +
        "if (@($cards | Where-Object Status -eq 'Up').Count -eq 0) { exit 3 }; " +
        "if (-not (Test-Path $key)) { [void](New-Item -Path $key -Force) }; " +
        "foreach ($card in $cards) { foreach ($kind in 'Tcpip', 'Tcpip6') { " +
        "$name = \"$($card.InterfaceGuid)|$kind\"; " +
        "if ($null -eq (Get-Item $key).GetValue($name, $null)) { " +
        "$old = [string](Get-ItemProperty \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$kind\\Parameters\\Interfaces\\$($card.InterfaceGuid)\" -ErrorAction SilentlyContinue).NameServer; " +
        "[void](New-ItemProperty -Path $key -Name $name -Value $old -PropertyType String) } } }; " +
        $"if {CanEncrypt} {{ " +
        "if (@(Get-DnsClientDohServerAddress | Where-Object { $_.AutoUpgrade -and $v4 -contains $_.ServerAddress }).Count -gt 0) { [void](New-ItemProperty -Path $key -Name $keep -Value '1' -PropertyType String -Force) }; " +
        "$known = @(Get-DnsClientDohServerAddress).ServerAddress; " +
        "foreach ($server in $v4 + $v6) { " +
        $"if ($known -contains $server) {{ Set-DnsClientDohServerAddress -ServerAddress $server -DohTemplate '{SafeLookups.EncryptedAddress}' -AllowFallbackToUdp $true -AutoUpgrade $true }} " +
        $"else {{ [void](Add-DnsClientDohServerAddress -ServerAddress $server -DohTemplate '{SafeLookups.EncryptedAddress}' -AllowFallbackToUdp $true -AutoUpgrade $true) }} }} }}; " +
        "foreach ($card in $cards) { " +
        // A card without a cable or without IPv6 may refuse. The one in use may not
        "$isUsed = if ($card.Status -eq 'Up') { 'Stop' } else { 'SilentlyContinue' }; " +
        "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ServerAddresses $v4 -ErrorAction $isUsed; " +
        "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ServerAddresses $v6 -ErrorAction SilentlyContinue }; " +
        "Clear-DnsClientCache";

    /// <summary>Asks for a real address, through the servers that are set now.</summary>
    public const string TestLookups = LookupStart +
        "$cards = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up'); " +
        "$set = @($cards | Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses; " +
        "if ($set -notcontains $v4[0]) { Write-Output 'Windows did not take the new servers.'; exit 1 }; " +
        "[void](Resolve-DnsName -Name 'quad9.net' -Type A -DnsOnly -NoHostsFile -QuickTimeout)";

    public const string PutLookupsBack = LookupStart +
        "if (-not (Test-Path $key)) { exit 3 }; " +
        "$saved = Get-Item $key; " +
        "foreach ($id in @($saved.GetValueNames() | Where-Object { $_ -like '*|Tcpip' } | ForEach-Object { $_.Split('|')[0] })) { " +
        "$card = Get-NetAdapter -IncludeHidden | Where-Object InterfaceGuid -eq $id | Select-Object -First 1; " +
        "if (-not $card) { continue }; " +
        "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ResetServerAddresses; " +
        "foreach ($kind in 'Tcpip', 'Tcpip6') { " +
        "$old = @(([string]$saved.GetValue(\"$id|$kind\", '')) -split '[ ,]+' | Where-Object { $_ }); " +
        "if ($old.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ServerAddresses $old } } }; " +
        $"if ({CanEncrypt} -and $null -eq $saved.GetValue($keep, $null)) {{ foreach ($server in @(Get-DnsClientDohServerAddress).ServerAddress | Where-Object {{ $v4 + $v6 -contains $_ }}) {{ Set-DnsClientDohServerAddress -ServerAddress $server -DohTemplate '{SafeLookups.EncryptedAddress}' -AllowFallbackToUdp $false -AutoUpgrade $false }} }}; " +
        "Remove-Item $key; Clear-DnsClientCache";
}
