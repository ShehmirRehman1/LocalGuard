using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// Dedicated Microsoft Store AppX discovery & WinGet msstore source update adapter on Windows 10/11.
/// </summary>
public sealed class MicrosoftStoreAdapter : BasePackageAdapter
{
    // PowerShell 7 does not know the commands for Store apps on every Windows
    private const string WindowsPowerShell = "powershell";

    // The Start menu knows the names people see. It also tells apps such as Outlook and Quick Assist, which come with Windows
    // but not from the Store, from the helper packages that desktop programs install.
    private const string ListScript =
        "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; $names = @{}; " +
        "try { Get-StartApps -ErrorAction Stop | Where-Object { $_.AppID -like '*!*' } | ForEach-Object { $family = $_.AppID.Split('!')[0]; if (-not $names[$family]) { $names[$family] = $_.Name } } } " +
        "catch { [Console]::Error.WriteLine($_.Exception.Message) }; " +
        "Get-AppxPackage | Where-Object { -not $_.IsFramework -and ($_.SignatureKind -eq 'Store' -or ($_.SignatureKind -eq 'Developer' -and $names[$_.PackageFamilyName])) } | " +
        "Select-Object Name, PackageFamilyName, Version, @{ n = 'StartName'; e = { $names[$_.PackageFamilyName] } } | ConvertTo-Json -Compress";

    public MicrosoftStoreAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "MicrosoftStore";
    public override string DisplayName => "Microsoft Store Apps";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.RequiresElevation;

    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();
    public override Task<bool> IsAvailableAsync(CancellationToken ct) =>
        Task.FromResult(OperatingSystem.IsWindows() && ProcessRunner.CommandExists("winget"));

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var names = WinGetNames.ReadAsync(ct);
        var res = await ProcessRunner.RunAsync(WindowsPowerShell, ["-NoProfile", "-Command", ListScript], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        if (!string.IsNullOrWhiteSpace(res.StdErr)) RunContext.Log.Warn("MicrosoftStore", $"The names from the Start menu are missing: {res.StdErr.Trim()}");
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.Applications = ParseAppxStoreJson(res.StdOut);
        WinGetNames.Apply(result.Applications, await names.ConfigureAwait(false));
        return result;
    }

    public static List<InstalledApplication> ParseAppxStoreJson(string json)
    {
        var list = new List<InstalledApplication>();
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed)) return list;

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray()) AddAppxElement(el, list);
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                AddAppxElement(doc.RootElement, list);
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("MicrosoftStore", "The answer could not be read", ex);
        }
        return list;
    }

    private static void AddAppxElement(JsonElement el, List<InstalledApplication> list)
    {
        var name = TryGetJsonString(el, "Name");
        if (string.IsNullOrWhiteSpace(name)) return;
        var family = TryGetJsonString(el, "PackageFamilyName") ?? name;
        var ver = TryGetJsonString(el, "Version") ?? "";

        list.Add(new InstalledApplication
        {
            Name = TryGetJsonString(el, "StartName") is { } shown && !string.IsNullOrWhiteSpace(shown) ? shown.Trim() : name,
            PackageId = family,
            Version = ver,
            Source = "MicrosoftStore"
        });
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await WinGetCommand.RunAsync(["upgrade", "--source", "msstore", "--accept-source-agreements"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (WinGetAdapter.DescribeUpgradeListFailure(res) is { } failure) return FailedCheck(failure);

        foreach (var item in WinGetAdapter.ParseUpgradeTable(res.StdOut, includeTruncatedIds: false, skipMsStore: false))
        {
            item.Source = Id;
            result.PendingUpdates.Add(item);
        }

        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Microsoft Store package ID", item.Id))
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.WingetUpgradePackage,
                item.Id.Trim(),
                null,
                $"Store Update {item.Name}",
                $"Microsoft Store update via WinGet for {item.Id.Trim()}",
                onOutputLine,
                ct);

    /// <summary>A Store app belongs to the account, so this needs no administrator permission.</summary>
    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(packageId);
        var name = packageId.Trim().Split('_')[0]; // the family name is the package name, an underscore and the maker's code
        return PowerShellModuleAdapter.IsSafeModuleName(name)
            ? RunProcessExecutionAsync(WindowsPowerShell, ["-NoProfile", "-Command", BuildUninstall(name)], $"Uninstall of {name}", onOutputLine, ct)
            : Task.FromResult(InvalidTargetResult("Microsoft Store package ID", packageId));
    }

    internal static string BuildUninstall(string name) =>
        $"$ErrorActionPreference = 'Stop'; $app = Get-AppxPackage -Name '{name}'; if (-not $app) {{ Write-Output 'This app is not installed for your account.'; exit 3 }}; $app | Remove-AppxPackage";

    /// <summary>The update list and the app list use different ids, so the update list is asked again.</summary>
    public override async Task<bool?> ConfirmUpdateInstalledAsync(string packageId, CancellationToken ct)
    {
        var check = await CheckOutdatedAsync([], ct).ConfigureAwait(false);
        return check.CheckFailed ? null : !check.PendingUpdates.Exists(u => u.Id.Equals(packageId, StringComparison.OrdinalIgnoreCase));
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await WinGetCommand.RunAsync(["list", "--id", packageId.Trim(), "--exact", "--source", "msstore", "--accept-source-agreements"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
