using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// WinGet lists the newest version of an app even when it then refuses it, because that version comes with another kind of installer.
/// Audacity 3.7.5 is listed with 4.0.2, but gets 3.7.9. This finds the version that really gets installed, before it is offered.
/// </summary>
internal sealed class WinGetInstallerKinds(Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> winget)
{
    private const int AnswerTimeoutMs = 12_000;
    private const int MaxOlderVersions = 15;

    // WinGet replaces an installer only with one of the same group
    private static readonly string[][] Groups = [["wix", "msi"], ["inno", "nullsoft", "exe", "burn"], ["msix", "appx"], ["portable"]];

    /// <summary>Changes only updates for which WinGet clearly says so. Everything else stays as it is.</summary>
    public async Task CorrectAsync(IReadOnlyList<PendingUpdateItem> updates, CancellationToken ct)
    {
        using var gate = new SemaphoreSlim(4, 4);
        await Task.WhenAll(updates.Where(u => !u.IsTruncated && u.CurrentVersion.Length > 0 && char.IsAsciiDigit(u.CurrentVersion[0])).Select(async update =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try { await CorrectAsync(update, ct).ConfigureAwait(false); }
            finally { gate.Release(); }
        })).ConfigureAwait(false);
    }

    private async Task CorrectAsync(PendingUpdateItem update, CancellationToken ct)
    {
        var newest = update.AvailableVersion;
        if (await FindGroupAsync(update.Id, newest, null, ct).ConfigureAwait(false) is not { } offered) return;
        if (await FindGroupAsync(update.Id, update.CurrentVersion, null, ct).ConfigureAwait(false) is not { } installed || installed == offered) return;

        // WinGet shows only one installer, and the same version can have a second one that fits
        foreach (var kind in installed)
        {
            if (await FindGroupAsync(update.Id, newest, kind, ct).ConfigureAwait(false) == installed) return;
        }

        update.FreshInstallVersion = newest;
        foreach (var version in await ListVersionsBetweenAsync(update.Id, update.CurrentVersion, newest, ct).ConfigureAwait(false))
        {
            if (await FindGroupAsync(update.Id, version, null, ct).ConfigureAwait(false) != installed) continue;
            update.AvailableVersion = version;
            return;
        }
    }

    private async Task<string[]?> FindGroupAsync(string id, string version, string? kind, CancellationToken ct)
    {
        string[] onlyKind = kind is null ? [] : ["--installer-type", kind];
        return ReadKind(await ShowAsync(id, ["--version", version, .. onlyKind], ct).ConfigureAwait(false)) is { } found ? Array.Find(Groups, g => g.Contains(found, StringComparer.Ordinal)) : null;
    }

    private async Task<IEnumerable<string>> ListVersionsBetweenAsync(string id, string installed, string newest, CancellationToken ct) =>
        (await ShowAsync(id, ["--versions"], ct).ConfigureAwait(false))
            .Where(v => IsNewer(v, installed) && IsNewer(newest, v))
            .Order(Comparer<string>.Create((x, y) => LooseVersion.TryCompare(y, x, out var order) ? order : 0))
            .Take(MaxOlderVersions);

    private static bool IsNewer(string version, string than) => LooseVersion.TryCompare(version, than, out var order) && order > 0;

    private async Task<List<string>> ShowAsync(string id, string[] what, CancellationToken ct)
    {
        var res = await winget(["show", "--id", id, "--exact", "--source", WinGetSource.Of(id), .. what, "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res is { Started: true, TimedOut: false, ExitCode: 0 } ? [.. res.StdOut.Split('\n').Select(l => l.TrimEnd()).Where(l => l.Length > 0)] : [];
    }

    // The titles are translated, the kinds are not. The installer is the last part, and only its own lines are indented.
    // The maker's description above it can say anything.
    private static string? ReadKind(List<string> lines) => lines
        .Skip(lines.FindLastIndex(l => !char.IsWhiteSpace(l[0])) + 1)
        .Select(l => l[(l.LastIndexOfAny([':', '\uFF1A']) + 1)..].Trim().Split(' ')[0])
        .FirstOrDefault(word => Array.Exists(Groups, g => g.Contains(word, StringComparer.Ordinal)));
}
