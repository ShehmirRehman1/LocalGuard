using System.Security.Cryptography;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Makers;

/// <summary>Whether an update from a maker can be checked. <paramref name="Signer"/> is null when it cannot, and <paramref name="Problem"/> says why.</summary>
public sealed record MakerCheck(string? Signer, string Problem);

/// <summary>
/// Gets an update straight from its maker. The file must have exactly the content named in the signed daily list, and the same
/// signer as the installed app. Then the maker's own installer opens, started by the normal app, so Windows itself asks for permission.
/// </summary>
public sealed class MakerUpdateService : IDisposable
{
    private const long LargestFile = 2L * 1024 * 1024 * 1024;
    private static readonly TimeSpan CheckEvery = TimeSpan.FromMilliseconds(700);
    private static readonly TimeSpan LongestInstall = TimeSpan.FromMinutes(45);

    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;
    private readonly IRegistryReader? _registry;
    private readonly MakerSigner _signer;
    private readonly Func<IProgramRun>? _newRun;
    private readonly string _folder;
    private readonly HttpClient _client;

    /// <summary>A server that sends nothing for this long is given up.</summary>
    internal TimeSpan LongestSilence { get; set; } = TimeSpan.FromMinutes(2);

    public MakerUpdateService(LocalGuardDb db, ILocalGuardLogger logger)
        : this(db, logger, OperatingSystem.IsWindows() ? new WindowsRegistryReader(logger) : null, ReadSignature, OperatingSystem.IsWindows() ? ProgramRun.For(logger) : null, Path.Combine(db.Folder, "MakerDownloads"), null)
    {
    }

    internal MakerUpdateService(LocalGuardDb db, ILocalGuardLogger logger, IRegistryReader? registry, Func<string, (bool? IsSigned, string? Publisher)> readSignature, Func<IProgramRun>? newRun, string folder, HttpMessageHandler? handler)
    {
        (_db, _logger, _registry, _signer, _newRun, _folder) = (db, logger, registry, new MakerSigner(readSignature), newRun, folder);
        _client = RecordedHttp.CreateClient("Download an update from its maker", TimeSpan.FromMinutes(30), handler);

        // Some servers refuse requests without a name. It says nothing about the person or the PC.
        _client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
    }

    public void Dispose() => _client.Dispose();

    /// <summary>Looks at the installed app. Nothing is downloaded.</summary>
    public Task<MakerCheck> CheckAsync(MakerUpdate update) => Task.Run(() =>
    {
        ArgumentNullException.ThrowIfNull(update);
        if (_registry is null || !Environment.Is64BitOperatingSystem) return new MakerCheck(null, "Updates from makers need 64-bit Windows.");
        var entries = EntriesOf(update, InstalledPrograms.ReadWithFolders(_registry));
        if (entries.Count == 0) return new MakerCheck(null, $"{update.Name} is not in the Windows list of apps any more. Scan again.");
        var signers = entries.Select(_signer.Of).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return signers is [{ } only]
            ? new MakerCheck(only, string.Empty)
            : new MakerCheck(null, $"The installed copy of {update.Name} is not signed by one known maker, so LocalGuard cannot tell whether a download comes from the same one.");
    });

    /// <summary>Downloads, checks, opens the installer, waits, and looks at the installed version afterwards.</summary>
    public async Task<(bool Succeeded, string Message)> InstallAsync(MakerUpdate update, string signer, Action<double>? onProgress = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        ArgumentException.ThrowIfNullOrWhiteSpace(signer);
        var folder = Path.Combine(_folder, Guid.NewGuid().ToString("N"));
        (bool Succeeded, string Message) result;
        try
        {
            result = await RunAsync(update, signer, folder, onProgress, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            _logger.Warn("Updates", $"The update of {update.Name} from its maker failed", ex);
            result = (false, ex is OperationCanceledException ? $"The download of {update.Name} was stopped or took too long." : $"{update.Name} could not be downloaded: {ex.Message}");
        }
        finally
        {
            Delete(folder);
        }

        _db.AppendAudit(new AuditRecord
        {
            Source = "Updates", Action = "UpdateFromMaker", Target = $"{update.Name} {update.InstalledVersion} to {update.NewVersion}", Reason = $"User chose the maker's installer from {update.Server}",
            Result = result.Succeeded ? "Succeeded" : "Failed", VerificationStatus = result.Succeeded ? "Verified" : "Failed", Details = result.Message
        });
        return result;
    }

    private async Task<(bool, string)> RunAsync(MakerUpdate update, string signer, string folder, Action<double>? onProgress, CancellationToken ct)
    {
        if (_newRun is null || !Uri.TryCreate(update.Url, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps) return (false, "The address of the update is not a safe one.");
        var isMsi = url.AbsolutePath.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, isMsi ? "setup.msi" : "setup.exe");
        await DownloadAsync(url, path, onProgress, ct).ConfigureAwait(false);

        // Kept open until the installer has started, so that no other program can swap the file after the checks
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct).ConfigureAwait(false));
        if (!hash.Equals(update.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            _logger.Warn("Updates", $"The file of {update.Name} from {url.Host} has the content {hash} instead of {update.Sha256}");
            return (false, $"The file from {url.Host} is not the one in the security list, so it was deleted. Often the maker has just put a newer one there. Try again after tomorrow's list.");
        }

        if (_signer.OfFile(path) is not { } found || !found.Equals(signer, StringComparison.OrdinalIgnoreCase))
        {
            return (false, $"The download is signed by {_signer.OfFile(path) ?? "nobody that can be checked"}, but your copy by {signer}. It was deleted.");
        }

        var command = isMsi ? new ProgramCommand(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), $"/i \"{path}\"") : new ProgramCommand(path, string.Empty);
        var run = _newRun();
        var start = run.Start(command);
        if (start == StartResult.Cancelled) return (false, $"{update.Name} was not updated, because Windows did not get permission.");
        if (start == StartResult.Failed) return (false, $"The installer of {update.Name} could not be started.");
        return await WaitAsync(update, new RunWatch(run, _logger), ct).ConfigureAwait(false);
    }

    private async Task<(bool, string)> WaitAsync(MakerUpdate update, RunWatch run, CancellationToken ct)
    {
        // Many installers open the new version at the end, so the version decides and not only the end of the program
        var started = Environment.TickCount64;
        while (run.IsRunning() && !IsDone(update))
        {
            if (Environment.TickCount64 - started > LongestInstall.TotalMilliseconds) return (false, $"The installer of {update.Name} is still open. Finish it, then scan again.");
            await Task.Delay(CheckEvery, ct).ConfigureAwait(false);
        }

        // The file is deleted next, so the installer gets a moment to let go of it
        for (var i = 0; i < 20 && run.IsRunning(); i++) await Task.Delay(CheckEvery, ct).ConfigureAwait(false);
        return IsDone(update)
            ? (true, $"{update.Name} was updated to {update.NewVersion}.")
            : (false, $"Windows still shows the old version of {update.Name}. Its installer was closed or did not finish.");
    }

    private bool IsDone(MakerUpdate update) => EntriesOf(update, InstalledPrograms.Read(_registry!)) is { Count: > 0 } entries && entries.Exists(e => !MakerUpdateFinder.IsNewer(update.NewVersion, e.Version) && MakerUpdateFinder.IsNewer(e.Version, update.InstalledVersion));

    private static List<RemovableApp> EntriesOf(MakerUpdate update, List<RemovableApp> installed) => installed.FindAll(a => MakerUpdateFinder.IsSameApp(a.Name, update.Name) && a.Publisher.Equals(update.Publisher, StringComparison.OrdinalIgnoreCase));

    private async Task DownloadAsync(Uri url, string path, Action<double>? onProgress, CancellationToken ct)
    {
        using var response = await _client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps) throw new IOException("the server forwarded to an address that is not protected.");
        var size = response.Content.Headers.ContentLength;
        await using var input = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var buffer = new byte[128 * 1024];
        long total = 0;
        using var silence = CancellationTokenSource.CreateLinkedTokenSource(ct);
        silence.CancelAfter(LongestSilence);
        while (await input.ReadAsync(buffer, silence.Token).ConfigureAwait(false) is > 0 and var read)
        {
            silence.CancelAfter(LongestSilence);
            total += read;
            if (total > LargestFile) throw new IOException("the file is larger than 2 GB.");
            await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            if (size is > 0) onProgress?.Invoke((double)total / size.Value);
        }
    }

    private void Delete(string folder)
    {
        try
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Warn("Updates", "A downloaded installer is still in use and stays in the MakerDownloads folder", ex);
        }
    }

    private static (bool? IsSigned, string? Publisher) ReadSignature(string path) => OperatingSystem.IsWindows() ? WindowsAuthenticodeVerifier.VerifyFile(path) : (null, null);
}
