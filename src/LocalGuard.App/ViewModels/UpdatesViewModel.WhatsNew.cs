using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>The maker's words about a new version, read when the person opens the page about it.</summary>
public sealed partial class UpdatesViewModel
{
    private static readonly WhatsNew StillAsking = new(null, null, null);
    private readonly Dictionary<string, WhatsNew> _news = new(StringComparer.OrdinalIgnoreCase);

    internal Func<PendingUpdateItem, CancellationToken, Task<WhatsNew>> ReadWhatsNew { get; set; } = WhatsNewReader.ReadAsync;

    /// <summary>Null while the answer is on its way. The first call asks.</summary>
    public WhatsNew? NewsAbout(PendingUpdateItem update)
    {
        var key = $"{KeyOf(update)}@{update.AvailableVersion}";
        if (_news.TryGetValue(key, out var known)) return ReferenceEquals(known, StillAsking) ? null : known;
        _news[key] = StillAsking;
        _ = AskAsync(key, update);
        return null;
    }

    /// <summary>After a failure, so that the next look asks again.</summary>
    public void AskAgain(PendingUpdateItem update)
    {
        _news.Remove($"{KeyOf(update)}@{update.AvailableVersion}");
        Tell();
    }

    private async Task AskAsync(string key, PendingUpdateItem update)
    {
        try
        {
            _news[key] = await ReadWhatsNew(update, CancellationToken.None);
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Updates", $"The notes about {update.Name} could not be read", ex);
            _news[key] = new WhatsNew(null, null, $"The notes could not be read: {ex.Message}");
        }

        Tell();
    }
}
