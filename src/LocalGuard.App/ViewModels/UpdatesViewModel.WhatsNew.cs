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

    /// <summary>Null while the answer is on its way, or when nobody asked.</summary>
    public WhatsNew? NewsAbout(PendingUpdateItem update) => _news.TryGetValue(NewsKey(update), out var known) && !ReferenceEquals(known, StillAsking) ? known : null;

    /// <summary>Asks once for each new version.</summary>
    public void AskWhatIsNew(PendingUpdateItem update)
    {
        var key = NewsKey(update);
        if (_news.TryAdd(key, StillAsking)) _ = AskAsync(key, update);
    }

    private static string NewsKey(PendingUpdateItem update) => $"{KeyOf(update)}@{update.AvailableVersion}";

    /// <summary>After a failure.</summary>
    public void AskAgain(PendingUpdateItem update)
    {
        _news.Remove(NewsKey(update));
        AskWhatIsNew(update);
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
