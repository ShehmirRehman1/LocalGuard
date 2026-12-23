using System.Text.RegularExpressions;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Planning;

namespace LocalGuard.FeedBuilder;

/// <summary>
/// Turns Scoop recipes into releases that LocalGuard may offer. A recipe counts only when the file is on the maker's own server
/// and when the same app of the same maker is in the WinGet catalog, which knows the name Windows shows.
/// </summary>
public static partial class MakerReleaseReader
{
    // Many people can put files on these servers, so the address says nothing about the maker
    private static readonly HashSet<string> SharedServers = new(StringComparer.OrdinalIgnoreCase)
    {
        "amazonaws.com", "windows.net", "azureedge.net", "cloudfront.net", "sourceforge.net", "sf.net", "fosshub.com", "github.io", "githubusercontent.com", "gitlab.com", "gitlab.io",
        "bitbucket.org", "codeberg.org", "googleapis.com", "google.com", "weebly.com", "web.app", "netlify.app", "vercel.app", "pages.dev", "r2.dev", "archive.org", "neocities.org",
        "digitaloceanspaces.com", "backblazeb2.com", "dropbox.com", "gvt1.com", "osuosl.org", "blogspot.com", "wordpress.com"
    };

    private const int MostMajorVersionsAhead = 3;

    [GeneratedRegex("^https?://(?:www\\.|api\\.)?github\\.com/(?:repos/)?(?<owner>[\\w.-]+)/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 500)]
    private static partial Regex GitHubOwner();

    public static List<MakerRelease> Build(IEnumerable<ScoopRecipe> recipes, IReadOnlyList<CatalogApp> catalog, HoleFeed? previous, DateOnly today)
    {
        ArgumentNullException.ThrowIfNull(recipes);
        ArgumentNullException.ThrowIfNull(catalog);
        var byName = catalog.SelectMany(a => a.Names, (app, name) => (app, name)).ToLookup(p => p.name, p => p.app, StringComparer.Ordinal);
        var earlier = (previous?.MakerReleases ?? []).ToDictionary(r => r.Id, StringComparer.Ordinal);
        var found = new List<MakerRelease>();
        foreach (var recipe in recipes.Where(r => r.IsInstaller).OrderBy(r => r.Name, StringComparer.Ordinal).DistinctBy(r => r.Name, StringComparer.Ordinal))
        {
            var key = AppNameKey.Of(recipe.Name);
            if (MakerOf(recipe) is not { } maker) continue;

            // foobar2000.org is the maker's server even though the catalog lists a person as the maker
            var apps = byName[key].Where(a => (maker == key || a.Makers.Any(m => IsSameMaker(m, maker))) && IsSensible(recipe.Version, a)).ToList();
            if (apps.Count == 0) continue;
            found.Add(new MakerRelease
            {
                Id = recipe.Name,
                Names = [.. apps.Select(a => AppNameKey.Of(UncoveredApps.CleanName(a.Name))).Append(key).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                Makers = [.. apps.SelectMany(a => a.Makers).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                Version = recipe.Version,
                Url = recipe.Address,
                Sha256 = recipe.Sha256,
                Page = recipe.Homepage.Replace("http://", "https://", StringComparison.OrdinalIgnoreCase),
                FirstSeen = earlier.GetValueOrDefault(recipe.Name) is { } old && old.Version == recipe.Version ? old.FirstSeen : today
            });
        }

        return found;
    }

    /// <summary>Who the server belongs to, in plain form, or null when it can belong to anyone.</summary>
    public static string? MakerOf(ScoopRecipe recipe)
    {
        ArgumentNullException.ThrowIfNull(recipe);
        if (!Uri.TryCreate(recipe.Address, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps || !url.IsDefaultPort || url.UserInfo.Length > 0) return null;
        if (url.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase))
        {
            // The recipe must watch the same owner, or the file is somebody else's copy
            var owner = OwnerOf(recipe.Address);
            return owner is not null && recipe.WatchedPages.Any(p => owner.Equals(OwnerOf($"{p}/"), StringComparison.OrdinalIgnoreCase)) ? AppNameKey.Of(owner) : null;
        }

        var domain = DomainOf(url.Host);
        return SharedServers.Contains(domain) ? null : AppNameKey.Of(domain.Split('.')[0]);
    }

    private static string? OwnerOf(string address) => GitHubOwner().Match(address) is { Success: true } match ? match.Groups["owner"].Value : null;

    // Short names such as "ab" are part of too many words
    private static bool IsSameMaker(string maker, string server) => maker.Length > 2 && server.Length > 2 && (server.Contains(maker, StringComparison.Ordinal) || maker.Contains(server, StringComparison.Ordinal));

    private static string DomainOf(string host)
    {
        var parts = host.ToLowerInvariant().Split('.');
        var isTwoPartEnding = parts.Length > 2 && parts[^1].Length == 2 && parts[^2] is "co" or "com" or "org" or "net" or "ac" or "gov" or "or" or "ne";
        return string.Join('.', parts[^Math.Min(parts.Length, isTwoPartEnding ? 3 : 2)..]);
    }

    /// <summary>Both sides must count versions the same way. A recipe that is behind the catalog is useless, and one far ahead is another app or another numbering.</summary>
    private static bool IsSensible(string version, CatalogApp app)
    {
        if (!LooseVersion.TryCompare(version, app.Version, out var order) || order < 0) return false;
        if (app.VersionInWindows is { } shown && FirstPart(shown) != FirstPart(app.Version)) return false;
        return long.TryParse(FirstPart(version), out var major) && long.TryParse(FirstPart(app.Version), out var known) && major <= known + MostMajorVersionsAhead;
    }

    private static string FirstPart(string version) => version.TrimStart('v', 'V').Split('.', '-', '_')[0];
}
