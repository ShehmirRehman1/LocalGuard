using System.Text.RegularExpressions;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// The line below a title and the line below a box are for facts about this PC. A sentence that is always the same is read once and then only in the way,
/// so each one needs a reason to be here.
/// </summary>
public sealed partial class NeedlessTextTests
{
    private static readonly Dictionary<string, string> Allowed = new(StringComparer.Ordinal)
    {
        ["The folders in which Windows looks for commands."] = "Nobody knows what PATH means without it.",
        ["For setting up a new PC."] = "The title does not say what the list is for.",
        ["Sign-ins, passwords and documents are never touched."] = "The question everybody has before cleaning.",
        ["Settings can hold saved games."] = "Warns before something is lost.",
        ["Reports contain your name and this PC's name."] = "Warns before something private is passed on. Only shown when they are not hidden.",
        ["Check Online sends package names to osv.dev."] = "Says what leaves the PC, before the click.",
        ["Calls, games and some websites can be missing."] = "Nobody shall think that the list is complete.",
        ["Devices that sleep are missing."] = "Nobody shall think that the list is complete.",
        ["LocalGuard works the same without one."] = "Nobody shall think that they have to buy a key."
    };

    // These say how something is right now
    private static readonly HashSet<string> States = new(StringComparer.Ordinal)
    {
        "No app is installed more than once.",
        "No AI tool for developers is on this PC.",
        "Not everything could be checked.",
        "One needs your permission.",
        "Its old version is not known, so it cannot come back.",
        "Nothing is deleted yet.",
        "No package manager is here.",
        "Not on this PC.",
        "Not looked yet.",
        "Its maker describes this version on a web page.",
        "Its maker wrote nothing about this version.",
        "The list is over a week old, so newer holes are missing.",
        "The list of known holes is not on this PC yet.",
        "Not checked yet.",
        "Scan the PC first to compare it.",
        "This list cannot be read.",
        "The drive itself reports a problem. Save your files elsewhere soon.",
        "Windows does not say how healthy it is.",
        "How much it lost could not be read.",
        "Compared with when it was new.",
        "Only Windows itself waits for connections from other devices.",
        "Not running.",
        "Not connected.",
        "Running now.",
        "Attackers already use some of them.",
        "Microsoft Defender did not answer, so this could not be checked.",
        "Windows did not say what is in it.",
        "Its maker offers a newer version.",
        "Windows did not say what is planned.",
        "It started to crash after its update.",
        "Cut off from the network.",
        "It did not answer, so nobody knows what is open.",
        "People nearby can see which websites you use.",
        "Phones hide who made them, also your own.",
        "They are locked in public networks.",
        "This PC is in no network, or Windows did not answer.",
        "This program is gone, but the firewall still allows it.",
        "Windows did not show its firewall.",
        "Windows shows its lock only while location access is on."
    };

    [GeneratedRegex("""(?:\bLead = |\bFooter = |\bfooter: )(?<rest>[^;]{0,600})""", RegexOptions.ExplicitCapture, 2000)]
    private static partial Regex LinesBelow();

    [GeneratedRegex("""["](?<text>[A-Z][^"\\{}]* [^"\\{}]*\.)["]""", RegexOptions.ExplicitCapture, 2000)]
    private static partial Regex FixedTexts();

    [Fact]
    public void ASentenceThatIsAlwaysTheSame_NeedsAReason()
    {
        var folder = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App", "Pages");
        var found = Directory.EnumerateFiles(folder, "*.cs").SelectMany(f => LinesBelow().Matches(File.ReadAllText(f)).SelectMany(m => FixedTexts().Matches(UpToTheNextPart(m.Groups["rest"].Value))).Select(t => t.Groups["text"].Value)).ToHashSet(StringComparer.Ordinal);
        Assert.True(found.Count > 10, "The search finds nothing any more.");
        Assert.Equal(string.Empty, string.Join('\n', found.Where(t => !Allowed.ContainsKey(t) && !States.Contains(t)).Order(StringComparer.Ordinal)));
        Assert.Empty(Allowed.Keys.Concat(States).Where(t => !found.Contains(t)).Order(StringComparer.Ordinal)); // no longer on a page
    }

    // The code goes on with other parts of the page
    private static string UpToTheNextPart(string code)
    {
        var next = NextPart().Match(code);
        return next.Success ? code[..next.Index] : code;
    }

    [GeneratedRegex("""\b[A-Z][A-Za-z]+ = |\bgroups\.Add|\bmost: |\bdetail: |new (Group|Row|TextRow|PageButton)\(""", RegexOptions.ExplicitCapture, 2000)]
    private static partial Regex NextPart();
}
