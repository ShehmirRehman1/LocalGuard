using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// The guide in the reports sends people to screens and buttons. These tests read the real screens,
/// so a button that was renamed, moved or removed cannot stay in the guide unnoticed.
/// </summary>
public sealed partial class AppGuideTests
{
    /// <summary>Tabs that are a view of their own.</summary>
    private static readonly Dictionary<(string Screen, string Tab), string> TabViews = new()
    {
        [(ScreenNames.Activity, TabNames.Checks)] = "ChecksView",
        [(ScreenNames.Activity, TabNames.Log)] = "LogView"
    };

    private static readonly Dictionary<string, string> Views = new(StringComparer.Ordinal)
    {
        [ScreenNames.SideMenu] = "MainWindow",
        [ScreenNames.Activity] = "ActivityView", [ScreenNames.Settings] = "SettingsView"
    };

    /// <summary>Buttons that only stop, close or confirm what is on the screen. A guide does not need them.</summary>
    private static readonly HashSet<string> NoGuideNeeded = ["Cancel", "Continue", "Dismiss", "Stop", "Cancel Check", "Esc", "Show Me"];

    /// <summary>The words of the parts that are described as pages, on every page that can be reached.</summary>
    private static readonly Dictionary<string, (HashSet<string> Buttons, HashSet<string> Rows)> Pages = new(StringComparer.Ordinal)
    {
        [ScreenNames.Home] = WordsOf(HomePagesTests.Crawl(HomePagesTests.Make([]), HomePagesTests.Troubled()).Values),
        [ScreenNames.Updates] = WordsOf(UpdatesPagesTests.EveryPage()),
        [ScreenNames.Apps] = WordsOf(AppsPagesTests.EveryPage()),
        [ScreenNames.Storage] = WordsOf(StoragePagesTests.EveryPage()),
        [ScreenNames.ThisPc] = WordsOf(PcPagesTests.EveryPage()),
        [ScreenNames.Security] = WordsOf(SecurityPagesTests.EveryPage())
    };

    private static (HashSet<string> Buttons, HashSet<string> Rows) WordsOf(IEnumerable<Page> pages)
    {
        var all = pages.ToList();
        var rows = all.SelectMany(p => p.Groups).SelectMany(g => g.Visible).ToList();
        return ([.. all.SelectMany(p => p.Buttons).Select(b => b.Text), .. rows.Select(r => r.Button?.Text).OfType<string>()], [.. rows.Select(r => r.Title)]);
    }

    public static TheoryData<string> GuideIds() => [.. AppGuide.Entries.Select(e => e.Id)];

    [Theory]
    [MemberData(nameof(GuideIds))]
    public void EveryGuidedButton_IsReallyThere(string id)
    {
        var entry = AppGuide.Entries.Single(e => e.Id == id);
        if (Pages.TryGetValue(entry.Screen, out var words))
        {
            Assert.True(words.Buttons.Any(b => Says(b, entry.Button)) || words.Rows.Contains(entry.Button), $"No '{entry.Button}' on the pages of {entry.Screen}.");
            return;
        }

        var hasOwnView = entry.Tab is not null && TabViews.ContainsKey((entry.Screen, entry.Tab));
        var view = View(hasOwnView ? TabViews[(entry.Screen, entry.Tab!)] : Views[entry.Screen]);
        var places = view.Descendants().Where(e => Shows(e, entry.Button)).ToList();
        Assert.True(places.Count > 0, $"No '{entry.Button}' on {entry.Place}.");
        Assert.True(entry.IsInMenu == places.TrueForAll(p => p.Name.LocalName == "MenuItem"), $"'{entry.Button}': the guide is wrong about whether it is in a menu.");

        if (entry.Tab is null || hasOwnView) return;
        var key = TabKey(View(Views[entry.Screen]), entry.Tab);
        Assert.True(places.Any(p => TabAround(p) is { } tab ? tab == key : entry.IsInHeader), $"'{entry.Button}' is not on the tab '{entry.Tab}'.");
    }

    [Fact]
    public void EveryButtonOfTheApp_IsInTheGuide()
    {
        var guided = AppGuide.Entries.Select(e => e.Button).ToHashSet(StringComparer.Ordinal);
        var missing = AllViews()
            .SelectMany(v => v.Root.Descendants().Where(IsClickable).Select(e => (v.Name, Label: LabelOf(e))))
            .Where(b => b.Label is not null && !guided.Contains(b.Label) && !NoGuideNeeded.Contains(b.Label) && !IsScreenOrTab(b.Label))
            .Select(b => $"{b.Name}: {b.Label}").Distinct().ToList();
        Assert.True(missing.Count == 0, "Not in AppGuide: " + string.Join(", ", missing));
    }

    [Fact]
    public void EveryButtonOnThePages_IsInTheGuide()
    {
        var guided = AppGuide.Entries.Select(e => e.Button).Concat(NoGuideNeeded).ToList();
        var missing = Pages.SelectMany(p => p.Value.Buttons.Where(b => !guided.Exists(g => Says(b, g)) && !IsLink(p.Key, b)).Select(b => $"{p.Key}: {b}")).ToList();
        Assert.True(missing.Count == 0, "Not in AppGuide: " + string.Join(", ", missing));
    }

    /// <summary>"Open Apps" only goes there. "Start" is the button beside the name of a tool, and the guide has that name.</summary>
    private static bool IsLink(string screen, string button) => (button.StartsWith("Open ", StringComparison.Ordinal) && IsScreenOrTab(button["Open ".Length..])) || (screen == ScreenNames.ThisPc && button == ButtonNames.StartTool);

    /// <summary>A button can have a count or a size after its name, such as "Clean 8.6 GB".</summary>
    private static bool Says(string button, string name) => button == name || (button.StartsWith(name + " ", StringComparison.Ordinal) && (button[name.Length + 1] == '(' || char.IsDigit(button[name.Length + 1])));

    [Fact]
    public void Screens_TakeTheirNamesFromTheSharedList()
    {
        var shared = AllNames().ToHashSet(StringComparer.Ordinal);
        var typed = AllViews()
            .SelectMany(v => v.Root.Descendants().Where(IsClickable).SelectMany(Texts).Select(t => (v.Name, Text: t)))
            .Where(t => shared.Contains(t.Text)).Select(t => $"{t.Name}: {t.Text}").Distinct().ToList();
        Assert.True(typed.Count == 0, "Typed by hand instead of {x:Static}: " + string.Join(", ", typed));
    }

    [Fact]
    public void EverySharedName_IsUsed()
    {
        var sources = string.Concat(Directory.EnumerateFiles(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App"), "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".axaml", StringComparison.Ordinal) || f.EndsWith(".cs", StringComparison.Ordinal)) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Append(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.Core", "Planning", "UpdateGroups.cs")) // the rows of the Updates page
            .Select(File.ReadAllText));
        var unused = Fields().Where(f => f.DeclaringType != typeof(ScreenNames) && !Regex.IsMatch(sources, $@"\b{f.DeclaringType!.Name}\.{f.Name}\b", RegexOptions.None, TimeSpan.FromSeconds(5)))
            .Select(f => $"{f.DeclaringType!.Name}.{f.Name}").ToList();
        Assert.True(unused.Count == 0, "No screen shows: " + string.Join(", ", unused));
    }

    [Fact]
    public void EveryTab_IsExplained()
    {
        foreach (var screen in AppGuide.Screens.Where(s => !Pages.ContainsKey(s.Name)))
        {
            var tabs = View(Views[screen.Name]).Descendants().Where(e => e.Attribute("Command")?.Value == "{Binding SelectSubViewCommand}").Select(LabelOf);
            Assert.Equal(tabs, screen.Tabs.Select(t => t.Name));
            Assert.All(screen.Tabs, t => Assert.EndsWith(".", t.Purpose, StringComparison.Ordinal));
        }
    }

    [Fact]
    public void Entries_SayWhatHappensAndHowToGoBack()
    {
        Assert.Equal(AppGuide.Entries.Count, AppGuide.Entries.Select(e => e.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.All(AppGuide.Entries, e =>
        {
            Assert.EndsWith(".", e.Purpose, StringComparison.Ordinal);
            Assert.True(e.Effect == GuideEffect.LooksOnly == (e.Undo is null), $"{e.Id}: a change needs an undo text, looking does not.");
            if (e.Effect == GuideEffect.Deletes) Assert.Contains("annot be undone", e.Undo, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void ActionsOfTheAdministratorHelper_AreFound()
    {
        Assert.Equal(ButtonNames.TurnOn, AppGuide.Find(BrokerActionId.EnableFirewallAllProfiles)?.Button);
        Assert.Equal(ButtonNames.CreateRestorePoint, AppGuide.Find(BrokerActionId.CreateRestorePoint)?.Button);
        Assert.Null(AppGuide.Find((BrokerActionId?)null));
    }

    private static IEnumerable<FieldInfo> Fields() =>
        new[] { typeof(ScreenNames), typeof(TabNames), typeof(ButtonNames) }.SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Static)).Where(f => f.IsLiteral);

    private static IEnumerable<string> AllNames() => Fields().Select(f => (string)f.GetRawConstantValue()!);

    private static bool IsScreenOrTab(string label) => AppGuide.Screens.Any(s => s.Name == label || s.Tabs.Any(t => t.Name == label));

    private static IEnumerable<(string Name, XElement Root)> AllViews() =>
        Directory.EnumerateFiles(ViewFolder, "*.axaml").Select(f => (Path.GetFileNameWithoutExtension(f), XDocument.Load(f).Root!));

    private static string ViewFolder => Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App", "Views");

    private static XElement View(string name) => XDocument.Load(Path.Combine(ViewFolder, name + ".axaml")).Root!;

    private static bool IsClickable(XElement e) => e.Name.LocalName is "Button" or "MenuItem" or "SplitButton" or "CheckBox";

    private static bool Shows(XElement element, string label) => Texts(element, own: true).Any(t => Resolve(t) == label);

    private static string? LabelOf(XElement element) => Texts(element).Select(Resolve).FirstOrDefault(t => t is not null);

    private static IEnumerable<string> Texts(XElement element) => Texts(element, own: false);

    private static IEnumerable<string> Texts(XElement element, bool own)
    {
        string[] names = ["Content", "Header", "Text"];
        var elements = own ? [element] : element.DescendantsAndSelf().Where(e => e == element || (e.Name.LocalName == "TextBlock" && !e.Ancestors().TakeWhile(a => a != element).Any(a => IsClickable(a) || a.Name.LocalName.Contains("Flyout", StringComparison.Ordinal))));
        return elements.SelectMany(e => names.Select(n => e.Attribute(n)?.Value)).OfType<string>();
    }

    /// <summary>The words a person sees, or null when they come from the scan.</summary>
    private static string? Resolve(string text)
    {
        if (SharedName().Match(text) is { Success: true } shared)
        {
            var type = typeof(ScreenNames).Assembly.GetType($"LocalGuard.Core.Guide.{shared.Groups["type"].Value}")!;
            return (string)type.GetField(shared.Groups["name"].Value)!.GetRawConstantValue()!;
        }

        return text.StartsWith('{') || text.Length < 3 ? null : text;
    }

    private static string? TabKey(XElement view, string tab) =>
        view.Descendants().First(e => e.Attribute("Command")?.Value == "{Binding SelectSubViewCommand}" && LabelOf(e) == tab).Attribute("CommandParameter")?.Value;

    private static string? TabAround(XElement element) =>
        element.Ancestors().Select(a => TabSwitch().Match(a.Attribute("IsVisible")?.Value ?? string.Empty)).FirstOrDefault(m => m.Success)?.Groups["key"].Value;

    [GeneratedRegex(@"^\{x:Static g:(?<type>\w+)\.(?<name>\w+)\}$", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex SharedName();

    [GeneratedRegex(@"ActiveSubView.*ConverterParameter=(?<key>\w+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex TabSwitch();
}
