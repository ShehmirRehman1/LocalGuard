using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.VisualTree;
using LocalGuard.App;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// Some of our styles reach into the theme by the name of a part. When an update of the theme renames that part,
/// nothing fails, the style is only no longer used. This opens the real theme without a window and looks for every part.
/// </summary>
[Collection(nameof(OpensTheApp))]
public sealed partial class ThemePartsTests
{
    [Fact]
    public async Task EveryNamedPartInOurStyles_ExistsInTheTheme()
    {
        var wanted = NamedParts().ToList();
        Assert.True(wanted.Count >= 9, $"Only {wanted.Count} parts were read from Controls.axaml.");

        var missing = await AppThread.Session.Dispatch(() => wanted.Where(w => !HasPart(w.Control, w.Type, w.Name)).Select(w => $"{w.Control} → {w.Type}#{w.Name}").ToList(), TestContext.Current.CancellationToken);

        Assert.True(missing.Count == 0, "The theme no longer has: " + string.Join(", ", missing));
    }

    private static bool HasPart(string control, string type, string name)
    {
        TemplatedControl shown = control switch
        {
            "TextBox" => new TextBox(),
            "ComboBox" => new ComboBox { ItemsSource = new[] { "a" }, SelectedIndex = 0, IsDropDownOpen = true },
            "ToggleSwitch" => new ToggleSwitch { IsChecked = true },
            "SplitButton" => new SplitButton { Content = "a" },
            "Expander" => new Expander { IsExpanded = true, Content = "a" },
            "DataGridRow" => new DataGridRow(),
            _ => throw new ArgumentOutOfRangeException(nameof(control), control, "Say here how to make this control.")
        };
        var window = new Window { Content = shown };
        window.Show();
        try
        {
            shown.ApplyTemplate();
            var parts = shown.GetVisualDescendants().Concat(shown.GetVisualDescendants().OfType<Popup>().Select(p => p.Child).OfType<Visual>().SelectMany(c => c.GetSelfAndVisualDescendants()));
            return parts.OfType<Control>().Any(c => c.Name == name && c.GetType().Name == type);
        }
        finally
        {
            window.Close();
        }
    }

    private static IEnumerable<(string Control, string Type, string Name)> NamedParts() =>
        PartSelector().Matches(File.ReadAllText(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App", "Themes", "Controls.axaml")))
            .Select(m => (m.Groups["control"].Value, m.Groups["type"].Value, m.Groups["name"].Value)).Distinct();

    [GeneratedRegex(@"(?<control>[A-Z]\w+)[.:\w-]* /template/ (?<type>\w+)#(?<name>\w+)", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex PartSelector();
}

/// <summary>The app's look, without its start-up work. It really draws, so tests can take pictures.</summary>
public sealed class ThemeOnly : App.App
{
    public override void OnFrameworkInitializationCompleted()
    {
    }

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<ThemeOnly>().UseSkia().WithInterFont().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}

/// <summary>There is only one app per process, and it belongs to one thread. Tests that open it run alone, after all others.</summary>
[CollectionDefinition(nameof(OpensTheApp), DisableParallelization = true)]
public sealed class OpensTheApp : ICollectionFixture<AppThread>;

/// <summary>The one thread of the window. Drawings that all windows share belong to it, in the real app too.</summary>
public sealed class AppThread : IAsyncDisposable
{
    public static HeadlessUnitTestSession Session { get; private set; } = null!;

    public AppThread() => Session = HeadlessUnitTestSession.StartNew(typeof(ThemeOnly), AvaloniaTestIsolationLevel.PerTest);

    public ValueTask DisposeAsync() => Session.DisposeAsync();
}
