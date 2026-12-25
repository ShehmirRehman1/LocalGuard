using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using LocalGuard.App.Pages;
using LocalGuard.App.Views;

namespace LocalGuard.Tests;

/// <summary>Uses the app like a person with a mouse, and notes for each row what a click on it gave.</summary>
internal sealed class AppWalk(MainWindow window, AppTestEnv env, Action settle)
{
    private const int OfOneKind = 3;
    private readonly StringBuilder _notes = new();

    public string Notes => _notes.ToString();

    public void Through(string area)
    {
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        var open = new Queue<string>([area]);
        while (open.TryDequeue(out var path))
        {
            // Of many pages of one kind, such as those of 200 apps, a few are enough to look at
            var parts = path.Split('/');
            var kind = parts.Length > 2 ? string.Join('/', parts[..^1]) : path;
            if (!seen.TryAdd("=" + path, 1) || (seen[kind] = seen.GetValueOrDefault(kind) + 1) > OfOneKind) continue;
            foreach (var next in Look(path, area)) open.Enqueue(next);
        }
    }

    private List<string> Look(string path, string area)
    {
        Open(path);
        var page = env.Main.Pages.Current!;
        WholeWindowTests.Picture(window, "k-" + path);
        _notes.AppendLine().AppendLine($"# {path} | {page.Title} | {page.Lead} | {Texts(page.Buttons)}");
        List<string> pages = [];
        if (page.Hint?.Path is { } hint) pages.Add(hint);
        for (var g = 0; g < page.Groups.Count; g++)
        {
            var group = page.Groups[g];
            _notes.AppendLine($"  [{group.Heading}] {group.Sign} {group.Detail} {group.Footer} {(group.HasMore ? group.MoreText : string.Empty)}");
            foreach (var (row, n) in group.Visible.Select((r, i) => (r, i)).ToList())
            {
                Note(row, "    ");
                if (row.Path is null) continue;
                if (!row.OpensHere) pages.Add(row.Path);
                else if (n < OfOneKind || area == "settings") Unfold(path, row.Id, $"{path}-{g}-{n}");
            }
        }

        return pages;
    }

    private void Unfold(string path, string id, string name)
    {
        Open(path);
        var row = env.Main.Pages.Current!.Groups.SelectMany(g => g.Visible).First(r => r.Id == id);
        var drawn = WholeWindowTests.Seen<Button>(window).FirstOrDefault(b => ReferenceEquals(b.DataContext, row));
        if (drawn is null) { _notes.AppendLine("      !! cannot be clicked"); return; }
        drawn.BringIntoView();
        settle();
        var place = drawn.TranslatePoint(new Point(drawn.Bounds.Width / 2, drawn.Bounds.Height / 2), window)!.Value;
        window.MouseDown(place, MouseButton.Left);
        window.MouseUp(place, MouseButton.Left);
        settle();
        row = env.Main.Pages.Current!.Groups.SelectMany(g => g.Visible).First(r => r.Id == id);
        if (row.Inside is not { } inside) { _notes.AppendLine("      !! the click gave nothing"); return; }
        // What was unfolded is what a person looks at now, so the picture has to show it
        if (WholeWindowTests.Seen<Button>(window).FirstOrDefault(b => ReferenceEquals(b.DataContext, row)) is { } head && head.TranslatePoint(default, window) is { Y: > 200 } at)
        {
            env.Main.Pages.Offset += at.Y - 120;
            settle();
        }

        WholeWindowTests.Picture(window, "f-" + name);
        _notes.AppendLine($"      > {row.InsideTitle} | {inside.Lead} | {string.Join(", ", row.EdgeButtons.Select(b => b.Text).Concat(row.LastButtons.Select(b => b.Text)))}");
        foreach (var group in row.InsideGroups)
        {
            _notes.AppendLine($"        [{group.Heading}] {group.Detail} {group.Footer} {(group.HasMore ? group.MoreText : string.Empty)}");
            foreach (var one in group.Visible.Take(8)) Note(one, "          ");
        }
    }

    private void Open(string path)
    {
        var parts = path.Split('/', 2);
        env.Main.Navigate(parts[0], parts.Length > 1 ? parts[1] : null);
        settle();
    }

    private void Note(Row row, string edge) =>
        _notes.AppendLine($"{edge}- {row.Title} | {row.Value} | {row.Note} | {(row.Switch is not null ? "switch" : row.OpensHere ? "unfolds" : row.Path is not null ? "page" : row.Outside is not null ? "outside" : row.Button?.Text ?? row.GetType().Name)}");

    private static string Texts(IEnumerable<PageButton> buttons) => string.Join(", ", buttons.Select(b => b.Text));
}
