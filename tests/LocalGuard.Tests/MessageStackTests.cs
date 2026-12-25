using Avalonia.Controls;
using Avalonia.VisualTree;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

[Collection(nameof(OpensTheApp))]
public sealed class MessageStackTests
{
    [Fact]
    public Task Messages_ShowTheirWords_AndGoAwayWithAClick() => AppThread.Session.Dispatch(() =>
    {
        var stack = new MessageStack();
        var window = new Window { Content = stack, Width = 800, Height = 600 };
        window.Show();
        string[] Seen()
        {
            window.UpdateLayout();
            return [.. stack.GetVisualDescendants().OfType<TextBlock>().Select(t => t.Text ?? string.Empty)];
        }

        stack.Show(new ToastNotification("First", ToastSeverity.Info));
        stack.Show(new ToastNotification("Second", ToastSeverity.Error));
        stack.Show(new ToastNotification("Third", ToastSeverity.Success));
        Assert.Equal(["Second", "Third"], Seen());
        stack.Show(new ToastNotification("Third", ToastSeverity.Success));
        Assert.Equal(["Second", "Third"], Seen());

        stack.GetVisualDescendants().OfType<Button>().First().RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(["Third"], Seen());
        window.Close();
    }, TestContext.Current.CancellationToken);

    [Fact]
    public Task AMessageAboutAPage_OpensIt() => AppThread.Session.Dispatch(() =>
    {
        List<string> opened = [];
        var stack = new MessageStack { OpenPage = opened.Add };
        var window = new Window { Content = stack, Width = 800, Height = 600 };
        window.Show();
        stack.Show(new ToastNotification("Saved.", ToastSeverity.Success));
        stack.Show(new ToastNotification("3 problems.", ToastSeverity.Warning, "home"));
        window.UpdateLayout();
        foreach (var message in stack.GetVisualDescendants().OfType<Button>().ToList()) message.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(["home"], opened);
        window.Close();
    }, TestContext.Current.CancellationToken);

    [Fact]
    public void AfterAScan_TheMessageCountsWhatHomeLists()
    {
        var scan = new DeviceScanSnapshot { Findings = [.. Enumerable.Range(1, 18).Select(i => new DiagnosticFinding { RuleId = $"example.{i}", Title = "x" })] };
        Assert.StartsWith("5 problems.", MainViewModel.Summarize(scan, 5).Text, StringComparison.Ordinal);
        Assert.StartsWith("No problem found", MainViewModel.Summarize(scan, 0).Text, StringComparison.Ordinal);
    }

    [Fact]
    public void ALongMessageOrAProblem_StaysLonger()
    {
        Assert.Equal(4, MessageStack.TimeToRead(new("Saved.", ToastSeverity.Success)).TotalSeconds);
        Assert.Equal(7, MessageStack.TimeToRead(new("Failed.", ToastSeverity.Error)).TotalSeconds);
        Assert.InRange(MessageStack.TimeToRead(new(new string('x', 140), ToastSeverity.Success)).TotalSeconds, 9, 11);
    }
}
