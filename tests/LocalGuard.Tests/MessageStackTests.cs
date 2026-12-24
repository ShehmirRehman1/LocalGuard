using Avalonia.Controls;
using Avalonia.VisualTree;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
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
    public void ALongMessageOrAProblem_StaysLonger()
    {
        Assert.Equal(4, MessageStack.TimeToRead(new("Saved.", ToastSeverity.Success)).TotalSeconds);
        Assert.Equal(7, MessageStack.TimeToRead(new("Failed.", ToastSeverity.Error)).TotalSeconds);
        Assert.InRange(MessageStack.TimeToRead(new(new string('x', 140), ToastSeverity.Success)).TotalSeconds, 9, 11);
    }
}
