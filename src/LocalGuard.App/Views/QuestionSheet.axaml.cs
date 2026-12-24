using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using LocalGuard.App.ViewModels;

namespace LocalGuard.App.Views;

/// <summary>Asks before a change, inside the window. Whatever is not a clear yes is a no.</summary>
public sealed partial class QuestionSheet : UserControl
{
    private TaskCompletionSource<bool>? _answer;

    public QuestionSheet() => InitializeComponent();

    /// <summary>A second question answers the first one with no.</summary>
    public Task<bool> AskAsync(Question question)
    {
        ArgumentNullException.ThrowIfNull(question);
        Answer(false);
        _answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        DataContext = question;
        IsVisible = true;

        // Enter must never delete something by accident
        Dispatcher.UIThread.Post(() => (question.IsDestructive ? No : Yes).Focus(NavigationMethod.Tab), DispatcherPriority.Loaded);
        return _answer.Task;
    }

    /// <summary>The window goes away, so nobody can say yes.</summary>
    public void Cancel() => Answer(false);

    protected override void OnKeyDown(KeyEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Key == Key.Escape)
        {
            Answer(false);
            e.Handled = true;
        }

        base.OnKeyDown(e);
    }

    private void OnNo(object? sender, RoutedEventArgs e) => Answer(false);

    private void OnYes(object? sender, RoutedEventArgs e) => Answer(true);

    private void Answer(bool isYes)
    {
        IsVisible = false;
        var waiting = _answer;
        _answer = null;
        waiting?.TrySetResult(isYes);
    }
}
