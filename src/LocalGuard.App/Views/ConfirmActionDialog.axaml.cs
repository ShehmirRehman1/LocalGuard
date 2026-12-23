using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Models;
using Ursa.Controls;

namespace LocalGuard.App.Views;

public partial class ConfirmActionDialog : UrsaWindow
{
    public ConfirmActionDialog()
    {
        InitializeComponent();
    }

    public ConfirmActionDialog(string actionTitle, string target, SafetyClassification safety, string reason)
        : this(ActionConfirmationSpec.FromBasic(actionTitle, target, safety, reason))
    {
    }

    public ConfirmActionDialog(ActionConfirmationSpec spec) : this()
    {
        Title = spec.Title;
        ActionTitleBlock.Text = spec.Title;
        TargetTextBlock.Text = string.IsNullOrWhiteSpace(spec.Target) ? "This PC" : spec.Target;
        ReasonTextBlock.Text = spec.WhatChanges;
        UntouchedTextBlock.Text = spec.WhatStaysUntouched;
        ElevationTextBlock.Text = spec.ElevationNote;
        AdminPromptTextBlock.Text = spec.AdminPromptNote;
        AdminPromptRow.IsVisible = !string.IsNullOrWhiteSpace(spec.AdminPromptNote);
        UndoTextBlock.Text = spec.UndoNote;
        ConfirmButton.Content = spec.ConfirmVerb;

        SafetyTextBlock.Text = (string)SafetyClassificationToLabelConverter.Instance.Convert(
            spec.Safety, typeof(string), null, System.Globalization.CultureInfo.InvariantCulture);

        if (SafetyClassificationToBrushConverter.Instance.Convert(
                spec.Safety, typeof(IBrush), null, System.Globalization.CultureInfo.InvariantCulture) is IBrush fg)
        {
            SafetyTextBlock.Foreground = fg;
            SafetyDot.Fill = fg;
        }
        if (SafetyClassificationToTintBackgroundConverter.Instance.Convert(
                spec.Safety, typeof(IBrush), null, System.Globalization.CultureInfo.InvariantCulture) is IBrush bg)
        {
            SafetyPill.Background = bg;
        }
        if (SafetyClassificationToTintBorderConverter.Instance.Convert(
                spec.Safety, typeof(IBrush), null, System.Globalization.CultureInfo.InvariantCulture) is IBrush border)
        {
            SafetyPill.BorderBrush = border;
        }

        if (spec.IsDestructive)
        {
            ConfirmButton.Classes.Remove("lg-btn-primary");
            ConfirmButton.Classes.Add("lg-btn-danger");
        }
    }

    private void OnCancelClick(object? sender, RoutedEventArgs e) => Close(false);
    private void OnConfirmClick(object? sender, RoutedEventArgs e) => Close(true);
}
