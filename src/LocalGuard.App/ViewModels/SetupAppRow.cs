using CommunityToolkit.Mvvm.ComponentModel;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>One app of a setup list that this PC does not have.</summary>
public sealed partial class SetupAppRow(ManifestPackageEntry app) : ObservableObject
{
    public ManifestPackageEntry App { get; } = app;

    [ObservableProperty] private bool _isTicked = app.CanAutoInstall;
    [ObservableProperty] private string _note = app.CanAutoInstall ? string.Empty : "LocalGuard cannot install apps from this source.";
}
