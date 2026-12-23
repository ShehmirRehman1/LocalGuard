using System.Globalization;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Windows;

/// <param name="IsInCharge">False when another antivirus replaces Microsoft Defender, which makes these settings meaningless.</param>
public sealed record DefenderPreferences(bool IsInCharge, int? NetworkProtection, int? FolderProtection, int? CloudProtection)
{
    public int? Get(string valueName) => valueName switch
    {
        "EnableNetworkProtection" => NetworkProtection,
        "EnableControlledFolderAccess" => FolderProtection,
        "MAPSReporting" => CloudProtection,
        _ => null
    };
}

/// <summary>Compares the protection catalog with this PC.</summary>
public sealed class ProtectionReader(IRegistryReader registry)
{
    private const string Winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

    public void AddTo(SecurityPosture posture, DefenderPreferences defender)
    {
        ArgumentNullException.ThrowIfNull(posture);
        ArgumentNullException.ThrowIfNull(defender);

        foreach (var setting in ProtectionCatalog.All) Checks.Run($"security.protection.{setting.Id}", check => Add(setting, posture, defender, check));
    }

    private void Add(ProtectionSetting setting, SecurityPosture posture, DefenderPreferences defender, CheckScope check)
    {
        if (setting.IsDefenderPreference && !defender.IsInCharge)
        {
            check.NotApplicable("Another antivirus replaces Microsoft Defender, which this setting belongs to.");
            return;
        }

        var value = setting.IsDefenderPreference
            ? defender.Get(setting.ValueName)
            : ToNumber(registry.GetValue(RegistryArea.Machine, setting.KeyPath, setting.ValueName));
        var isUnreadable = check.HasFailures || (setting.IsDefenderPreference && value is null);
        var reason = setting.IsDefenderPreference ? "Microsoft Defender did not answer, so this could not be checked." : "Windows did not show this setting, so it could not be checked.";
        if (isUnreadable) check.CouldNotCheck(reason);

        if (setting.IsExtra) posture.ExtraProtections.Add(new ExtraProtection { Id = setting.Id, IsOn = isUnreadable ? null : setting.IsOn(value), CurrentValue = value });
        else posture.Checks.Add(isUnreadable ? Unreadable(setting, reason) : Describe(setting, value));
    }

    private SecurityCheckResult Describe(ProtectionSetting setting, int? value)
    {
        var isOn = setting.IsOn(value) ||
            (setting.WeakOnlyWithUserValue && setting.IsOn(ToNumber(registry.GetValue(RegistryArea.User, setting.KeyPath, setting.ValueName))));
        return new SecurityCheckResult
        {
            Id = $"protection.{setting.Id}",
            ProtectionId = setting.Id,
            CurrentValue = value,
            Title = setting.Title,
            Status = isOn ? HealthStatus.Healthy : setting.StatusWhenOff,
            PlainSummary = isOn ? setting.OnText : setting.OffText,
            TechnicalDetails = $"{(setting.IsDefenderPreference ? "Defender" : setting.KeyPath)}\\{setting.ValueName}={value?.ToString(CultureInfo.InvariantCulture) ?? "not set"}",
            RecommendedActionText = isOn ? null : setting.WhatChanges,
            SuggestedBrokerAction = isOn ? null : BrokerActionId.ProtectionTurnOn,
            Safety = isOn ? SafetyClassification.ReadOnly : SafetyClassification.Elevated
        };
    }

    private static SecurityCheckResult Unreadable(ProtectionSetting setting, string reason) => new()
    {
        Id = $"protection.{setting.Id}",
        ProtectionId = setting.Id,
        Title = setting.Title,
        Status = HealthStatus.Unknown,
        PlainSummary = reason,
        TechnicalDetails = $"{(setting.IsDefenderPreference ? "Defender" : setting.KeyPath)}\\{setting.ValueName} unreadable"
    };

    public SecurityCheckResult CheckAutomaticSignIn()
    {
        var isAutomatic = ToNumber(registry.GetValue(RegistryArea.Machine, Winlogon, "AutoAdminLogon")) == 1;
        var hasPassword = registry.GetValue(RegistryArea.Machine, Winlogon, "DefaultPassword") is string { Length: > 0 }; // never copied anywhere
        return new SecurityCheckResult
        {
            Id = "signin.automatic",
            Title = "Automatic Sign-in",
            Status = hasPassword ? HealthStatus.Critical : isAutomatic ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
            PlainSummary = hasPassword
                ? "Your sign-in password is saved in Windows settings where any program can read it."
                : isAutomatic
                    ? "Windows signs in by itself, so anyone who starts this PC gets in."
                    : "Windows asks for a sign-in when it starts.",
            TechnicalDetails = $"AutoAdminLogon={isAutomatic}; {(hasPassword ? "a readable password is saved" : "no readable password is saved")}",
            RecommendedActionText = hasPassword || isAutomatic
                ? "Turn automatic sign-in off (Start > netplwiz), then change this password."
                : null
        };
    }

    private static int? ToNumber(object? value) => value switch
    {
        int number => number,
        string text when int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) => number,
        _ => null
    };
}
