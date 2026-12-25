using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Security;

/// <summary>One Windows protection LocalGuard can switch on and put back exactly as it was.</summary>
public sealed record ProtectionSetting
{
    public required string Id { get; init; }
    public required string Title { get; init; }

    /// <summary>Registry key below HKEY_LOCAL_MACHINE, or empty for a Microsoft Defender preference.</summary>
    public string KeyPath { get; init; } = string.Empty;
    public required string ValueName { get; init; }

    /// <summary>Number of a Microsoft Defender attack rule, or empty.</summary>
    public string AttackRule { get; init; } = string.Empty;
    public required int OnValue { get; init; }

    /// <summary>Every value from this one up counts as switched on; null means only <see cref="OnValue"/> does.</summary>
    public int? OnFrom { get; init; }

    /// <summary>Highest value Windows understands. Anything else is never written.</summary>
    public required int MaxValue { get; init; }

    /// <summary>What a missing value means.</summary>
    public required bool IsOnWhenNotSet { get; init; }

    /// <summary>The weakness only exists when the same value is also set for the signed-in user.</summary>
    public bool WeakOnlyWithUserValue { get; init; }

    /// <summary>Windows ignores the weak value unless this other value in the same key is set too.</summary>
    public string? WeakOnlyWithValue { get; init; }

    /// <summary>True for an optional protection Windows leaves off; false for a safe default that something switched off.</summary>
    public bool IsExtra { get; init; }

    /// <summary>What an extra protection is about, such as "USB sticks".</summary>
    public string Topic { get; init; } = string.Empty;
    public HealthStatus StatusWhenOff { get; init; } = HealthStatus.AttentionRequired;
    public required string OnText { get; init; }
    public required string OffText { get; init; }
    public required string WhatChanges { get; init; }
    public required string MayBreak { get; init; }

    // Off, block, only record, not set, and warn with a way around it
    private static readonly int[] AttackRuleModes = [0, 1, 2, 5, 6];

    public bool IsDefenderPreference => KeyPath.Length == 0;
    public IEnumerable<int> KnownValues => AttackRule.Length > 0 ? AttackRuleModes : Enumerable.Range(0, MaxValue + 1);
    public bool IsOn(int? value) => value is { } v ? v == OnValue || v >= OnFrom : IsOnWhenNotSet;
}

/// <summary>
/// The complete list of protections LocalGuard may change. The elevated helper reads this same list, so it can never be
/// asked to write any other setting or value.
/// </summary>
public static partial class ProtectionCatalog
{
    /// <summary>Stands for "the value did not exist", which is different from zero.</summary>
    public const string NotSet = "not-set";

    public static IReadOnlyList<ProtectionSetting> All { get; } = [.. SafeDefaults(), .. Extras()];

    public static ProtectionSetting? Find(string? id) => All.FirstOrDefault(s => s.Id.Equals(id, StringComparison.Ordinal));

    /// <summary>Checks a requested change. Returns the reason to refuse it, or null when it is allowed.</summary>
    /// <param name="previous">Null to switch the protection on; otherwise the old value to put back.</param>
    public static string? ValidateChange(string? id, string? previous)
    {
        if (Find(id) is not { } setting) return "This protection setting is not in the catalog.";
        if (previous is null) return null;
        if (previous == NotSet) return setting is { IsDefenderPreference: true, AttackRule.Length: 0 } ? "A Defender preference always has a value." : null;
        return int.TryParse(previous, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && setting.KnownValues.Contains(value)
            ? null
            : "The previous value is not one Windows uses for this setting.";
    }
}
