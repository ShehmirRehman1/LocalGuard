namespace LocalGuard.Core.Planning;

/// <summary>Null means the state could not be read.</summary>
public sealed record PowerAndNetworkState(bool? OnBattery, bool? MeteredNetwork);

/// <summary>Decides whether a scheduled update run should wait for a better moment. Never applies to runs a person starts.</summary>
public static class UnattendedRunGate
{
    public static string? GetHoldReason(PowerAndNetworkState state, bool allowMetered)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.OnBattery == true) return "Scheduled updates were put off because this PC is running on battery. They run at the next scheduled time with the charger connected.";
        return state.MeteredNetwork == true && !allowMetered
            ? "Scheduled updates were put off because this internet connection is metered. They run at the next scheduled time on an unmetered connection."
            : null;
    }
}
