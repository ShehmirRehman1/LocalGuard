using Xunit;

namespace LocalGuard.Tests;

/// <summary>For code that only means something on Windows, such as registry values and C:\ paths. Elsewhere the test counts as skipped, not as passed.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class WindowsFactAttribute : FactAttribute
{
    internal const string Reason = "Only for Windows";

    public WindowsFactAttribute() => Skip = OperatingSystem.IsWindows() ? null : Reason;
}

/// <summary>Like <see cref="WindowsFactAttribute"/>, with data.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class WindowsTheoryAttribute : TheoryAttribute
{
    public WindowsTheoryAttribute() => Skip = OperatingSystem.IsWindows() ? null : WindowsFactAttribute.Reason;
}
