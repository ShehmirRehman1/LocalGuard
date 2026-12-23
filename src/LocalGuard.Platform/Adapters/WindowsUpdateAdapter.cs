using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;

namespace LocalGuard.Platform.Adapters;

public sealed class WindowsUpdateAdapter(ILocalGuardLogger logger) : WindowsUpdateAgentAdapter(logger)
{
    public override string Id => "WindowsUpdate";
    public override string DisplayName => "Windows Update";
    protected override string Criteria => WindowsUpdateCriteria.Software;
    protected override BrokerActionId InstallAction => BrokerActionId.WindowsUpdateInstall;
}
