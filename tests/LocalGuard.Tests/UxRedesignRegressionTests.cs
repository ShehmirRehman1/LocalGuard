using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class UxRedesignRegressionTests
{
    [Fact]
    public void BrokerErrorTranslator_ClassifiesTruthfullyAndStripsRawProcessPaths()
    {
        Assert.Equal(ToastSeverity.Success, BrokerErrorTranslator.ClassifyStatusMessage("5 succeeded, 0 failed"));
        Assert.Equal(ToastSeverity.Success, BrokerErrorTranslator.ClassifyStatusMessage("Cleanup complete · 0 errors"));
        Assert.Equal(ToastSeverity.Warning, BrokerErrorTranslator.ClassifyStatusMessage("AttentionRequired · 2 checks need review"));
        Assert.Equal(ToastSeverity.Error, BrokerErrorTranslator.ClassifyStatusMessage("Action did not complete: helper denied"));
        Assert.Equal(ToastSeverity.Error, BrokerErrorTranslator.ClassifyStatusMessage("1 succeeded, 2 failed"));

        var rawError = "An error occurred trying to start process 'C:\\Users\\alice\\App\\LocalGuard.Broker.exe' with working directory 'C:\\foo'. Access denied.";
        var friendly = BrokerErrorTranslator.ToUserMessage(BrokerActionId.DismCheckHealth, rawError);
        Assert.DoesNotContain(".exe", friendly, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("C:\\Users", friendly, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Administrator helper", friendly, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FormattingConverters_ReturnConsumerFriendlyStrings()
    {
        var utc = new DateTimeOffset(2026, 6, 15, 18, 30, 0, TimeSpan.Zero);
        var formattedDate = (string)UtcToLocalDisplayConverter.Instance.Convert(utc, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.DoesNotContain("2026-06-15T18:30", formattedDate, StringComparison.Ordinal);
        Assert.DoesNotContain("UTC", formattedDate, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Jun 15", formattedDate, StringComparison.Ordinal);

        Assert.Equal("<1s", DurationMsToHumanConverter.Instance.Convert(850L, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("2.4s", DurationMsToHumanConverter.Instance.Convert(2400L, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("1m 15s", DurationMsToHumanConverter.Instance.Convert(75000L, typeof(string), null, CultureInfo.InvariantCulture));

        Assert.Equal("450 MB", MbToHumanSizeConverter.Instance.Convert(450.0, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("1.5 GB", MbToHumanSizeConverter.Instance.Convert(1536.0, typeof(string), null, CultureInfo.InvariantCulture));

        Assert.Equal("WinGet", SourceIdToDisplayNameConverter.Instance.Convert("winget", typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("Chocolatey", SourceIdToDisplayNameConverter.Instance.Convert("choco", typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("npm", SourceIdToDisplayNameConverter.Instance.Convert("npm", typeof(string), null, CultureInfo.InvariantCulture));

        var capped = (string)FileCountCappedConverter.Instance.Convert(5000, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Contains("+", capped, StringComparison.Ordinal);
    }

    private sealed class NoOpBrokerClient : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new BrokerResult { Succeeded = true });

        public Task<BrokerBatchResult> ExecuteBatchAsync(
            BrokerBatchRequest request,
            Action<BrokerStreamEvent>? onEvent = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true });
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }
}
