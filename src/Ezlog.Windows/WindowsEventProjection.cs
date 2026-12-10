using System.Buffers;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Ezlog.Core;
using CoreEventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

internal static class WindowsEventProjection
{
    private const int MaxEvidenceCharacters = 128 * 1024;
    private static readonly XNamespace NativeNamespace = "http://schemas.microsoft.com/win/2004/08/events/event";

    internal static CoreEventRecord? Convert(System.Diagnostics.Eventing.Reader.EventRecord source, string fallbackChannel)
    {
        var xml = ReadText(source.ToXml);
        var fields = Decode(xml);
        var timestamp = fields.Timestamp ?? (source.TimeCreated is { } created
            ? new DateTimeOffset(created).ToUniversalTime()
            : (DateTimeOffset?)null);
        if (timestamp is not { } validTimestamp)
            return null;

        return new CoreEventRecord(source.LogName ?? fallbackChannel, source.ProviderName ?? "Unknown provider",
            source.Id, source.Version ?? 0, source.RecordId ?? 0, validTimestamp, fields.Fields,
            ReadText(source.FormatDescription), xml);
    }

    internal static (DateTimeOffset? Timestamp, IReadOnlyDictionary<string, string> Fields) Decode(string? xml)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(xml))
            return (null, fields);

        XElement root;
        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                MaxCharactersInDocument = MaxEvidenceCharacters,
                XmlResolver = null
            });
            root = XElement.Load(reader);
        }
        catch (XmlException)
        {
            return (null, fields);
        }

        var system = root.Element(NativeNamespace + "System");
        var xmlTimestamp = (string?)system?.Element(NativeNamespace + "TimeCreated")?.Attribute("SystemTime");
        DateTimeOffset? timestamp = DateTimeOffset.TryParse(xmlTimestamp, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var parsed) ? parsed.ToUniversalTime() : null;

        var ordinal = 0;
        foreach (var data in root.Element(NativeNamespace + "EventData")?.Elements(NativeNamespace + "Data") ?? [])
        {
            ordinal++;
            var name = (string?)data.Attribute("Name") ?? $"param{ordinal.ToString(CultureInfo.InvariantCulture)}";
            fields.TryAdd(name, data.Value);
        }

        foreach (var data in root.Element(NativeNamespace + "UserData")?.Descendants().Where(data => !data.HasElements) ?? [])
            fields.TryAdd(data.Name.LocalName, data.Value);

        if (system?.Element(NativeNamespace + "Level") is { } level)
            fields.TryAdd("WindowsLevel", level.Value);

        fields.Remove("SystemActivityId");
        var activity = (string?)system?.Element(NativeNamespace + "Correlation")?.Attribute("ActivityID");
        if (Guid.TryParse(activity, out var activityId) && activityId != Guid.Empty)
            fields.Add("SystemActivityId", activityId.ToString("D"));
        AddRuntimeIdentity(system, fields);
        AddMsiIdentity(root, system, fields);
        return (timestamp, fields);
    }

    private static void AddRuntimeIdentity(XElement? system, IDictionary<string, string> fields)
    {
        var channel = (string?)system?.Element(NativeNamespace + "Channel");
        var provider = (string?)system?.Element(NativeNamespace + "Provider")?.Attribute("Name");
        if (!string.Equals(channel, "Application", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(provider, ".NET Runtime", StringComparison.OrdinalIgnoreCase) ||
            (string?)system?.Element(NativeNamespace + "EventID") != "1026" ||
            (string?)system?.Element(NativeNamespace + "Version") != "0")
            return;

        fields.Remove("ExecutionProcessId");
        var process = (string?)system?.Element(NativeNamespace + "Execution")?.Attribute("ProcessID");
        if (uint.TryParse(process, NumberStyles.None, CultureInfo.InvariantCulture, out var processId) && processId != 0)
            fields.Add("ExecutionProcessId", processId.ToString(CultureInfo.InvariantCulture));
    }

    private static void AddMsiIdentity(XElement root, XElement? system, IDictionary<string, string> fields)
    {
        var channel = (string?)system?.Element(NativeNamespace + "Channel");
        var provider = (string?)system?.Element(NativeNamespace + "Provider")?.Attribute("Name");
        var id = (string?)system?.Element(NativeNamespace + "EventID");
        var version = (string?)system?.Element(NativeNamespace + "Version");
        if (!string.Equals(channel, "Application", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(provider, "MsiInstaller", StringComparison.OrdinalIgnoreCase) ||
            id is not ("1033" or "11707" or "11708") || version != "0")
            return;

        var process = (string?)system?.Element(NativeNamespace + "Execution")?.Attribute("ProcessID");
        if (uint.TryParse(process, NumberStyles.None, CultureInfo.InvariantCulture, out var processId) && processId > 0)
            fields.TryAdd("ExecutionProcessId", processId.ToString(CultureInfo.InvariantCulture));

        // Classic MSI records can start their binary payload with the ASCII braced product code.
        // Only accept that prefix when it decodes as a complete nonempty GUID.
        const int productCodeCharacters = 38;
        var hex = ((string?)root.Element(NativeNamespace + "EventData")?.Element(NativeNamespace + "Binary")).AsSpan().Trim();
        Span<byte> productCode = stackalloc byte[productCodeCharacters];
        if (hex.Length >= productCodeCharacters * 2 &&
            System.Convert.FromHexString(hex[..(productCodeCharacters * 2)], productCode, out _, out _) == OperationStatus.Done &&
            Guid.TryParseExact(Encoding.ASCII.GetString(productCode), "B", out var guid) && guid != Guid.Empty)
            fields.TryAdd("MsiProductCode", guid.ToString("D"));
    }

    internal static DateTimeOffset? ReadTimestamp(System.Diagnostics.Eventing.Reader.EventRecord source) =>
        Decode(ReadText(source.ToXml)).Timestamp ??
        (source.TimeCreated is { } created ? new DateTimeOffset(created).ToUniversalTime() : null);

    private static string? ReadText(Func<string?> read)
    {
        try
        {
            var text = read();
            return text?.Length <= MaxEvidenceCharacters ? text : null;
        }
        catch (EventLogException)
        {
            return null;
        }
    }
}
