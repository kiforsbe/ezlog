using Ezlog.Core;

namespace Ezlog.Windows;

public static class WindowsDiagnosticOriginals
{
    public static IReadOnlyList<DiagnosticOriginalArtifact> Find(DiagnosticBundle bundle)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidates = new List<DiagnosticOriginalArtifact>();
        foreach (var item in bundle.Records)
        {
            if (GraphicsReportEvidence.ReadAttachmentName(item.Record) is not { } file ||
                !item.Record.Fields.TryGetValue("AttachedFiles", out var attachments) || !seen.Add(file))
                continue;

            var path = WindowsGraphicsDump.ResolvePath(windows, file, attachments);
            candidates.Add(new DiagnosticOriginalArtifact(item.Reference, file, ".dmp", () => path is null
                ? throw new IOException("Windows did not report an attachment in this computer's live-dump directory.")
                : File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)));
        }
        return candidates;
    }
}
