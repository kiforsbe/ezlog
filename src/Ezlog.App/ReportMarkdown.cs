using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Ezlog.App;

internal static partial class ReportMarkdown
{
    internal static string Plain(string text) => Inline().Replace(text, match =>
        match.Groups["marker"].Success ? match.Value : Content(match));

    internal static void AppendBody(StringBuilder html, AnalysisSection section)
    {
        using var reader = new StringReader(section.Text);
        var paragraph = new StringBuilder();
        string? list = null;
        while (reader.ReadLine() is { } line)
        {
            var item = ListItem().Match(line);
            if (item.Success)
            {
                FlushParagraph();
                var number = item.Groups["number"].Value;
                var tag = number.Length > 0 ? "ol" : "ul";
                if (list != tag)
                {
                    EndList();
                    html.Append('<').Append(tag).AppendLine(">");
                    list = tag;
                }

                html.Append("<li");
                if (int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                    html.Append(" value=\"").Append(value.ToString(CultureInfo.InvariantCulture)).Append('"');
                html.Append('>');
                AppendInline(html, item.Groups["text"].Value, section);
                html.AppendLine("</li>");
                continue;
            }

            EndList();
            if (string.IsNullOrWhiteSpace(line))
                FlushParagraph();
            else
            {
                if (paragraph.Length > 0)
                    paragraph.AppendLine();
                paragraph.Append(line);
            }
        }
        EndList();
        FlushParagraph();

        void EndList()
        {
            if (list is null)
                return;
            html.Append("</").Append(list).AppendLine(">");
            list = null;
        }

        void FlushParagraph()
        {
            if (paragraph.Length == 0)
                return;
            html.Append("<p>");
            AppendInline(html, paragraph.ToString(), section);
            html.AppendLine("</p>");
            paragraph.Clear();
        }
    }

    internal static void AppendInline(StringBuilder html, string text, AnalysisSection section) =>
        AppendInline(html, text, section, depth: 0);

    private static void AppendInline(StringBuilder html, string text, AnalysisSection section, int depth)
    {
        if (depth >= 4)
        {
            html.Append(WebUtility.HtmlEncode(text));
            return;
        }

        var position = 0;
        foreach (Match match in Inline().Matches(text))
        {
            html.Append(WebUtility.HtmlEncode(text[position..match.Index]));
            position = match.Index + match.Length;
            if (match.Groups["marker"].Success)
            {
                var marker = match.Value;
                var source = section.Sources.FirstOrDefault(citation => citation.Marker == marker);
                if (source is not null)
                    Link(source.Source.Url.AbsoluteUri, marker, source.Source.Title);
                else if (int.TryParse(marker.AsSpan(1, marker.Length - 2), NumberStyles.None, CultureInfo.InvariantCulture,
                        out var number) && section.References.Contains(number))
                    Link($"#evidence-{number}", marker, $"Windows record {number}");
                else
                    html.Append(WebUtility.HtmlEncode(marker));
                continue;
            }

            var value = Content(match);
            var tag = match.Groups["code"].Success ? "code" :
                match.Groups["bold"].Success ? "strong" : "em";
            html.Append('<').Append(tag).Append('>');
            if (tag == "code")
                html.Append(WebUtility.HtmlEncode(value));
            else
                AppendInline(html, value, section, depth + 1);
            html.Append("</").Append(tag).Append('>');
        }
        html.Append(WebUtility.HtmlEncode(text[position..]));

        void Link(string url, string label, string title) =>
            html.Append("<a href=\"").Append(WebUtility.HtmlEncode(url)).Append("\" title=\"")
                .Append(WebUtility.HtmlEncode(title)).Append("\">")
                .Append(WebUtility.HtmlEncode(label)).Append("</a>");
    }

    [GeneratedRegex(@"^(?: {0,3})(?:[-+*]|(?<number>[0-9]{1,9})[.)])[ \t]+(?<text>.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex ListItem();

    private static string Content(Match match) =>
        match.Groups["code"].Success ? match.Groups["code"].Value :
        match.Groups["bold"].Success ? match.Groups["bold"].Value : match.Groups["italic"].Value;

    [GeneratedRegex(
        @"(?<!`)`(?<code>[^`\r\n]+)`(?!`)|\*\*(?<bold>[^*\s](?:[^*\r\n]*?[^*\s])?)\*\*|(?<!\w)__(?<bold>[^_\s](?:[^_\r\n]*?[^_\s])?)__(?!\w)|(?<!\*)\*(?<italic>[^*\s](?:[^*\r\n]*?[^*\s])?)\*(?!\*)|(?<![\w_])_(?<italic>[^_\s](?:[^_\r\n]*?[^_\s])?)_(?![\w_])|(?<marker>\[S?[0-9]+\])",
        RegexOptions.CultureInvariant)]
    private static partial Regex Inline();
}
