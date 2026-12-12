# Privacy and diagnostic data

## Local diagnosis

Timeline and Statistics read selected Windows event logs using the current user's permissions. USB observations and marked moments are held in memory during the session. ezlog can read related records and available local diagnostic metadata to explain an incident. Current system state, such as a driver inventory, is shown separately from historical evidence. Demo mode uses fictional events.

## OpenAI analysis

When you request OpenAI analysis, ezlog sends a redacted projection of the selected diagnostic evidence. Large selections may be sampled. Use **Analysis options → Preview shared evidence** to see what the request includes. OpenAI may search the web to research the issue. Saved ChatGPT credentials are protected for the current Windows user, and the optional OpenAI API key is held for the current app session. Sign out or remove saved accounts from Settings.

## Copies and exports

- A redacted summary is available for copying. Review the preview before sharing.
- The diagnostic prompt ZIP can contain original Windows messages and XML, and can include graphics dumps if explicitly selected and readable. Such files can contain account names, device identifiers, paths and other private information. The ZIP is saved locally. Sharing it with another service is a separate action.
- A generated report can be copied, printed or saved as HTML. Review the text and its evidence before sharing. A report saved outside ezlog is a separate file.

Use demo screenshots or fabricated examples for public bug reports. See [SUPPORT.md](../SUPPORT.md).
