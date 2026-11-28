# AWS IAM Policy Analyzer

A simple Python-based tool that analyses AWS IAM policy JSON files and identifies potentially risky permissions.

This project was developed as a beginner-level cybersecurity project to understand AWS Identity and Access Management (IAM), Python programming, and basic cloud security concepts.

Features

- Reads  AWS IAM policies in JSON  format.
- Detects  potentially dangerous IAM permissions.
- Identifies wildcard permissions  such as `*` and `iam:*`.
- Checks for possible privilege escalation permissions.
- Detects unrestricted `iam:PassRole` permissions.
- Identifies sensitive S3 data access.
- Assigns severity levels to  security findings.
- Supports multiple policy files.
- Generates normal  text or JSON  reports.

Technologies Used

- Python 3
- JSON
- Regular Expressions (`re`)
- Argument  Parsing (`argparse`)

Project Structure

```
IAM_Analyzer/
│
├── iam_analyzer.py
├── policy.json
└── README.md
```

Requirements

- Python 3.8 or above.
- No external Python libraries are required.

Installation

1. Download or clone this project.
2. Open the project folder in CMD or PowerShell.
3. Make sure Python is  installed.

Check your Python version:

```bash
python --version
```

Usage

Run the analyzer using:

```bash
python iam_analyzer.py policy.json
```




Severity Levels

| Severity | Description |
|---|---|
| CRITICAL | Potentially dangerous permissions that may enable privilege escalation. |
| HIGH | Broad or unrestricted permissions. |
| MEDIUM | Permissions involving sensitive resources or data. |
| LOW | Lower-risk permissions identified by the analyzer. |

How It Works

1. The user provides an IAM policy JSON file.
2. Python reads and parses the JSON data.
3. The analyzer examines the policy statements.
4. It checks permissions against predefined security rules.
5. Potential security issues are assigned severity levels.
6. The findings are displayed as a report.

Limitations

- Uses predefined rules to identify security risks.
- Does not perform a complete AWS security audit.
- Does not evaluate every possible IAM policy interaction.
- Some findings may require manual verification.
- Does not connect directly to an AWS account.

Disclaimer

This tool is intended for educational purposes and basic IAM policy analysis. Its findings are potential security risks, not guaranteed vulnerabilities. Always verify results before making security decisions.

