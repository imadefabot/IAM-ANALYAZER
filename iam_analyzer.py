# my iam policy checker
# usage: python iam_analyzer.py policy.json

import argparse
import json
import re
import sys

# used for sorting, 0 is the worst
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# with these someone could make themselves admin
ESCALATION_ACTIONS = [
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:AddUserToGroup",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "lambda:UpdateFunctionCode",
]

# these are bad when used together
ESCALATION_COMBOS = [
    ["iam:PassRole", "ec2:RunInstances"],
    ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
    ["iam:PassRole", "cloudformation:CreateStack"],
    ["iam:PassRole", "glue:CreateDevEndpoint"],
]

# stuff that messes with logs
LOGGING_ACTIONS = [
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "cloudtrail:UpdateTrail",
    "guardduty:DeleteDetector",
    "config:StopConfigurationRecorder",
    "logs:DeleteLogGroup",
]

# reading private data
DATA_ACCESS_ACTIONS = [
    "s3:GetObject",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "kms:Decrypt",
    "dynamodb:Scan",
    "rds:CopyDBSnapshot",
    "ec2:ModifySnapshotAttribute",
]

# deleting stuff
DESTRUCTIVE_ACTIONS = [
    "s3:DeleteBucket",
    "s3:DeleteObject",
    "ec2:TerminateInstances",
    "rds:DeleteDBInstance",
    "dynamodb:DeleteTable",
    "kms:ScheduleKeyDeletion",
]


def as_list(value):
    # aws lets you write "x" or ["x"] so always make it a list
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def matches(pattern, action):
    # * and ? work like wildcards in iam
    regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(regex, action, re.IGNORECASE) is not None


def granted(patterns, actions):
    found = []
    for action in actions:
        for p in patterns:
            if matches(p, action):
                found.append(action)
                break
    return found


def finding(severity, statement, title, detail):
    return {
        "severity": severity,
        "statement": statement,
        "title": title,
        "detail": detail,
    }


def lower_severity(severity, has_condition):
    # conditions make it less risky so drop it one level
    if not has_condition:
        return severity
    levels = list(SEVERITY_ORDER)
    return levels[min(levels.index(severity) + 1, len(levels) - 1)]


def is_public(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if "*" in as_list(value):
                return True
    return False


def check_statement(statement, label):
    # only care about Allow
    if statement.get("Effect") != "Allow":
        return []

    results = []
    actions = as_list(statement.get("Action"))
    resources = as_list(statement.get("Resource"))
    conditional = bool(statement.get("Condition"))
    all_resources = "*" in resources

    def add(severity, title, detail):
        severity = lower_severity(severity, conditional)
        if conditional:
            detail += " (limited by a Condition, please review it)"
        results.append(finding(severity, label, title, detail))

    if is_public(statement.get("Principal")):
        add("CRITICAL", "Public access", "Principal '*' lets anyone use this permission")

    if "NotPrincipal" in statement:
        add("HIGH", "NotPrincipal with Allow", "Grants access to everyone except those listed")

    if "NotAction" in statement:
        add("HIGH", "NotAction with Allow", "Grants every action except those listed")

    if "NotResource" in statement:
        add("HIGH", "NotResource with Allow", "Applies to every resource except those listed")

    full_wildcard = any(a in ("*", "*:*") for a in actions)

    if full_wildcard:
        if all_resources:
            add("CRITICAL", "Full administrator access", "All actions on all resources")
        else:
            add("HIGH", "All actions allowed", "Every action is allowed on the listed resources")
        # already the worst case, stop here
        return results

    for action in actions:
        if action.endswith(":*"):
            add("HIGH", "Service wildcard", f"'{action}' allows every action in the service")
        elif "*" in action:
            add("LOW", "Partial wildcard", f"'{action}' may allow more than intended")

    scope = "on all resources" if all_resources else "on the listed resources"

    for action in granted(actions, ESCALATION_ACTIONS):
        severity = "CRITICAL" if all_resources else "HIGH"
        add(severity, "Privilege escalation", f"{action} {scope}")

    if all_resources:
        for action in granted(actions, ["iam:PassRole"]):
            add("HIGH", "Unrestricted PassRole", f"{action} can pass any role to a service")

        for action in granted(actions, DATA_ACCESS_ACTIONS):
            add("MEDIUM", "Sensitive data access", f"{action} {scope}")

        for action in granted(actions, DESTRUCTIVE_ACTIONS):
            add("MEDIUM", "Destructive action", f"{action} {scope}")

    for action in granted(actions, LOGGING_ACTIONS):
        add("HIGH", "Logging or monitoring tampering", f"{action} {scope}")

    return results


def check_combos(statements):
    # collect actions from all statements first
    patterns = []
    for statement in statements:
        if statement.get("Effect") == "Allow":
            actions = as_list(statement.get("Action"))
            if not any(a in ("*", "*:*") for a in actions):
                patterns.extend(actions)

    results = []
    for combo in ESCALATION_COMBOS:
        if len(granted(patterns, combo)) == len(combo):
            detail = " + ".join(combo) + " can be chained to gain a stronger role"
            results.append(finding("HIGH", "Whole policy", "Escalation combination", detail))
    return results


def check_policy(policy):
    if not isinstance(policy, dict) or "Statement" not in policy:
        raise ValueError("policy must be a JSON object with a 'Statement' key")

    statements = as_list(policy["Statement"])
    for s in statements:
        if not isinstance(s, dict):
            raise ValueError("every statement must be a JSON object")

    results = []
    for number, statement in enumerate(statements, start=1):
        label = statement.get("Sid") or f"Statement {number}"
        results.extend(check_statement(statement, label))

    results.extend(check_combos(statements))
    return sorted(results, key=lambda r: SEVERITY_ORDER[r["severity"]])


def print_report(path, results):
    print(f"\n{path}")
    print("-" * len(path))
    if not results:
        print("No threats found by the current rules.")
        return
    for r in results:
        print(f"[{r['severity']}] {r['title']} ({r['statement']})")
        print(f"    {r['detail']}")
    print(f"\nTotal findings: {len(results)}")


def main():
    parser = argparse.ArgumentParser(description="Analyze AWS IAM policy files for threats")
    parser.add_argument("files", nargs="+", help="IAM policy JSON files")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args()

    report = {}
    failed = False

    for path in args.files:
        try:
            with open(path, encoding="utf-8-sig") as handle:
                report[path] = check_policy(json.load(handle))
        except (OSError, ValueError) as error:
            print(f"Error in {path}: {error}", file=sys.stderr)
            failed = True

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for path, results in report.items():
            print_report(path, results)

    if failed:
        sys.exit(2)

    # exit with 1 if something bad was found
    for results in report.values():
        for r in results:
            if r["severity"] == "CRITICAL" or r["severity"] == "HIGH":
                sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
