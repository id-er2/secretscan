#!/usr/bin/env python3
"""Check local source and config files for possible secrets."""

import argparse
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import stat


MAX_BYTES = 1024 * 1024
METADATA = frozenset({'.git', '.hg', '.svn'})
SKIP_DIRS = METADATA | {'.venv', 'venv', 'node_modules', '__pycache__'}
RULES = {
    'private-key-header': re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'),
    'github-token': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,255})(?![A-Za-z0-9_])'),
    'aws-access-key-id': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
}
ASSIGNMENT = re.compile(
    r'''^\s*(?:export\s+)?["']?(?:[a-z0-9_-]+[_-])?'''
    r'''(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|'''
    r'''secret[_-]?key|password|passwd|token)["']?\s*[:=]\s*'''
    r'''(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;#}"']+))''',
    re.IGNORECASE,
)
PLACEHOLDERS = frozenset({
    'example', 'changeme', 'change_me', 'placeholder', 'password', 'password123',
    'redacted', 'your_api_key', 'your_token', 'your_password', 'your_secret',
    'none', 'null', 'false', 'true', 'undefined',
})


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str


@dataclass
class Report:
    findings: list = field(default_factory=list)
    scanned: int = 0
    skipped: dict = field(default_factory=lambda: dict.fromkeys(
        ('directory', 'link_or_special', 'binary_or_non_utf8', 'too_large'), 0))
    errors: list = field(default_factory=list)


def rules_for(line):
    matches = [name for name, pattern in RULES.items() if pattern.search(line)]
    assignment = ASSIGNMENT.match(line)
    if not matches and assignment:
        value = next(value for value in assignment.groups() if value is not None).strip()
        if (len(value) >= 8 and value.lower() not in PLACEHOLDERS
                and not value.startswith(('$', '<', '{{'))
                and not re.match(r'^[\w.]+\(', value)
                and value != '*' * len(value)):
            matches.append('credential-assignment')
    return matches


def display_path(path):
    # Do not let a name that matches a detector undo output redaction.
    if any(rules_for(part) for part in path.parts):
        return '[redacted filename]'
    return path.as_posix()


def link_like(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def inspect_file(path, label, report):
    # Verify the opened object too. O_NONBLOCK avoids blocking on a FIFO swap.
    flags = os.O_RDONLY
    for name in ('O_NOFOLLOW', 'O_NONBLOCK', 'O_BINARY'):
        flags |= getattr(os, name, 0)
    try:
        with os.fdopen(os.open(path, flags), 'rb') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or link_like(info):
                report.skipped['link_or_special'] += 1
                return
            if info.st_size > MAX_BYTES:
                report.skipped['too_large'] += 1
                return
            data = source.read(MAX_BYTES + 1)
    except OSError:
        report.errors.append({'path': label, 'reason': 'could not read file'})
        return
    if len(data) > MAX_BYTES:
        report.skipped['too_large'] += 1
        return
    try:
        if b'\0' in data:
            raise ValueError
        text = data.decode('utf-8-sig')
    except ValueError:
        report.skipped['binary_or_non_utf8'] += 1
        return
    report.scanned += 1
    for number, line in enumerate(text.splitlines(), 1):
        report.findings.extend(Finding(label, number, rule) for rule in rules_for(line))


def scan(root):
    report = Report()
    requested = root.absolute()
    label = display_path(Path(root.name or '.'))
    if any(part in METADATA for part in requested.parts):
        report.errors.append({'path': label, 'reason': 'repository metadata is out of scope'})
        return report
    try:
        if any(link_like(parent.lstat()) for parent in reversed(root.parents)):
            report.errors.append({'path': label, 'reason': 'input traverses a link or reparse point'})
            return report
    except OSError:
        report.errors.append({'path': label, 'reason': 'could not access parent directory'})
        return report
    paths = [root]
    while paths:
        path = paths.pop()
        relative = path.relative_to(root) if path != root else Path(root.name or '.')
        label = display_path(relative)
        if path != root and path.name in METADATA:
            report.skipped['directory'] += 1
            continue
        try:
            info = path.lstat()
        except OSError:
            report.errors.append({'path': label, 'reason': 'could not access path'})
            continue
        if link_like(info):
            if path == root:
                report.errors.append({'path': label, 'reason': 'input is a link or reparse point'})
            else:
                report.skipped['link_or_special'] += 1
        elif stat.S_ISDIR(info.st_mode):
            if path != root and path.name in SKIP_DIRS:
                report.skipped['directory'] += 1
                continue
            try:
                paths.extend(sorted(path.iterdir(), reverse=True))
            except OSError:
                report.errors.append({'path': label, 'reason': 'could not list directory'})
        elif stat.S_ISREG(info.st_mode):
            inspect_file(path, label, report)
        else:
            report.skipped['link_or_special'] += 1
            if path == root:
                report.errors.append({'path': label, 'reason': 'input is not a regular file or directory'})
    return report


def show_text(report):
    for item in report.findings:
        print(f'{json.dumps(item.path)}:{item.line}: {item.rule}')
    for error in report.errors:
        print(f'{json.dumps(error["path"])}: {error["reason"]}')
    print(f'{len(report.findings)} possible findings in {report.scanned} file(s) scanned.')
    skipped = [f'{name}={count}' for name, count in report.skipped.items() if count]
    if skipped:
        print('Skipped: ' + ', '.join(skipped))
    if report.errors or report.skipped['too_large']:
        print('Scan incomplete: check the errors and skipped file counts.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path, nargs='?', default=Path('.'),
                        help='local file or directory (default: current directory)')
    parser.add_argument('--json', action='store_true', help='print a JSON report')
    args = parser.parse_args(argv)
    report = scan(args.path)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        show_text(report)
    if report.errors or report.skipped['too_large']:
        return 2
    return int(bool(report.findings))


if __name__ == '__main__':
    raise SystemExit(main())
