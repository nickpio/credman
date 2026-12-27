#!/usr/bin/env python3
"""Check repository Markdown links and helper-script hygiene without accessing external services."""
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
HELPER_DIRS = ('scripts', 'tests', 'examples')
HELPER_SUFFIXES = {'.py', '.sh'}
BYTECODE_SUFFIXES = {'.pyc', '.pyo'}
SKIP_DIR_NAMES = {'.git', 'target', '__pycache__', '.pytest_cache'}
TEXT_SUFFIXES = {'.md', '.py', '.rs', '.toml', '.json', '.txt', '.yml', '.yaml'}


def check_links(root):
    failures = []
    documents = [root / 'README.md', root / 'SECURITY.md', *sorted((root / 'docs').rglob('*.md'))]
    for document in documents:
        text = document.read_text()
        for match in re.finditer(r'\]\(([^\s)]+)\)', text):
            target = match.group(1).strip('<>')
            link = urlsplit(target)
            if link.scheme or link.netloc:
                continue
            destination = document.parent / unquote(link.path) if link.path else document
            line = text.count('\n', 0, match.start()) + 1
            if not destination.exists():
                failures.append(f'{document.relative_to(root)}:{line}: missing target {target}')
            elif link.fragment and destination.suffix == '.md':
                headings = re.findall(r'^#{1,6}\s+(.+?)\s*#*$', destination.read_text(), re.MULTILINE)
                anchors = {re.sub(r'[^\w\- ]', '', heading.lower()).replace(' ', '-') for heading in headings}
                if unquote(link.fragment) not in anchors:
                    failures.append(f'{document.relative_to(root)}:{line}: missing heading {target}')
    return documents, failures


def iter_repo_files(root):
    for path in root.rglob('*'):
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if path.is_file():
            yield path


def helper_needles(relative):
    path = Path(relative)
    needles = {relative, path.name}
    if path.suffix == '.py':
        needles.add(path.stem)
        if path.parent.as_posix() not in {'.', ''}:
            needles.add(path.parent.as_posix().replace('/', '.') + '.' + path.stem)
    return needles


def check_helpers(root):
    failures = []
    helpers = []
    for directory in HELPER_DIRS:
        folder = root / directory
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob('*')):
            if not path.is_file() or any(part in SKIP_DIR_NAMES for part in path.parts):
                continue
            relative = path.relative_to(root).as_posix()
            if path.suffix not in HELPER_SUFFIXES:
                failures.append(f'{relative}: unexpected non-script file in {directory}/')
                continue
            helpers.append(relative)

    corpus = []
    for path in iter_repo_files(root):
        if path.suffix not in TEXT_SUFFIXES and path.name not in {'.gitignore'}:
            continue
        try:
            corpus.append((path.relative_to(root).as_posix(), path.read_text()))
        except UnicodeDecodeError:
            continue

    for relative in helpers:
        needles = helper_needles(relative)
        referenced = False
        for source, text in corpus:
            if source == relative:
                continue
            if any(needle in text for needle in needles):
                referenced = True
                break
        if not referenced:
            failures.append(f'{relative}: unreferenced helper script')
    return helpers, failures


def check_generated_artifacts(root):
    failures = []
    for path in root.rglob('*'):
        if '.git' in path.parts or 'target' in path.parts:
            continue
        relative = path.relative_to(root).as_posix()
        if path.is_dir() and path.name in {'__pycache__', '.pytest_cache'}:
            failures.append(f'{relative}: generated Python cache directory')
        elif path.is_file() and path.suffix in BYTECODE_SUFFIXES:
            failures.append(f'{relative}: generated Python bytecode')
    return failures


def main():
    documents, failures = check_links(ROOT)
    helpers, helper_failures = check_helpers(ROOT)
    failures.extend(helper_failures)
    failures.extend(check_generated_artifacts(ROOT))
    if failures:
        print('\n'.join(failures), file=sys.stderr)
        return 1
    print(f'Checked local links and headings in {len(documents)} Markdown documents.')
    print(f'Checked {len(helpers)} helper scripts for references and generated artifacts.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
