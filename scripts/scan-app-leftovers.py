#!/usr/bin/env python3
"""
scan-app-leftovers.py — Orphaned third-party leftover scanner for macOS.

Finds remnants left after deleting apps (Library support/caches/containers,
Sparkle installers, dead launchd jobs, updater staging) and classifies them
by risk. Read-only by default. User-space cleanup moves to ~/.Trash.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Safety
# ---------------------------------------------------------------------------

HARD_PROTECTED_PATHS = {
    os.path.expanduser('~/Documents'),
    os.path.expanduser('~/Desktop'),
    os.path.expanduser('~/Downloads'),
    os.path.expanduser('~/Pictures'),
    os.path.expanduser('~/Movies'),
    os.path.expanduser('~/Music'),
    os.path.expanduser('~/Library/Keychains'),
    os.path.expanduser('~/Library/Mail'),
    os.path.expanduser('~/Library/Messages'),
    os.path.expanduser('~/Library/Photos'),
    os.path.expanduser('~/Library/Safari'),
    os.path.expanduser('~/Library/CloudStorage'),
    os.path.expanduser('~/Library/Mobile Documents'),
}

# Never treat these as uninstalled-app leftovers (Apple / always-on services).
PROTECTED_PREFIXES = (
    'ubf8t346g9.com.microsoft.rdc',
    'ubf8t346g9.com.microsoft.to-do-mac',
    'ubf8t346g9.onedrivestandalonesuite',
    'com.microsoft.rdc',
    'com.paragon-software',
    'com.apple.',
    'group.com.apple.',
    'groups.com.apple.',
)

IGNORE_EXACT = {
    'addressbook', 'animoji', 'app store', 'biome', 'caches', 'callhistorydb',
    'callhistorytransactions', 'cloudkit', 'clouddocs', 'controlcenter',
    'crashreporter', 'differentialprivacy', 'dock', 'faces', 'fileprovider',
    'icloud', 'ilifemediabrowser', 'intelligenceplatform', 'knowledge',
    'logs', 'networkserviceproxy', 'script editor', 'syncservices', 'tips',
    'virtualenv', 'homebrew', 'pip', 'pnpm', 'yarn', 'go-build', 'cocoapods',
    'composer', 'node-gyp', 'deno', 'clang', 'cypress', 'jetbrains',
    'geoservices', 'familycircle', 'cloudstorage', 'notificationcenter',
    'screentime', 'diskimages', 'contextstore', 'session', 'tipkit',
    'accountsd', 'identityservicesd', 'preview', 'quick look', 'bluetooth',
    'mobiledevice', 'appstore', 'proapps', 'zoxide', 'nushell',
    'chrome-devtools-mcp', 'smithery', 'codex', 'codexbar',
    'cctclearcutlogger', 'google-sdks-events',
}

# Developer / package-manager caches — not third-party app leftovers.
DEV_CACHE_NAMES = {
    'homebrew', 'pip', 'pnpm', 'yarn', 'go-build', 'cocoapods', 'composer',
    'node-gyp', 'deno', 'clang', 'cypress', 'ms-playwright', 'ms-playwright-go',
    'playwright', 'electron', 'ccache', 'bazel', 'jetbrains', 'carthage',
    'mint', 'bun', 'uv', 'npx', 'npm', 'typescript', 'gradle',
}

APPLE_SUBSTRINGS = (
    'com.apple.', 'icloud', 'mobiledevice', 'fileprovider', 'coreauth',
    'soundanalysis', 'intelligenceplatform', 'personalizationportrait',
    'containermanager', 'privatecloudcomputed', 'trustedpeershelper',
)

TEAM_ID_RE = re.compile(r'^[A-Z0-9]{10}\.', re.I)
UUID_RE = re.compile(
    r'^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
)
APPLE_DAEMON_RE = re.compile(r'^[a-z]+d$')  # familycircled, askpermissiond

DNS_DROP = {
    'com', 'org', 'net', 'io', 'me', 'co', 'app', 'www', 'group', 'groups',
    'mac', 'osx', 'macos', 'helper', 'launcher', 'pro', 'lite', 'beta',
    'preview', 'application', 'plugin', 'extension', 'widget', 'kit',
    'intents', 'share', 'desktop', 'client', 'stable', 'xpc', 'agent',
    'daemon', 'service', 'inc', 'the', 'for', 'and', 'macapp', 'mas',
}

USER_DATA_DIR_NAMES = {
    'workspaces', 'workspace', 'vaults', 'vault', 'notes', 'notebooks',
    'dictionary', 'dictionaries', 'user', 'users', 'profile', 'profiles',
    'indexeddb', 'recordings', 'chats', 'messages', 'history', 'documents',
}
AGENT_RUNTIME_NAMES = {
    'codex-package', 'claude-code', 'opencode', 'crush', 'codex-home',
}
CACHE_DIR_NAMES = {
    'cache', 'caches', 'gpucache', 'code cache', 'cachestorage', 'crashpad',
    'logs', 'service worker', 'shadercache', 'dawnwebgpucache',
    'dawngraphitecache', 'grshadercache', 'shipit', 'updater',
    'code_sign_clone', 'modulecache', 'fs cacheddata',
}

RISK_GREEN = '🟢 Zero Risk'
RISK_YELLOW = '🟡 Low Risk'
RISK_ORANGE = '🟠 Medium Risk'
RISK_RED = '🔴 System Protected'
RISK_RANK = {RISK_GREEN: 0, RISK_YELLOW: 1, RISK_ORANGE: 2, RISK_RED: 3}
RISK_KEY = {
    RISK_GREEN: 'green',
    RISK_YELLOW: 'yellow',
    RISK_ORANGE: 'orange',
    RISK_RED: 'red',
}

SAFE_NESTED_APP_ROOTS = (
    '/library/application support/script editor',
    '/library/application support/apple',
    os.path.expanduser('~/library/cloudstorage').lower(),
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def strip_team_id(name: str) -> str:
    return TEAM_ID_RE.sub('', name.strip())


def compact_name(name: str) -> str:
    return re.sub(r'[^a-z0-9]', '', name.lower())


def significant_labels(name: str) -> Set[str]:
    s = strip_team_id(name).lower()
    parts = re.split(r'[^a-z0-9]+', s)
    return {p for p in parts if len(p) >= 6 and p not in DNS_DROP}


def dns_related(a: str, b: str) -> bool:
    a = strip_team_id(a).lower()
    b = strip_team_id(b).lower()
    if not a or not b:
        return False
    return a == b or a.startswith(b + '.') or b.startswith(a + '.')


def is_apple_identifier(name: str) -> bool:
    n = name.lower()
    if n.startswith('com.apple.') or n.startswith('group.com.apple.'):
        return True
    if '.com.apple.' in n:
        return True
    if APPLE_DAEMON_RE.match(n):
        return True
    return any(s in n for s in APPLE_SUBSTRINGS)


def should_ignore_name(name: str) -> bool:
    n = name.lower().strip()
    if not n or n == '.ds_store':
        return True
    if n in IGNORE_EXACT or n in DEV_CACHE_NAMES:
        return True
    if any(n.startswith(p) for p in PROTECTED_PREFIXES):
        return True
    if is_apple_identifier(n):
        return True
    return False


def is_path_safe(path: str) -> bool:
    real_p = os.path.realpath(os.path.expanduser(path))
    for prot in HARD_PROTECTED_PATHS:
        if real_p == prot or real_p.startswith(prot + os.sep):
            return False
    if real_p in {'/', '/System', '/bin', '/sbin', '/usr', '/var', '/private', '/Library'}:
        return False
    return True


def run_cmd(args: Sequence[str], timeout: int = 8) -> str:
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return res.stdout if res.returncode == 0 else ''
    except Exception:
        return ''


def get_dir_size_kb(path: str, timeout: int = 20) -> int:
    try:
        res = subprocess.run(['du', '-sk', path], capture_output=True, text=True, timeout=timeout)
        if res.returncode == 0 and res.stdout:
            return int(res.stdout.split()[0])
    except Exception:
        pass
    return 0


def format_size(kb: int) -> str:
    if kb >= 1024 * 1024:
        return f"{kb / (1024 * 1024):.2f} GB"
    if kb >= 1024:
        return f"{kb / 1024:.1f} MB"
    return f"{kb} KB"


def read_plist(path: str) -> dict:
    try:
        with open(path, 'rb') as fp:
            data = plistlib.load(fp)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def bundle_meta(app_path: str) -> Tuple[Set[str], Set[str]]:
    names: Set[str] = set()
    bids: Set[str] = set()
    base = os.path.basename(app_path)
    if base.endswith('.app'):
        names.add(base[:-4].lower())
    pl = read_plist(os.path.join(app_path, 'Contents', 'Info.plist'))
    bid = pl.get('CFBundleIdentifier')
    if bid:
        bids.add(str(bid).lower())
    for key in ('CFBundleName', 'CFBundleDisplayName'):
        val = pl.get(key)
        if val:
            names.add(str(val).lower())
    return names, bids


def container_identifier(path: str) -> Optional[str]:
    meta = os.path.join(path, '.com.apple.containermanagerd.metadata.plist')
    if not os.path.exists(meta):
        return None
    pl = read_plist(meta)
    ident = pl.get('MCMMetadataIdentifier') or pl.get('Identifier')
    return str(ident) if ident else None


def iter_app_bundles(root: str, max_depth: int = 2) -> Iterable[str]:
    if not os.path.isdir(root):
        return
    for dirpath, dirnames, _ in os.walk(root):
        rel = dirpath[len(root):].lstrip(os.sep)
        depth = 0 if not rel else rel.count(os.sep) + 1
        if depth > max_depth:
            dirnames.clear()
            continue
        for name in list(dirnames):
            if name.endswith('.app'):
                yield os.path.join(dirpath, name)
                dirnames.remove(name)


def top_child_names(path: str) -> Set[str]:
    names: Set[str] = set()
    try:
        for item in os.listdir(path):
            names.add(item.lower())
    except OSError:
        pass
    return names


# ---------------------------------------------------------------------------
# Installed-app inventory & matching
# ---------------------------------------------------------------------------

class Inventory:
    """Apps that still count as installed — leftovers must not match these."""

    def __init__(self, names: Optional[Set[str]] = None, bundle_ids: Optional[Set[str]] = None):
        self.names: Set[str] = {n.lower() for n in (names or set())}
        self.bundle_ids: Set[str] = {b.lower() for b in (bundle_ids or set())}
        self._recompute()

    def _recompute(self) -> None:
        self._compact = {compact_name(n) for n in self.names if compact_name(n)}
        self._labels: Set[str] = set()
        for value in list(self.names) + list(self.bundle_ids):
            self._labels |= significant_labels(value)

    def add_app(self, app_path: str) -> None:
        names, bids = bundle_meta(app_path)
        self.names |= names
        self.bundle_ids |= bids

    def owns(self, name: str, bundle_id: Optional[str] = None) -> bool:
        candidates = [c for c in (name, bundle_id) if c]
        for raw in candidates:
            n = raw.lower().strip()
            if not n:
                continue
            if any(n.startswith(p) or p in n for p in PROTECTED_PREFIXES if p.startswith('ubf8') or 'microsoft.rdc' in p or 'paragon' in p):
                return True
            if is_apple_identifier(n):
                return True
            bid = strip_team_id(n).lower()
            if n in self.names or bid in self.names or n in self.bundle_ids or bid in self.bundle_ids:
                return True
            for installed_bid in self.bundle_ids:
                if dns_related(bid, installed_bid):
                    return True
            c = compact_name(n)
            if c and c in self._compact:
                return True
            if len(c) >= 6:
                for ic in self._compact:
                    if len(ic) >= 6 and (c in ic or ic in c):
                        return True
            labels = significant_labels(n)
            if bid != n:
                labels |= significant_labels(bid)
            if labels & self._labels:
                return True
        return False

    @classmethod
    def discover(cls) -> 'Inventory':
        inv = cls()
        roots = [
            '/Applications',
            '/Applications/Utilities',
            '/Applications/Setapp',
            os.path.expanduser('~/Applications'),
            '/System/Applications',
            '/System/Applications/Utilities',
            '/Library/Input Methods',
            os.path.expanduser('~/Library/Input Methods'),
            '/opt/homebrew/Caskroom',
            '/usr/local/Caskroom',
        ]
        for root in roots:
            max_depth = 3 if 'Caskroom' in root else 2
            for app in iter_app_bundles(root, max_depth=max_depth):
                inv.add_app(app)

        # Helpers that live inside Application Support (GoogleUpdater, etc.)
        as_dir = os.path.expanduser('~/Library/Application Support')
        for app in iter_app_bundles(as_dir, max_depth=5):
            inv.add_app(app)

        for line in run_cmd(['mdfind', 'kMDItemContentType == "com.apple.application-bundle"'], timeout=8).splitlines():
            line = line.strip()
            if line.endswith('.app') and os.path.isdir(line):
                inv.add_app(line)

        for cask in run_cmd(['brew', 'list', '--cask'], timeout=10).split():
            inv.names.add(cask.lower().replace('-', ' '))
            inv.names.add(cask.lower())
        for formula in run_cmd(['brew', 'list', '--formula'], timeout=10).split():
            name = formula.lower().split('@')[0]
            inv.names.add(name)
            inv.names.add(formula.lower())

        # System / DriverKit extensions still registered with the OS
        for line in run_cmd(['systemextensionsctl', 'list'], timeout=5).splitlines():
            match = re.search(r'((?:[a-z0-9-]+\.)+[a-z0-9-]+) \(', line, re.I)
            if not match:
                continue
            bid = match.group(1).lower()
            if is_apple_identifier(bid):
                continue
            inv.bundle_ids.add(bid)
            for suffix in ('.network-extension', '.system', '.extension',
                           '.mac-camera-extension', '.endpoint-security'):
                if bid.endswith(suffix):
                    inv.bundle_ids.add(bid[: -len(suffix)])
        for ext in iter_app_bundles('/Library/SystemExtensions', max_depth=3):
            inv.add_app(ext)

        # Running .app processes
        for line in run_cmd(['ps', '-axo', 'comm='], timeout=5).splitlines():
            line = line.strip()
            marker = '.app/Contents/MacOS/'
            if marker in line:
                app_root = line.split(marker)[0] + '.app'
                inv.add_app(app_root)
                inv.names.add(os.path.basename(app_root)[:-4].lower())

        for line in run_cmd(['lsappinfo', 'list'], timeout=5).splitlines():
            match = re.search(r'bundleID="([^"]+)"', line)
            if match:
                inv.bundle_ids.add(match.group(1).lower())

        inv._recompute()
        return inv


# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

def classify_risk(path: str, category: str) -> Tuple[str, str]:
    """Return (risk_label, reason) for a leftover path."""
    lower = path.lower()
    base = os.path.basename(path).lower()

    if category in {'VarFolders Staging', 'Updater Cache'} or 'code_sign_clone' in lower:
        return RISK_GREEN, 'Temporary auto-update staging. Safe to purge; the app will re-download updates.'
    if 'org.sparkle-project.sparkle' in lower or category == 'Nested Helper .app':
        return RISK_GREEN, 'Orphaned updater / nested helper bundle. Safe to remove.'
    if category == 'Daemon/LaunchAgent':
        return RISK_GREEN, 'Launch job whose program is missing, or a known-stale privileged helper.'
    if category in {'Cache', 'HTTPStorages', 'Logs', 'Saved Application State', 'WebKit'}:
        return RISK_GREEN, 'Rebuildable cache, cookies, or saved window state from an uninstalled app.'

    children = top_child_names(path) if os.path.isdir(path) else set()
    # One extra level for Electron-style layouts
    nested: Set[str] = set()
    for child in list(children)[:40]:
        child_path = os.path.join(path, child)
        if os.path.isdir(child_path):
            nested |= top_child_names(child_path)
    names = children | nested

    if names & AGENT_RUNTIME_NAMES or 'codex-package' in names or 'claude-code' in names:
        return RISK_ORANGE, (
            'Looks like an app-less agent/runtime (codex/claude/pi). '
            'Confirm it is not still in use before deleting.'
        )
    if names & USER_DATA_DIR_NAMES:
        return RISK_ORANGE, (
            'Contains workspaces, notes, dictionaries, or other user data. '
            'Deleting is permanent if Trash is emptied; confirm a backup first.'
        )

    documents = os.path.join(path, 'Data', 'Documents')
    if os.path.isdir(documents):
        doc_kb = get_dir_size_kb(documents, timeout=8)
        if doc_kb >= 8 * 1024:
            return RISK_ORANGE, (
                f'Sandboxed Documents folder is {format_size(doc_kb)}. '
                'May include downloaded files or app documents.'
            )

    if names & CACHE_DIR_NAMES and not (names & USER_DATA_DIR_NAMES):
        return RISK_YELLOW, 'Mostly cache/config from an uninstalled app. Reinstall will recreate defaults.'

    if category in {'User AppSupport', 'System AppSupport', 'Container', 'Group Container'}:
        return RISK_YELLOW, 'App configuration & sandbox data. Cleaning resets settings if the app is reinstalled.'

    return RISK_YELLOW, 'Orphaned third-party remnant. Cleaning resets settings if reinstalled.'


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    group: str
    path: str
    size_kb: int
    category: str
    needs_sudo: bool
    risk: str
    reason: str
    bundle_id: Optional[str] = None

    @property
    def rank(self) -> int:
        return RISK_RANK.get(self.risk, 1)


def add_finding(
    findings: List[Finding],
    inventory: Inventory,
    group: str,
    path: str,
    category: str,
    needs_sudo: bool,
    min_kb: int,
    bundle_id: Optional[str] = None,
    force: bool = False,
) -> None:
    if not path or not os.path.lexists(path):
        return
    if not is_path_safe(path) and 'var/folders' not in path and 'code_sign_clone' not in path:
        return
    ident = bundle_id or os.path.basename(path)
    if should_ignore_name(os.path.basename(path)) and not force:
        return
    if should_ignore_name(ident) and not force:
        return
    if inventory.owns(os.path.basename(path), ident) and not force:
        return
    size_kb = get_dir_size_kb(path)
    if size_kb < min_kb and not force:
        return
    risk, reason = classify_risk(path, category)
    findings.append(Finding(
        group=group,
        path=os.path.abspath(path),
        size_kb=size_kb,
        category=category,
        needs_sudo=needs_sudo,
        risk=risk,
        reason=reason,
        bundle_id=ident if ident != os.path.basename(path) else bundle_id,
    ))


def dedup_findings(findings: List[Finding]) -> List[Finding]:
    """Drop nested paths already covered by a parent, unless the child is safer to clean."""
    ordered = sorted(findings, key=lambda f: (f.path, f.rank))
    kept: List[Finding] = []
    for item in ordered:
        covered = False
        for parent in kept:
            prefix = parent.path.rstrip('/') + '/'
            if item.path.startswith(prefix):
                # Keep a 🟢 child under an 🟠 parent so default clean can take the cache.
                if parent.rank >= 2 and item.rank == 0:
                    continue
                covered = True
                break
        if not covered:
            kept.append(item)
    return kept


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------

def scan_library_folder(
    findings: List[Finding],
    inventory: Inventory,
    root: str,
    category: str,
    needs_sudo: bool,
    min_kb: int,
    resolve_uuid: bool = False,
) -> None:
    if not os.path.isdir(root):
        return
    try:
        items = os.listdir(root)
    except OSError:
        return
    for item in items:
        if item.startswith('.'):
            continue
        path = os.path.join(root, item)
        ident = item
        if resolve_uuid or UUID_RE.match(item):
            meta_id = container_identifier(path)
            if meta_id:
                ident = meta_id
        if item.lower() in DEV_CACHE_NAMES:
            continue
        add_finding(
            findings, inventory,
            group=ident,
            path=path,
            category=category,
            needs_sudo=needs_sudo,
            min_kb=min_kb,
            bundle_id=ident,
        )


def scan_updater_caches(findings: List[Finding], inventory: Inventory) -> None:
    roots = [
        os.path.expanduser('~/Library/Application Support/Caches'),
        os.path.expanduser('~/Library/Caches'),
    ]
    for root in roots:
        if not os.path.isdir(root):
            continue
        try:
            items = os.listdir(root)
        except OSError:
            continue
        for item in items:
            lower = item.lower()
            if 'updater' not in lower and 'update' not in lower:
                continue
            path = os.path.join(root, item)
            stem = re.sub(r'[-_ ]?(desktop[-_ ]?)?updater$', '', lower)
            if inventory.owns(item, stem):
                continue
            add_finding(
                findings, inventory,
                group=item,
                path=path,
                category='Updater Cache',
                needs_sudo=False,
                min_kb=16,
                bundle_id=stem,
                force=True,
            )


def scan_sparkle(findings: List[Finding], inventory: Inventory) -> None:
    cache = os.path.expanduser('~/Library/Caches')
    if not os.path.isdir(cache):
        return
    try:
        items = os.listdir(cache)
    except OSError:
        return
    for item in items:
        sparkle = os.path.join(cache, item, 'org.sparkle-project.Sparkle', 'Installation')
        if not os.path.isdir(sparkle):
            continue
        if inventory.owns(item):
            continue
        add_finding(
            findings, inventory,
            group=item,
            path=sparkle,
            category='Nested Helper .app',
            needs_sudo=False,
            min_kb=16,
            bundle_id=item,
            force=True,
        )


def scan_nested_helpers(findings: List[Finding], inventory: Inventory) -> None:
    search = [
        ('/Library/Application Support', True),
        (os.path.expanduser('~/Library/Application Support'), False),
    ]
    for base_dir, is_sys in search:
        if not os.path.isdir(base_dir):
            continue
        for root, dirs, _ in os.walk(base_dir):
            rel = root[len(base_dir):].count(os.sep)
            if rel > 6:
                dirs.clear()
                continue
            dirs[:] = [
                d for d in dirs
                if d not in {'node_modules', '.git', 'Caches', 'Python.framework'}
                and not d.endswith('.app')
            ]
            # Peek at original dir list via os.listdir for .app
            try:
                entries = os.listdir(root)
            except OSError:
                continue
            for name in entries:
                if not name.endswith('.app'):
                    continue
                full = os.path.join(root, name)
                fp_lower = full.lower()
                if any(fp_lower.startswith(sp) for sp in SAFE_NESTED_APP_ROOTS):
                    continue
                app_name = name[:-4]
                pl = read_plist(os.path.join(full, 'Contents', 'Info.plist'))
                bid = str(pl.get('CFBundleIdentifier', '')).lower()
                if inventory.owns(app_name, bid or None):
                    continue
                parent = os.path.basename(root)
                grand = os.path.basename(os.path.dirname(root))
                if inventory.owns(parent) or inventory.owns(grand):
                    continue
                add_finding(
                    findings, inventory,
                    group=f'Nested Helper: {app_name}',
                    path=full,
                    category='Nested Helper .app',
                    needs_sudo=is_sys,
                    min_kb=20,
                    bundle_id=bid or app_name,
                )


def scan_var_folders_staging(findings: List[Finding], inventory: Inventory) -> None:
    var_folders = '/private/var/folders'
    if not os.path.isdir(var_folders):
        return
    seen_roots: List[str] = []
    try:
        for root, dirs, _ in os.walk(var_folders):
            depth = root[len(var_folders):].count(os.sep)
            if depth > 4:
                dirs.clear()
                continue
            for name in list(dirs):
                if not ('code_sign_clone' in name or 'auto-update' in name or name.startswith('MSau_')):
                    continue
                path = os.path.join(root, name)
                if any(path.startswith(p.rstrip('/') + '/') for p in seen_roots):
                    continue
                size_kb = get_dir_size_kb(path)
                if size_kb < 1024:
                    continue
                needs_sudo = not os.access(path, os.W_OK)
                findings.append(Finding(
                    group='Updater Staging / Mounted DMG',
                    path=path,
                    size_kb=size_kb,
                    category='VarFolders Staging',
                    needs_sudo=needs_sudo,
                    risk=RISK_GREEN,
                    reason='Temporary auto-update staging or unmounted DMG artifact. Safe to purge.',
                ))
                seen_roots.append(path)
    except Exception:
        pass


def launchd_program(plist_path: str) -> Optional[str]:
    pl = read_plist(plist_path)
    if not pl:
        return None
    prog = pl.get('Program')
    if isinstance(prog, str) and prog:
        return prog
    args = pl.get('ProgramArguments')
    if isinstance(args, list) and args and isinstance(args[0], str):
        return args[0]
    return None


def scan_dead_launchd(findings: List[Finding], inventory: Inventory) -> None:
    jobs = [
        (os.path.expanduser('~/Library/LaunchAgents'), False),
        ('/Library/LaunchAgents', True),
        ('/Library/LaunchDaemons', True),
    ]
    for root, needs_sudo in jobs:
        if not os.path.isdir(root):
            continue
        try:
            items = os.listdir(root)
        except OSError:
            continue
        for name in items:
            if not name.endswith('.plist'):
                continue
            path = os.path.join(root, name)
            binary = launchd_program(path)
            if not binary:
                continue
            if os.path.exists(binary) or os.path.lexists(binary):
                continue
            label = name[:-6]
            if inventory.owns(label):
                continue
            add_finding(
                findings, inventory,
                group=label,
                path=path,
                category='Daemon/LaunchAgent',
                needs_sudo=needs_sudo,
                min_kb=0,
                bundle_id=label,
                force=True,
            )


def scan_privileged_helpers(findings: List[Finding], inventory: Inventory) -> None:
    root = '/Library/PrivilegedHelperTools'
    if not os.path.isdir(root):
        return
    referenced: Set[str] = set()
    for launchd_dir in ('/Library/LaunchDaemons', '/Library/LaunchAgents',
                        os.path.expanduser('~/Library/LaunchAgents')):
        if not os.path.isdir(launchd_dir):
            continue
        try:
            names = os.listdir(launchd_dir)
        except OSError:
            continue
        for name in names:
            if not name.endswith('.plist'):
                continue
            prog = launchd_program(os.path.join(launchd_dir, name))
            if prog:
                referenced.add(os.path.realpath(prog))
                referenced.add(prog)
    try:
        helpers = os.listdir(root)
    except OSError:
        return
    for name in helpers:
        path = os.path.join(root, name)
        if inventory.owns(name):
            continue
        if path in referenced or os.path.realpath(path) in referenced:
            continue
        add_finding(
            findings, inventory,
            group=name,
            path=path,
            category='Daemon/LaunchAgent',
            needs_sudo=True,
            min_kb=0,
            bundle_id=name,
            force=True,
        )


def scan_known_stale(findings: List[Finding]) -> None:
    known = [
        ('/Library/LaunchDaemons/io.github.clash-verge-rev.clash-verge-rev.service.plist',
         'Clash Verge Rev', True, RISK_GREEN, 'Orphaned daemon service; causes launchd loop errors.'),
        ('/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle',
         'Clash Verge Rev', True, RISK_GREEN, 'Privileged binary bundle.'),
        ('/Library/PrivilegedHelperTools/com.macpaw.CleanMyMac-setapp.Agent',
         'CleanMyMac', True, RISK_GREEN, 'Privileged background agent.'),
        ('/Library/PrivilegedHelperTools/com.bjango.istatmenus-setapp.installerhelper',
         'iStat Menus', True, RISK_GREEN, 'Unused installer helper.'),
        (os.path.expanduser('~/Library/LaunchAgents/ai.perplexity.xpc.plist'),
         'Perplexity AI', False, RISK_GREEN, 'Dead launch agent; binary missing.'),
    ]
    for path, group, needs_sudo, risk, reason in known:
        if not os.path.exists(path):
            continue
        findings.append(Finding(
            group=group,
            path=path,
            size_kb=get_dir_size_kb(path),
            category='Daemon/LaunchAgent',
            needs_sudo=needs_sudo,
            risk=risk,
            reason=reason,
        ))


def scan_dotfiles(findings: List[Finding], inventory: Inventory) -> None:
    wework = os.path.expanduser('~/.wxwork_local')
    if os.path.exists(wework) and not inventory.owns('wework') and not inventory.owns('wxwork'):
        findings.append(Finding(
            group='WeWork (企业微信)',
            path=wework,
            size_kb=get_dir_size_kb(wework),
            category='Home Dotfile',
            needs_sudo=False,
            risk=RISK_ORANGE,
            reason='Historical local chat media & cache. Deletes offline chat records if not backed up.',
        ))
    puppeteer = os.path.expanduser('~/.omp/puppeteer')
    if os.path.exists(puppeteer):
        findings.append(Finding(
            group='Puppeteer Browser Bundle (~/.omp)',
            path=puppeteer,
            size_kb=get_dir_size_kb(puppeteer),
            category='Home Dotfile',
            needs_sudo=False,
            risk=RISK_GREEN,
            reason='Old headless Chromium binary. Safe to delete; re-downloads if the tool is re-run.',
        ))
    py27 = os.path.expanduser('~/.pyenv/versions/2.7.18')
    if os.path.exists(py27):
        findings.append(Finding(
            group='Python 2.7 (pyenv 2.7.18)',
            path=py27,
            size_kb=get_dir_size_kb(py27),
            category='Deprecated Runtime',
            needs_sudo=False,
            risk=RISK_GREEN,
            reason='Python 2.7 is end-of-life. Safe to remove unless legacy scripts require it.',
        ))


def scan_ghost_system_extensions(installed_bids: Set[str]) -> List[Tuple[str, str]]:
    ghost = []
    out = run_cmd(['systemextensionsctl', 'list'], timeout=3)
    for line in out.splitlines():
        if '[' not in line or ']' not in line:
            continue
        if not any(token in line for token in ('com.', 'org.', 'net.', 'io.', 'app.')):
            continue
        for part in line.split():
            if '.' in part and '(' in part:
                bid = part.split('(')[0].strip().lower()
                if is_apple_identifier(bid):
                    continue
                if not any(ib in bid or bid in ib for ib in installed_bids):
                    ghost.append((line.strip(), bid))
    return ghost


def scan_leftovers(inventory: Optional[Inventory] = None) -> Tuple[List[Finding], Inventory]:
    if inventory is None:
        inventory = Inventory.discover()
    findings: List[Finding] = []

    home_lib = os.path.expanduser('~/Library')
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Application Support'),
                        'User AppSupport', False, min_kb=16)
    scan_library_folder(findings, inventory, '/Library/Application Support',
                        'System AppSupport', True, min_kb=16)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Caches'),
                        'Cache', False, min_kb=1024)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Containers'),
                        'Container', False, min_kb=256, resolve_uuid=True)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Group Containers'),
                        'Group Container', False, min_kb=256, resolve_uuid=True)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'HTTPStorages'),
                        'HTTPStorages', False, min_kb=512)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'WebKit'),
                        'WebKit', False, min_kb=512)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Logs'),
                        'Logs', False, min_kb=1024)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Saved Application State'),
                        'Saved Application State', False, min_kb=256)
    scan_library_folder(findings, inventory, os.path.join(home_lib, 'Application Scripts'),
                        'Application Scripts', False, min_kb=256, resolve_uuid=True)

    for folder, category, min_kb, sudo in [
        (os.path.join(home_lib, 'Internet Plug-Ins'), 'Internet Plug-In', 16, False),
        (os.path.join(home_lib, 'QuickLook'), 'QuickLook Plugin', 16, False),
        (os.path.join(home_lib, 'Services'), 'Service', 16, False),
        (os.path.join(home_lib, 'PreferencePanes'), 'Preference Pane', 16, False),
        (os.path.join(home_lib, 'Input Methods'), 'Input Method', 16, False),
        ('/Library/Internet Plug-Ins', 'Internet Plug-In', 16, True),
        ('/Library/QuickLook', 'QuickLook Plugin', 16, True),
        ('/Library/PreferencePanes', 'Preference Pane', 16, True),
        ('/Library/Input Methods', 'Input Method', 16, True),
        ('/Library/PrivilegedHelperTools', 'Daemon/LaunchAgent', 0, True),
    ]:
        # Privileged helpers have a dedicated scanner (live-binary check).
        if folder.endswith('PrivilegedHelperTools'):
            continue
        scan_library_folder(findings, inventory, folder, category, sudo, min_kb=min_kb)

    scan_updater_caches(findings, inventory)
    scan_sparkle(findings, inventory)
    scan_nested_helpers(findings, inventory)
    scan_var_folders_staging(findings, inventory)
    scan_dead_launchd(findings, inventory)
    scan_privileged_helpers(findings, inventory)
    scan_known_stale(findings)
    scan_dotfiles(findings, inventory)

    return dedup_findings(findings), inventory


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

def safe_move_to_trash(target_path: str) -> str:
    trash_dir = os.path.expanduser('~/.Trash')
    os.makedirs(trash_dir, exist_ok=True)
    base_name = os.path.basename(target_path.rstrip('/'))
    dest_path = os.path.join(trash_dir, base_name)
    if os.path.exists(dest_path):
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        dest_path = os.path.join(trash_dir, f'{base_name}_{timestamp}')
    shutil.move(target_path, dest_path)
    return dest_path


def matches_exclude(finding: Finding, excludes: Sequence[str]) -> bool:
    if not excludes:
        return False
    hay = f'{finding.group} {finding.path} {finding.bundle_id or ""}'.lower()
    return any(ex.lower() in hay for ex in excludes)


def allowed_for_clean(finding: Finding, include_user_data: bool, only_zero_risk: bool) -> bool:
    if finding.rank >= 3:
        return False
    if only_zero_risk:
        return finding.rank == 0
    if finding.rank >= 2:
        return include_user_data
    return True


# ---------------------------------------------------------------------------
# Dry-run tree
# ---------------------------------------------------------------------------

def _scandir_entries(path: str):
    try:
        with os.scandir(path) as iterator:
            entries = [e for e in iterator if e.name != '.DS_Store']
    except OSError:
        return [], []
    dirs = sorted(
        (e for e in entries if e.is_dir(follow_symlinks=False)),
        key=lambda e: e.name.lower(),
    )
    files = sorted(
        (e for e in entries if not e.is_dir(follow_symlinks=False)),
        key=lambda e: e.name.lower(),
    )
    return dirs, files


def _entry_count(path: str) -> Optional[int]:
    try:
        with os.scandir(path) as iterator:
            return sum(1 for _ in iterator)
    except OSError:
        return None


def render_dir_tree(path: str, max_depth: int = 2, max_children: int = 24) -> List[str]:
    """ASCII tree of a cleanup root. Depth-limited so huge caches stay readable."""
    lines: List[str] = []

    def walk(current: str, prefix: str, depth: int) -> None:
        if depth >= max_depth:
            return
        dirs, files = _scandir_entries(current)
        entries = list(dirs) + list(files)
        if not entries:
            return
        visible = entries[:max_children]
        hidden = len(entries) - len(visible)
        for index, entry in enumerate(visible):
            is_last = index == len(visible) - 1 and hidden == 0
            branch = '└── ' if is_last else '├── '
            is_dir = entry.is_dir(follow_symlinks=False)
            label = entry.name + ('/' if is_dir else '')
            extra = ''
            if is_dir:
                count = _entry_count(entry.path)
                if count is not None:
                    extra = f'  ({count} items)'
            lines.append(f'{prefix}{branch}{label}{extra}')
            if is_dir and depth + 1 < max_depth:
                extension = '    ' if is_last else '│   '
                walk(entry.path, prefix + extension, depth + 1)
        if hidden:
            lines.append(f'{prefix}└── … {hidden} more')

    if os.path.isdir(path) and not os.path.islink(path):
        walk(path, '', 0)
    elif os.path.isfile(path) or os.path.islink(path):
        lines.append('└── (file)')
    else:
        lines.append('└── (missing)')
    return lines


def planned_clean_items(
    findings: Sequence[Finding],
    clean_user: bool,
    clean_system: bool,
    include_user_data: bool,
    only_zero_risk: bool,
) -> Tuple[List[Finding], List[Finding]]:
    """Split findings into would-clean vs would-skip for a dry-run."""
    if not clean_user and not clean_system:
        clean_user = True
    planned: List[Finding] = []
    skipped: List[Finding] = []
    for item in findings:
        if item.needs_sudo and not clean_system:
            skipped.append(item)
            continue
        if (not item.needs_sudo) and not clean_user:
            skipped.append(item)
            continue
        if allowed_for_clean(item, include_user_data, only_zero_risk):
            planned.append(item)
        else:
            skipped.append(item)
    return planned, skipped


def print_cleanup_tree(
    planned: Sequence[Finding],
    skipped: Sequence[Finding],
    max_depth: int,
    max_children: int,
) -> None:
    print()
    print('========================================================')
    print(' Dry-run tree — files that would be cleaned')
    print('========================================================')
    if not planned:
        print('  (nothing would be cleaned with the current flags)')
    for item in sorted(planned, key=lambda f: f.size_kb, reverse=True):
        sudo = ' [sudo]' if item.needs_sudo else ''
        print()
        print(f'{item.risk} {item.path}  ({format_size(item.size_kb)}){sudo}')
        print(f'    {item.category} · {item.group}')
        for line in render_dir_tree(item.path, max_depth=max_depth, max_children=max_children):
            print(f'    {line}')
    print()
    print('--------------------------------------------------------')
    print(f' Would clean: {len(planned)} roots, {format_size(sum(i.size_kb for i in planned))}')
    orange_skip = [i for i in skipped if i.rank >= 2]
    sudo_skip = [i for i in skipped if i.needs_sudo]
    if orange_skip:
        print(f' Would skip 🟠 user-data: {len(orange_skip)} roots, '
              f'{format_size(sum(i.size_kb for i in orange_skip))}  '
              f'(pass --include-user-data to include)')
        for item in sorted(orange_skip, key=lambda f: f.size_kb, reverse=True)[:12]:
            print(f'    · {item.group}: {item.path} ({format_size(item.size_kb)})')
        if len(orange_skip) > 12:
            print(f'    · … {len(orange_skip) - 12} more')
    if sudo_skip and not any(i.needs_sudo for i in planned):
        print(f' Would skip system paths: {len(sudo_skip)}  (pass --clean-system)')
    print(' No files were modified.')
    print('========================================================')


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def print_report(findings: List[Finding], ghost_exts: List[Tuple[str, str]]) -> None:
    grouped: Dict[str, List[Finding]] = defaultdict(list)
    for item in findings:
        grouped[item.group].append(item)

    print('========================================================')
    print(' 🔍 Orphaned Application Leftovers & System Artifacts')
    print('========================================================')

    for group, items in sorted(grouped.items(), key=lambda kv: sum(i.size_kb for i in kv[1]), reverse=True):
        total = sum(i.size_kb for i in items)
        print(f'\n📦 {group} [{format_size(total)}]')
        for item in items:
            sudo_str = ' (requires sudo)' if item.needs_sudo else ''
            print(f'  └── [{item.category}] {item.path} ({format_size(item.size_kb)}){sudo_str}')
            print(f'      {item.risk} | {item.reason}')

    if ghost_exts:
        print(f'\n⚡ Ghost System/Driver Extensions in Kernel/DriverKit ({len(ghost_exts)} found):')
        for ext_line, _bid in ghost_exts:
            print(f'  • {ext_line}')
        print("  💡 Action: Run 'sudo systemextensionsctl gc' to deregister uninstalled extensions.")

    by_risk: Dict[str, int] = defaultdict(int)
    by_risk_kb: Dict[str, int] = defaultdict(int)
    for item in findings:
        by_risk[item.risk] += 1
        by_risk_kb[item.risk] += item.size_kb
    total_kb = sum(i.size_kb for i in findings)
    print('\n========================================================')
    print(f' Total Identified Remnants: {len(findings)} items | Total: {format_size(total_kb)}')
    for label in (RISK_GREEN, RISK_YELLOW, RISK_ORANGE, RISK_RED):
        if by_risk[label]:
            print(f'  {label}: {by_risk[label]} items, {format_size(by_risk_kb[label])}')
    print('========================================================')
    print(' Default --clean-user moves 🟢 and 🟡 to Trash; skips 🟠 user-data')
    print(' (override with --include-user-data). Put Back remains available.')


def findings_to_json(findings: List[Finding], ghost_exts: List[Tuple[str, str]]) -> dict:
    return {
        'items': [
            {
                'group': i.group,
                'path': i.path,
                'size_kb': i.size_kb,
                'size': format_size(i.size_kb),
                'category': i.category,
                'risk': RISK_KEY.get(i.risk, 'yellow'),
                'risk_label': i.risk,
                'reason': i.reason,
                'needs_sudo': i.needs_sudo,
                'bundle_id': i.bundle_id,
            }
            for i in findings
        ],
        'total_kb': sum(i.size_kb for i in findings),
        'ghost_extensions': [{'line': line, 'bundle_id': bid} for line, bid in ghost_exts],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Safe scanner & cleaner for orphaned third-party leftovers on macOS.'
    )
    parser.add_argument('--clean-user', action='store_true',
                        help='Move user-space leftovers to ~/.Trash.')
    parser.add_argument('--clean-system', action='store_true',
                        help='Remove confirmed system-level leftovers (requires sudo).')
    parser.add_argument('-y', '--confirm', action='store_true',
                        help='Confirm execution without an interactive prompt.')
    parser.add_argument('--permanent', action='store_true',
                        help='Bypass ~/.Trash and delete permanently.')
    parser.add_argument('--include-user-data', action='store_true',
                        help='Also clean 🟠 items (workspaces, dictionaries, agent runtimes).')
    parser.add_argument('--only-zero-risk', action='store_true',
                        help='Only clean 🟢 rebuildable caches / staging / dead helpers.')
    parser.add_argument('--exclude', action='append', default=[],
                        help='Skip groups/paths containing this substring. Repeatable.')
    parser.add_argument('-n', '--dry-run', action='store_true',
                        help='Show an ASCII tree of files that would be cleaned, then exit.')
    parser.add_argument('--tree-depth', type=int, default=2,
                        help='Directory depth for the dry-run tree (default: 2).')
    parser.add_argument('--tree-children', type=int, default=24,
                        help='Max entries shown per directory in the dry-run tree (default: 24).')
    parser.add_argument('--json', action='store_true', help='Machine-readable report.')
    parser.add_argument('--min-kb', type=int, default=None,
                        help='Override minimum size (KB) for directory leftovers.')
    args = parser.parse_args()

    findings, inventory = scan_leftovers()
    if args.min_kb is not None:
        findings = [f for f in findings if f.size_kb >= args.min_kb or f.category == 'Daemon/LaunchAgent']
    findings = [f for f in findings if not matches_exclude(f, args.exclude)]
    ghost_exts = scan_ghost_system_extensions(inventory.bundle_ids)

    # Bare --dry-run previews what --clean-user would do (user-space 🟢/🟡).
    preview_user = args.clean_user or (args.dry_run and not args.clean_system)
    planned, skipped = planned_clean_items(
        findings,
        clean_user=preview_user,
        clean_system=args.clean_system,
        include_user_data=args.include_user_data,
        only_zero_risk=args.only_zero_risk,
    )

    if args.json:
        payload = findings_to_json(findings, ghost_exts)
        if args.dry_run:
            payload['dry_run'] = True
            payload['would_clean'] = findings_to_json(planned, [])['items']
            payload['would_skip'] = findings_to_json(skipped, [])['items']
        json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write('\n')
        if args.dry_run:
            return
    else:
        if not findings and not ghost_exts and not args.dry_run:
            print('[✓] No orphaned application leftovers detected. Clean system!')
            return
        if not args.dry_run:
            print_report(findings, ghost_exts)

    if args.dry_run:
        if not args.json:
            print(f'Scanned {len(findings)} leftover roots. '
                  f'Showing the tree of items that would actually be cleaned.')
            print_cleanup_tree(planned, skipped, args.tree_depth, args.tree_children)
        return

    sudo_paths = [f.path for f in findings if f.needs_sudo]
    if sudo_paths and not args.json:
        print('\n[!] Root-level remnants detected. Review paths carefully before running:')
        quoted = ' '.join(f'"{p}"' for p in sudo_paths)
        print(f'    sudo rm -rf {quoted}')
        print('    sudo systemextensionsctl gc  # Garbage-collect orphaned driver extensions')

    if not args.clean_user and not args.clean_system:
        if not args.json:
            print('\n[i] Read-only preview mode. No files were modified.')
            print('    python3 scan-app-leftovers.py --dry-run')
            print('    python3 scan-app-leftovers.py --clean-user')
            print('    python3 scan-app-leftovers.py --clean-user --only-zero-risk')
            print('    python3 scan-app-leftovers.py --clean-user --exclude AFFiNE --exclude Cindy')
            if sudo_paths:
                print('    sudo python3 scan-app-leftovers.py --clean-system --confirm')
        return

    if not args.confirm:
        if sys.stdin.isatty():
            print('\n⚠️  PRE-FLIGHT CONFIRMATION:')
            print('   • User files go to ~/.Trash (Put Back). 🟠 skipped unless --include-user-data.')
            print('   • System files (if --clean-system) are permanently purged.')
            choice = input('   Do you confirm executing the cleanup? [y/N]: ').strip().lower()
            if choice not in ('y', 'yes'):
                print('[-] Aborted by user. No files were modified.')
                return
        else:
            print('\n[-] Error: Non-interactive session requires -y / --confirm.')
            sys.exit(1)

    print('\n[-] Executing cleanup...')
    success = 0
    reclaimed = 0
    skipped = 0

    if args.clean_user:
        for item in findings:
            if item.needs_sudo:
                continue
            if not allowed_for_clean(item, args.include_user_data, args.only_zero_risk):
                skipped += 1
                print(f'  [skip] {item.risk} {item.path}')
                continue
            if not os.path.exists(item.path):
                continue
            try:
                if args.permanent:
                    if os.path.isdir(item.path) and not os.path.islink(item.path):
                        shutil.rmtree(item.path)
                    else:
                        os.remove(item.path)
                else:
                    safe_move_to_trash(item.path)
                success += 1
                reclaimed += item.size_kb
            except Exception as exc:
                print(f'  [!] Failed to remove {item.path}: {exc}')

    if args.clean_system:
        if os.geteuid() != 0:
            print('  [!] Error: --clean-system requires root. Run with sudo.')
        else:
            for item in findings:
                if not item.needs_sudo:
                    continue
                if not allowed_for_clean(item, args.include_user_data, args.only_zero_risk):
                    skipped += 1
                    continue
                if not os.path.exists(item.path):
                    continue
                try:
                    if os.path.isdir(item.path) and not os.path.islink(item.path):
                        shutil.rmtree(item.path)
                    else:
                        os.remove(item.path)
                    success += 1
                    reclaimed += item.size_kb
                except Exception as exc:
                    print(f'  [!] Failed to remove {item.path}: {exc}')
            subprocess.run(['systemextensionsctl', 'gc'], capture_output=True)

    print(f'[✓] Cleanup complete! {success} items processed, {skipped} skipped. '
          f'Reclaimed ~{format_size(reclaimed)}.')
    if success and not args.permanent and args.clean_user:
        print('    Items are in ~/.Trash. Empty Trash to actually free disk space.')


if __name__ == '__main__':
    main()
