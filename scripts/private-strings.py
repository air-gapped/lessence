#!/usr/bin/env python3
"""Find words and addresses of our own machines in text that is to be published.

  private-strings.py --added    lines of stdin, about to be added, that hold a
                                private word, an address of our own logs, or
                                any private address that is not a textbook one
  private-strings.py --count    the same for a whole file: words and addresses
                                of our own logs only, since older tests hold
                                invented private addresses
  private-strings.py --kinds    addresses only; needs no local list (CI)
  private-strings.py --make     write .private-values from the logs

Two local lists, never committed:
  * the word list, one extended regular expression, that scripts/distill.sh
    uses too: $SCRUB_FORBID, else ~/.config/lessence/scrub-forbid.txt.
    Without it --added and --count stop with exit 3. A machine that has no
    private words says so once: git config lessence.noWordList true;
  * .private-values in the main checkout: every MAC address and private
    IPv4 address of our own logs under examples/originals. Without it the
    kinds still hold, and that is said on stderr.

A made-up address that passes: 192.0.2.x, 198.51.100.x, 203.0.113.x and
2001:db8:: (documentation), 10.0.0.x, 192.168.0.x, 192.168.1.x, 172.17.0.x
(textbook), MAC 00:00:5e:00:53:xx (documentation).
"""
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

import script_limits  # noqa: F401  memory ceiling for scripts that start commands

MAC = re.compile(r'(?i)(?<![0-9a-z:-])(?:[0-9a-f]{2}(?:-[0-9a-f]{2}){5}'
                 r'|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})(?![0-9a-z:-])')
# Pairs joined by colons: six are an address, fourteen a firewall's MAC= field
# (two addresses and a type), other lengths a fingerprint or a clock.
COLON_PAIRS = re.compile(r'(?i)(?<![0-9a-z])[0-9a-f]{2}(?::[0-9a-f]{2})+(?![0-9a-z])')
IPV4 = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)')
PUBLIC_LOGS = {
    'openssh_brute_force', 'apache_error_production', 'linux_auth_secure',
    'linux_auditd', 'nginx_sample', 'apache_sample', 'synthetic', 'microservices',
}
EVERYBODYS = {
    '10.0.0.0', '10.0.0.1', '10.0.0.2', '10.96.0.1', '172.16.0.0', '172.17.0.1',
    '192.168.0.0', '192.168.0.1',
    '192.168.1.1', '192.168.1.10', '192.168.1.100', '255.255.255.0', '255.255.255.255',
}
DOCUMENTATION_NETS = ('192.0.2.', '198.51.100.', '203.0.113.')
TEXTBOOK_NETS = ('10.0.0.', '192.168.0.', '192.168.1.', '172.17.0.', '255.')
TEXTBOOK_MACS = re.compile(r'00005e0053..|aabbccddeeff|001122334455|0123456789ab|deadbeef....|(.)\1{11}')
SGR = re.compile(r'\x1b\[[0-9;:]*[A-Za-z]')
# IPv6: a unique local prefix, or an interface id made from a MAC.
UNIQUE_LOCAL = re.compile(r'(?i)(?<![0-9a-z:.])(?:f[cd][0-9a-f]{2}:(?:[0-9a-f]{1,4}:|:(?=[0-9a-f]))'
                          r'|[0-9a-f:]+:[0-9a-f]{0,2}ff:fe)[0-9a-f:]+')
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


def main_checkout():
    git = subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'],
                         capture_output=True, text=True, check=True).stdout.strip()
    return Path(git).parent


def macs(text):
    yield from MAC.findall(text)
    for run in COLON_PAIRS.findall(text):
        if len(run) in (17, 41):
            yield from (run[i:i + 17] for i in range(0, len(run) - 5, 18))


def addresses(text):
    for value in set(macs(text)):
        if not re.sub('[^0-9a-f]', '', value.lower()).startswith('00005e0053'):
            yield value.lower()
    for value in set(IPV4.findall(text)):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_private and not address.is_loopback and not address.is_unspecified \
                and value not in EVERYBODYS and not value.startswith(DOCUMENTATION_NETS):
            yield value


def plain(data):
    """Text without what hides a word: the NULs of UTF-16 and terminal colour codes."""
    return SGR.sub('', data.replace(b'\0', b'').decode(errors='replace'))


def private_kind(text):
    if UNIQUE_LOCAL.search(text):
        return True
    for value in macs(text):
        if not TEXTBOOK_MACS.fullmatch(re.sub('[^0-9a-f]', '', value.lower())):
            return True
    for value in IPV4.findall(text):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if any(address in net for net in PRIVATE_NETS) and value not in EVERYBODYS \
                and not value.startswith(TEXTBOOK_NETS):
            return True
    return False


def make(target):
    logs = main_checkout() / 'examples' / 'originals'
    found = set()
    for log in sorted(logs.glob('*.log')):
        if log.stem not in PUBLIC_LOGS:
            found.update(addresses(log.read_text(errors='replace')))
    if not found:
        sys.exit(f'private-strings: no address found under {logs}')
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w') as out:
        out.write('\n'.join(sorted(found)) + '\n')
    print(f'private-strings: {len(found)} addresses')


def word_list():
    path = Path(os.environ.get('SCRUB_FORBID')
                or Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
                / 'lessence' / 'scrub-forbid.txt')
    listed = path.read_text().strip() if path.is_file() else ''
    if '\n' in listed or '[[:' in listed or '\\<' in listed:
        print('check-public-text: STOPPED. The word list must be one expression on one line, '
              f'without [[:class:]] or \\<, or it matches nothing: {path}', file=sys.stderr)
        sys.exit(3)
    if listed:
        return re.compile(listed, re.IGNORECASE)
    if subprocess.run(['git', 'config', '--bool', 'lessence.noWordList'],
                      capture_output=True, text=True).stdout.strip() == 'true':
        return re.compile(r'(?!)')
    print('check-public-text: STOPPED. The word list is missing or empty, so private words cannot be '
          f'checked: {path}\n  Put it there. A machine that has no private words: '
          'git config lessence.noWordList true', file=sys.stderr)
    sys.exit(3)


def own_values():
    path = main_checkout() / '.private-values'
    if path.is_file():
        return set(path.read_text().split())
    print('check-public-text: no .private-values; only the kinds of address are checked '
          '(scripts/private-strings.py --make)', file=sys.stderr)
    return set()


def count(lines, words, values, kinds):
    hits = 0
    for line in lines:
        worded = words and any(re.search(r'[A-Za-z]', m.group(0)) for m in words.finditer(line))
        if worded or (values and not values.isdisjoint(addresses(line))) or (kinds and private_kind(line)):
            hits += 1
    return hits


if __name__ == '__main__':
    mode = sys.argv[1:]
    if mode == ['--make']:
        make(main_checkout() / '.private-values')
    elif mode in (['--added'], ['--count'], ['--kinds']):
        text = plain(sys.stdin.buffer.read()).splitlines()
        if mode == ['--kinds']:
            print(count(text, None, None, True))
        else:
            print(count(text, word_list(), own_values(), mode == ['--added']))
    else:
        sys.exit(__doc__)
