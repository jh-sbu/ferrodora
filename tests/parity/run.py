#!/usr/bin/env python3
"""Run the pinned corpus against the selected headless Ghidra and Ferrodora."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
HASHES = {
    'avr.o': '4157a7d5e6c254432ee76f08b54bd66d3ccbc8902905ba06ed4745eb7c1d0a2e',
    'sample.pe': '49d397ce63a7604ad783fcd834b598bb206564da3b186ee602c2e143d969df77',
    'sample.macho': '9a72196810ce5b0c7bc1f11873f0bd1487d0fef9c5f9c3b26e9e99f38c8a98a5',
    'sample.raw': '55a3c5c1b20505bc6271891303b3fefb62935791338693c7d9a5ffc626101d5f',
    'sample.elf': '9509f8daebc86c4cc29af7d98f4c8d4369bc2a61b8e2811607b42d5ceafa1af5',
}
CASES = {'raw': [(0x1000, 6)], 'elf': [(0x400000, 2), (0x401000, 4)], 'pe': [(0x401000, 4)], 'macho': [(0x2000, 4)], 'avr': []}

def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True, **kwargs)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--headless', default=os.environ.get('GHIDRA_HEADLESS', '/opt/ghidra/support/analyzeHeadless'))
    parser.add_argument('--ferrodora', default=str(ROOT / 'target/debug/ferrodora'))
    args = parser.parse_args()
    headless = Path(args.headless).resolve()
    properties = headless.parent.parent / 'Ghidra/application.properties'
    print('Ghidra installation:', headless, flush=True)
    for line in properties.read_text().splitlines():
        if line.startswith(('application.version=', 'application.release.name=', 'application.build.date=')):
            print(' ', line, flush=True)
    for filename, expected in HASHES.items():
        actual = hashlib.sha256((HERE / 'fixtures' / filename).read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError('fixture hash mismatch: %s: %s' % (filename, actual))
    with tempfile.TemporaryDirectory(prefix='ferrodora-parity-') as tmp:
        tmp = Path(tmp)
        env = os.environ.copy()
        env.update(XDG_CONFIG_HOME=str(tmp / 'config'), XDG_CACHE_HOME=str(tmp / 'cache'))
        for kind, addresses in CASES.items():
            fixture = HERE / 'fixtures' / ('avr.o' if kind == 'avr' else 'sample.' + kind)
            output = tmp / (kind + '.facts')
            command = [headless, tmp, 'project-' + kind, '-import', fixture, '-noanalysis', '-scriptPath', HERE,
                       '-postScript', 'ExportFacts.java', kind, output, '-deleteProject']
            if kind == 'raw':
                command.extend(['-loader', 'BinaryLoader', '-processor', 'x86:LE:64:default', '-loader-baseAddr', '0x1000'])
            if kind == 'avr':
                command.extend(['-processor', 'avr8:LE:16:default', '-loader-imagebase', '8000', '-loader-dataImageBase', '100'])
            log = run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
            if not output.is_file():
                raise RuntimeError('Ghidra did not export facts:\n' + log)
            ghidra = dict(line.split('=', 1) for line in output.read_text().splitlines())
            ferro = {}
            for address, length in addresses:
                opts = ['--raw', '0x1000'] if kind == 'raw' else []
                result = run([args.ferrodora, 'read', *opts, fixture, hex(address), str(length)], stdout=subprocess.PIPE).stdout
                ferro['bytes:%x:%d' % (address, length)] = ''.join(result.split()[1:])
            if kind == 'avr':
                info = run([args.ferrodora, 'info', fixture], stdout=subprocess.PIPE).stdout
                import re
                for name, space in (('.text', 'code'), ('.text.second', 'code'), ('.data', 'mem'), ('.bss', 'mem')):
                    matches = [line for line in info.splitlines() if re.search(r'\s' + re.escape(name) + r'\s', line) and 'offset=' in line and '–' in line]
                    if len(matches) != 1:
                        raise ValueError('expected one mapped block ' + name)
                    start, end = matches[0].strip().split()[0].split('–')
                    parts = start.split(':')
                    if len(parts) == 1:
                        actual_space, address = 'code', int(parts[0], 16)
                    else:
                        actual_space, address = ('mem' if parts[0] == '1' else 'space:' + parts[0]), int(parts[1], 16)
                    ferro['block:' + name] = '%s:%x' % (actual_space, address)
                    ferro['size:' + name] = '%x' % (int(end, 16) - address + 1)
                    if name == '.bss':
                        continue
                    result = run([args.ferrodora, 'read', fixture, start, '2'], stdout=subprocess.PIPE).stdout
                    ferro['content:' + name] = ''.join(result.split()[1:])
            if kind == 'elf':
                result = run([args.ferrodora, 'symbols', fixture], stdout=subprocess.PIPE).stdout
                for name in ('_start', 'payload'):
                    matches = [line for line in result.splitlines() if line.endswith(' ' + name)]
                    if len(matches) != 1:
                        raise ValueError('expected one Ferrodora symbol ' + name)
                    ferro['symbol:' + name] = '%x' % int(matches[0].split()[0], 16)
            print(kind + ':', flush=True)
            for key in sorted(set(ghidra) | set(ferro)):
                print('  %s: Ghidra=%s Ferrodora=%s %s' % (key, ghidra.get(key), ferro.get(key), 'PASS' if ghidra.get(key) == ferro.get(key) else 'MISMATCH'), flush=True)
            if ghidra != ferro:
                raise SystemExit('parity mismatch')
    print('All compared facts match.')

if __name__ == '__main__':
    main()
