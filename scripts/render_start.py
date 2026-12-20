"""Render adapter: configure the public submission demo with hosted restrictions."""
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit


def main():
    origin = os.environ.get('RENDER_EXTERNAL_URL', '').rstrip('/')
    parsed = urlsplit(origin)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username
            or parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise SystemExit('Render must supply an exact HTTPS RENDER_EXTERNAL_URL.')
    port = os.environ.get('PORT', '10000')
    if not port.isdecimal() or not 1024 <= int(port) <= 65535:
        raise SystemExit('PORT must be between 1024 and 65535.')
    os.environ['SUITE_HOSTED'] = '1'
    os.environ.setdefault('SUITE_PUBLIC_ACCESS', '1')
    os.environ['SUITE_PUBLIC_ORIGIN'] = origin
    os.chdir(Path(__file__).resolve().parents[1])
    python = 'network-ai-analytics/.venv/bin/python'
    os.execv(python, [python, '-m', 'suite.launch', '--host', '0.0.0.0', '--port', port])


if __name__ == '__main__':
    main()
