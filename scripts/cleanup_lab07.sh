#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -n "${VIRTUAL_ENV:-}" ]]; then
    echo "Сначала выполните deactivate в своём терминале, затем повторите очистку." >&2
    exit 1
fi
test -f docker-compose.yml
test -f vulnerable-app/app.py
python3 - <<'PY'
import json
from pathlib import Path
p = Path('evidence/22-report/published.json')
if not p.exists() or json.loads(p.read_text()).get('content_verified') is not True:
    raise SystemExit('Перед пунктом 23 требуется подтверждённая публикация gist.')
PY

mkdir -p evidence/23-cleanup
if [[ -L "$ROOT_DIR/venv" ]]; then
    rm -- "$ROOT_DIR/venv"
elif [[ -d "$ROOT_DIR/venv" ]]; then
    rm -rf -- "$ROOT_DIR/venv"
fi

sudo docker compose -f docker-compose.yml down > evidence/23-cleanup/compose-down.log 2>&1
cat evidence/23-cleanup/compose-down.log
sudo docker system prune -f > evidence/23-cleanup/docker-prune.log 2>&1
cat evidence/23-cleanup/docker-prune.log
sudo docker compose -f docker-compose.yml ps --all --quiet > evidence/23-cleanup/containers.txt

python3 - <<'PY'
import json
import os
from pathlib import Path
root = Path.cwd()
folder = root / 'evidence/23-cleanup'
remaining = len((folder / 'containers.txt').read_text().split())
removed = not (root / 'venv').exists() and not (root / 'venv').is_symlink()
inactive = not os.environ.get('VIRTUAL_ENV')
result = dict(passed=removed and inactive and remaining == 0,
              venv_removed=removed, deactivated=inactive, containers_remaining=remaining,
              compose_down_exit_code=0, system_prune_exit_code=0)
(folder / 'verification.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))
print(json.dumps(result, ensure_ascii=False, indent=2))
if not result['passed']:
    raise SystemExit('Очистка не подтверждена')
PY
