#!/usr/bin/env bash
# 限次引文许可子系统：重建装置 -> 实办全部场景 -> 独立进程核验交付物。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "[1/3] 实办中心核准制全部场景（含真实并发、断联、回连）..."
python3 scripts/quota_demo.py

echo
echo "[2/3] 运行单元/不变量测试（15 项）..."
python3 -m unittest tests.test_quota -v

echo
echo "[3/3] 复制交付物到临时目录，由独立核验程序仅用公开信任锚复核..."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp -r deliverables/quota deliverables/verify_quota.py "$TMP/"
( cd "$TMP" && python3 verify_quota.py )
