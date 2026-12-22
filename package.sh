#!/usr/bin/env bash
# 把 Chrome 扩展打包成可上传/分发的 zip（仅包含运行所需文件）
set -euo pipefail

# 始终在脚本所在目录（扩展根目录）执行
cd "$(dirname "$0")"

NAME="proxy-extension"

# 从 manifest.json 读取版本号，例如 1.2.5
VERSION=$(grep -m1 '"version"' manifest.json \
  | sed -E 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')

if [[ -z "$VERSION" ]]; then
  echo "错误: 无法从 manifest.json 解析版本号" >&2
  exit 1
fi

OUT_DIR="dist"
ZIP_FILE="$OUT_DIR/${NAME}-v${VERSION}.zip"

# 扩展运行时需要的全部文件/目录（manifest.json 必须在 zip 根目录）
FILES=(
  manifest.json
  background.js
  share_credentials.js
  popup.html
  popup.js
  popup.css
  options.html
  options.js
  icons
)

for f in "${FILES[@]}"; do
  [[ -e "$f" ]] || { echo "错误: 缺少文件 $f" >&2; exit 1; }
done

command -v zip >/dev/null || { echo "错误: 未找到 zip 命令" >&2; exit 1; }

mkdir -p "$OUT_DIR"
rm -f "$ZIP_FILE"

# -X: 不写入额外的文件属性，保证打包结果可复现
zip -r -X -q "$ZIP_FILE" "${FILES[@]}" \
  -x "*.DS_Store" "__MACOSX/*" ".idea/*" ".venv/*" "dist/*"

echo "打包完成: $ZIP_FILE"
echo
unzip -l "$ZIP_FILE"
