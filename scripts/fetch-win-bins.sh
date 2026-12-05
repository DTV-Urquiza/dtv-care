#!/usr/bin/env bash
# Descarga y prepara los binarios portátiles de Windows (ClamAV + smartctl.exe)
# en src-tauri/resources/bin/ desde Linux o macOS.
#
# Uso:
#   ./scripts/fetch-win-bins.sh [--force]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${REPO_ROOT}/src-tauri/resources/bin"

FALLBACK_CLAM_VERSION="1.5.5"
FALLBACK_CLAM_URL="https://github.com/Cisco-Talos/clamav/releases/download/clamav-${FALLBACK_CLAM_VERSION}/clamav-${FALLBACK_CLAM_VERSION}.win.x64.zip"
FALLBACK_SMART_URL="https://github.com/smartmontools/smartmontools/releases/download/RELEASE_7_5/smartmontools-7.5.win32-setup.exe"

FORCE="false"
if [[ "${1:-}" == "--force" || "${1:-}" == "-f" ]]; then
  FORCE="true"
fi

log_info() {
  printf '[DTV Care | fetch-win-bins] %s\n' "$1"
}

log_ok() {
  printf '[DTV Care | fetch-win-bins] OK: %s\n' "$1"
}

log_err() {
  printf '[DTV Care | fetch-win-bins] ERROR: %s\n' "$1" >&2
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log_err "Falta la herramienta requerida '$1'. Instálala antes de continuar."
    exit 1
  fi
}

require_cmd curl

SEVEN_ZIP=""
if command -v 7z >/dev/null 2>&1; then
  SEVEN_ZIP="7z"
elif command -v 7zz >/dev/null 2>&1; then
  SEVEN_ZIP="7zz"
else
  log_err "Se requiere '7z' o '7zz' (p7zip / 7zip) para extraer smartctl.exe del instalador NSIS."
  exit 1
fi

mkdir -p "${BIN_DIR}"

if [[ "${FORCE}" != "true" ]] \
  && [[ -f "${BIN_DIR}/clamscan.exe" ]] \
  && [[ -f "${BIN_DIR}/freshclam.exe" ]] \
  && [[ -f "${BIN_DIR}/smartctl.exe" ]] \
  && compgen -G "${BIN_DIR}/*.dll" >/dev/null; then
  log_ok "Los binarios portátiles ya existen en '${BIN_DIR}'. Usa --force para volver a descargarlos."
  exit 0
fi

TMP_DIR="$(mktemp -d -t dtv-care-win-bins-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

resolve_github_asset_url() {
  local repo="$1"
  local pattern="$2"
  local fallback="$3"
  local api_url="https://api.github.com/repos/${repo}/releases/latest"

  local auth_header=()
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    auth_header=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  local json=""
  if json="$(curl -fsSL -H "User-Agent: DTV-Care-Packager/1.0" -H "Accept: application/vnd.github+json" "${auth_header[@]}" "${api_url}" 2>/dev/null)"; then
    local url=""
    if command -v python3 >/dev/null 2>&1; then
      url="$(printf '%s' "${json}" | python3 -c "
import json, re, sys
data = json.load(sys.stdin)
pat = re.compile(sys.argv[1])
for asset in data.get('assets', []):
    if pat.match(asset.get('name', '')):
        print(asset.get('browser_download_url', ''))
        break
" "${pattern}" 2>/dev/null || true)"
    elif command -v jq >/dev/null 2>&1; then
      url="$(printf '%s' "${json}" | jq -r --arg pat "${pattern}" '.assets[] | select(.name | test($pat)) | .browser_download_url' | head -n 1)"
    fi

    if [[ -n "${url}" ]]; then
      printf '%s' "${url}"
      return 0
    fi
  fi

  printf '%s' "${fallback}"
}

CLAM_URL="$(resolve_github_asset_url "Cisco-Talos/clamav" '^clamav-.*\.win\.x64\.zip$' "${FALLBACK_CLAM_URL}")"
SMART_URL="$(resolve_github_asset_url "smartmontools/smartmontools" '^smartmontools-.*\.win32-setup\.exe$' "${FALLBACK_SMART_URL}")"

CLAM_ZIP="${TMP_DIR}/clamav-win-x64.zip"
CLAM_EXTRACT="${TMP_DIR}/clamav-extract"
mkdir -p "${CLAM_EXTRACT}"

log_info "Descargando ClamAV portátil: ${CLAM_URL}"
curl -fSL --retry 3 --retry-delay 2 -o "${CLAM_ZIP}" "${CLAM_URL}"

log_info "Extrayendo clamscan.exe, freshclam.exe y DLLs..."
if command -v unzip >/dev/null 2>&1; then
  unzip -q -o "${CLAM_ZIP}" -d "${CLAM_EXTRACT}"
else
  "${SEVEN_ZIP}" x "${CLAM_ZIP}" "-o${CLAM_EXTRACT}" -y >/dev/null
fi

CLAMSCAN_PATH="$(find "${CLAM_EXTRACT}" -type f -name 'clamscan.exe' | head -n 1)"
FRESHCLAM_PATH="$(find "${CLAM_EXTRACT}" -type f -name 'freshclam.exe' | head -n 1)"
if [[ -z "${CLAMSCAN_PATH}" || -z "${FRESHCLAM_PATH}" ]]; then
  log_err "No se encontraron clamscan.exe o freshclam.exe dentro del archivo ZIP de ClamAV."
  exit 1
fi

cp -f "${CLAMSCAN_PATH}" "${BIN_DIR}/clamscan.exe"
cp -f "${FRESHCLAM_PATH}" "${BIN_DIR}/freshclam.exe"

DLL_COUNT=0
while IFS= read -r -d '' dll_file; do
  cp -f "${dll_file}" "${BIN_DIR}/$(basename "${dll_file}")"
  DLL_COUNT=$((DLL_COUNT + 1))
done < <(find "${CLAM_EXTRACT}" -type f -iname '*.dll' -print0)

if [[ "${DLL_COUNT}" -eq 0 ]]; then
  log_err "No se encontraron archivos DLL de ClamAV para empaquetar."
  exit 1
fi
CLAM_CERTS_DIR="$(find "${CLAM_EXTRACT}" -type d -name 'certs' | head -n 1 || true)"
if [[ -n "${CLAM_CERTS_DIR}" ]]; then
  rm -rf "${BIN_DIR}/certs"
  cp -R "${CLAM_CERTS_DIR}" "${BIN_DIR}/certs"
  log_ok "Certificados CVD de ClamAV copiados en 'certs/'."
fi
log_ok "ClamAV copiado: clamscan.exe, freshclam.exe y ${DLL_COUNT} DLL(s)."

SMART_EXE="${TMP_DIR}/smartmontools-setup.exe"
SMART_EXTRACT="${TMP_DIR}/smartmontools-extract"
mkdir -p "${SMART_EXTRACT}"

log_info "Descargando smartmontools: ${SMART_URL}"
curl -fSL --retry 3 --retry-delay 2 -o "${SMART_EXE}" "${SMART_URL}"

log_info "Extrayendo bin/smartctl.exe con ${SEVEN_ZIP}..."
"${SEVEN_ZIP}" e "${SMART_EXE}" "bin/smartctl.exe" "-o${SMART_EXTRACT}" -y >/dev/null || true

if [[ ! -f "${SMART_EXTRACT}/smartctl.exe" ]]; then
  "${SEVEN_ZIP}" e "${SMART_EXE}" "smartctl.exe" -r "-o${SMART_EXTRACT}" -y >/dev/null || true
fi

if [[ ! -f "${SMART_EXTRACT}/smartctl.exe" ]]; then
  log_err "No se encontró smartctl.exe tras extraer el instalador de smartmontools."
  exit 1
fi
cp -f "${SMART_EXTRACT}/smartctl.exe" "${BIN_DIR}/smartctl.exe"
log_ok "smartctl.exe copiado correctamente."

for bin_name in clamscan.exe freshclam.exe smartctl.exe; do
  if [[ ! -f "${BIN_DIR}/${bin_name}" ]]; then
    log_err "Verificación fallida: falta '${BIN_DIR}/${bin_name}'."
    exit 1
  fi
done

TOTAL_SIZE="$(du -sh "${BIN_DIR}" | awk '{print $1}')"
log_ok "Binarios portátiles listos en '${BIN_DIR}' (tamaño total: ${TOTAL_SIZE})."
